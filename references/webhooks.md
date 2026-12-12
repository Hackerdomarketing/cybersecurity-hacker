# Webhooks (assinatura/token, replay, idempotência, reconsulta, retries, SSRF e assinatura de saída, isolamento de ambiente)

> Consultado por: auditor-dados e auditor-produto. **Este arquivo é a fonte única da MECÂNICA de webhook** (autenticação, timestamp/replay, idempotência, reconsulta à API, "200 só depois de persistir", webhooks de saída). Regras de DINHEIRO (preço, cupom, valor pago, reembolso, Pix) ficam em `pagamentos.md`, que aponta para cá. Assinatura = `ai-vibe-coding.md` ITEM 18; test/staging tocando sistema real = ITEM 24 (não repetido aqui).
> Revisado em 2026-12-12 contra as documentações oficiais de cada plataforma (links na seção "Fontes" e ao lado de cada afirmação). Onde a doc oficial não mostra o detalhe, está escrito `[conferir na documentação oficial da <plataforma>]` — **não preencher de memória**.

## Princípio operacional

**Webhook é um POST que um terceiro manda para uma URL pública sua avisando "aconteceu algo" (pagamento aprovado, assinatura cancelada).** Como receptor, trate cada request como hostil: **pode ser forjado** (qualquer um sabe a URL) e **pode ser repetido** (replay do atacante ou reenvio legítimo do provedor). HTTPS prova o canal, não quem enviou — quem prova é a **assinatura (HMAC) ou o token** compartilhado. O provedor **sempre re-tenta** em timeout/erro: o mesmo evento chega N vezes, então o handler tem que ser **idempotente**. E a verificação de assinatura só prova "veio de quem tem o segredo": o **estado real do pagamento** vem de reconsultar a API do provedor.

### Ordem canônica do receptor (todas as plataformas)

1. Ler o **corpo cru** (bytes) — antes de qualquer parse de JSON.
2. **Autenticar** (assinatura HMAC ou token do header, conforme a plataforma), comparando em **tempo constante**. Falhou → 401/400, sem processar.
3. Se a plataforma assina **timestamp**, rejeitar fora da janela (~5 min). Se **não** assina timestamp, o replay só é contido por idempotência (passo 4) + reconsulta (passo 6).
4. **Persistir** o evento com `UNIQUE(event_id)` (ou a chave que a plataforma recomenda). Duplicado → responder 2xx e parar.
5. **Responder 2xx** (o código exato muda por plataforma — ver tabela) **somente depois** de persistido/enfileirado; processamento pesado em fila.
6. No worker: **reconsultar** o recurso na API do provedor pelo ID, e **conferir** valor, moeda, produto, conta e ambiente (live x teste) contra o pedido salvo no seu banco. Só então liberar/revogar acesso.

## Como cada plataforma autentica o webhook (conferido nas docs oficiais)

| Plataforma | Autenticação (o que chega e como validar) | Timestamp assinado? | ID para idempotência | Retentativas / timeout / resposta esperada | Reconsulta na API |
|---|---|---|---|---|---|
| **Hotmart** | **Token simples, não é HMAC.** Na versão de webhook **2.0.0** o `hottok` chega no cabeçalho HTTP **`X-HOTMART-HOTTOK`** em todas as requisições; comparar com o hottok da conta (variável de ambiente), em tempo constante. Na versão 1.0.0 (descontinuada) o `hottok` vem como campo do corpo. Trocar a chave só pelo suporte da Hotmart. (fonte oficial conferida em 2026-12-12: https://developers.hotmart.com/docs/pt-BR/2.0.0/webhook/purchase-webhook/ e https://developers.hotmart.com/docs/pt-BR/1.0.0/webhook/purchase-webhook/) | Não. O corpo traz `creation_date` (ms), mas não é assinado: **token estático = quem capturar uma vez, reenvia para sempre** | Campo `id` do evento (v2.0.0: "código único de identificação do evento recebido"); `purchase.transaction` identifica a transação | Histórico de eventos guardado por até **60 dias** (fonte: https://developers.hotmart.com/docs/pt-BR/1.0.0/webhook/about-webhook/). Política de reenvio automático (quantidade/intervalos) e código de resposta esperado: `[conferir na documentação oficial da Hotmart]` | API de vendas/histórico da Hotmart filtrando por `transaction`; caminho e parâmetros exatos: `[conferir na documentação oficial da Hotmart]` (visão geral: https://help.hotmart.com/en/article/4403617024013/how-do-i-use-hotmart-apis-and-hotmart-developers-to-integrate-my-business-) |
| **Kiwify** | **HMAC-SHA1** em hexadecimal minúsculo (40 caracteres), enviado na **query string `?signature=`** (não em header), calculado sobre o **corpo cru** tendo como chave o `token` do webhook. O `token` **não** é enviado na requisição. Sem `token` cadastrado a chave é vazia e a assinatura não prova nada. Redirecionamentos não são seguidos. (fonte oficial conferida em 2026-12-12: https://docs.kiwify.com.br/api-reference/webhooks/receiving.md) | **Não** — a doc diz expressamente que a assinatura "não inclui data/hora nem identificador único da entrega" e **não protege contra replay** | `order_id` + `webhook_event_type` (eventos de período grátis: `subscription_id` + `webhook_event_type`) | `2xx` confirma; qualquer outro status, redirecionamento ou **40 s** sem resposta = falha; reenvio automático algumas vezes com intervalo crescente de **1 a 10 min**; reenvio manual em "Ver logs" | `GET /sales/{id}` (https://docs.kiwify.com.br/api-reference/sales/single). Reembolso/chargeback cancelam a assinatura sozinhos; **no chargeback `customer_access` NÃO é zerado** — revogue pelo evento `chargeback` |
| **Eduzz** | **HMAC-SHA256** do corpo cru com a chave secreta, enviado no cabeçalho **`x-signature`**: `hmac('sha256', chave_secreta, corpo_da_requisição)`. As chaves são geradas no Console (pode cadastrar várias, uma por destino). Codificação do resultado (hex ou base64): `[conferir na documentação oficial da Eduzz]`. (fonte oficial conferida em 2026-12-12: https://developers.eduzz.com/docs/webhook/security) | Não documentado: `[conferir na documentação oficial da Eduzz]`. O corpo traz `sentDate` mas a doc não diz que é assinado à parte | Campo **`id`** do evento (formato padrão `{ id, event, data, sentDate }`) (https://developers.eduzz.com/docs/webhook) | Config marcada "backup" após **3 erros seguidos**; eventos guardados e reenviados **a cada 1 min por 2 dias**, depois a config é inativada e os eventos apagados (https://developers.eduzz.com/docs/webhook/backup). Ativação envia evento `ping`; responder **2xx** (https://developers.eduzz.com/docs/webhook/ping) | API pública (OpenAPI 3.2): `GET /myeduzz/v1/sales/:id` (https://developers.eduzz.com/api/openapi). Eventos de reversão (páginas de referência `myeduzz-invoice-refunded`, `-chargeback`, `-canceled`, `-waiting-refund`; o valor exato do campo `event` de cada um: `[conferir na documentação oficial da Eduzz]`) (https://developers.eduzz.com/reference/webhook/myeduzz-invoice-refunded) |
| **Pagar.me** | Os guias de webhook da v5 **não descrevem** header/algoritmo de assinatura nas páginas oficiais consultadas (o checklist de produção da própria doc apenas manda "validar assinatura do webhook" sem dizer como). Mecanismo exato: **`[conferir na documentação oficial da Pagar.me]`**. Defesa em profundidade documentada: a página de Segurança lista os IPs dos servidores da Pagar.me (e o domínio `api.pagar.me`) — usar como camada extra, **não** como substituto de assinatura. (fonte oficial conferida em 2026-12-12: https://docs.pagar.me/docs/webhooks.md e https://docs.pagar.me/reference/seguran%C3%A7a-1.md) | `[conferir na documentação oficial da Pagar.me]` | Objeto webhook tem `id` (`hook_XXXXXXXXXXXXXXXX`), `status` (`pending`/`sent`/`failed`), `attempts`; qual id é estável entre reenvios: `[conferir na documentação oficial da Pagar.me]` — até conferir, dedupe também por `type` + `data.id` | Número de reenvios é **configurável** por você; a API lista webhooks que falharam e permite reenviar (`POST /hooks/{hook_id}/retry`) (https://docs.pagar.me/reference/visão-geral-sobre-webhooks.md). Timeout/código esperado: `[conferir na documentação oficial da Pagar.me]` | Reconsultar `order`/`charge` pela API v5 (rota exata: `[conferir na documentação oficial da Pagar.me]`). Eventos de reversão: `charge.refunded`, `order.canceled`, `subscription.canceled` |
| **Asaas** | **Token estático**, não HMAC: você define o `authToken` (32 a 255 caracteres, sem espaços) ao criar o webhook; ele chega em **todas** as notificações no cabeçalho **`asaas-access-token`**. Não é Bearer nem Basic Auth. **Nunca usar a API Key do Asaas como `authToken`.** O Asaas só devolve o `authToken` na resposta da criação — guarde-o no cofre. (fonte oficial conferida em 2026-12-12: https://docs.asaas.com/docs/faq-de-webhooks.md e https://docs.asaas.com/docs/criar-novo-webhook-pela-api.md) | Não (token estático ⇒ replay só contido por idempotência + reconsulta) | Campo **`id`** do evento (`evt_…`), **igual nas reentregas**; entrega **at least once** (https://docs.asaas.com/docs/como-implementar-idempotencia-em-webhooks.md) | Timeout **10 s**; retornar exatamente **HTTP 200** (a FAQ diz que outros 2xx contam como falha; a página de penalização lista 2xx como sucesso — **devolva sempre 200**); retentativas progressivas (0, 30 s, 1 min, 3 min 30 s, 5 min … até 3 h); **15 falhas seguidas pausam a fila** (eventos ficam guardados 14 dias e depois são apagados); redirecionamentos 301/302/307/308 não são seguidos; ordem só garantida no envio "Sequencial" (https://docs.asaas.com/docs/penaliza%C3%A7%C3%A3o-de-filas.md) | Consultar a cobrança pelo `payment.id` na API do Asaas. Eventos de reversão: `PAYMENT_REFUNDED`, `PAYMENT_PARTIALLY_REFUNDED`, `PAYMENT_CHARGEBACK_REQUESTED`, `PAYMENT_CHARGEBACK_DISPUTE`, `PAYMENT_DELETED` (https://docs.asaas.com/docs/webhook-para-cobrancas.md) |
| **Mercado Pago** | Cabeçalho **`x-signature`** no formato `ts=<unix>,v1=<hash>`; **`x-request-id`** vem em outro cabeçalho; o `data.id` vem na **query string** (`?data.id=...`). Chave secreta por aplicação (Suas integrações > Webhooks > Configurar notificação). A página oficial atual mostra a validação via **SDK oficial** (`WebhookSignatureValidator` em PHP/Node/Python/Go/C#/Java/Ruby, recebendo `x-signature`, `x-request-id`, `data.id` e o secret). O **SDK Node.js oficial** (código-fonte) calcula **HMAC-SHA256 em hex** sobre o manifesto `id:<data.id>;request-id:<x-request-id>;ts:<ts>;` (pares cujo valor falta são omitidos) e compara em tempo constante. **Notificações de QR Code NÃO são assinadas** (sem como validar com a secret). A doc diz que a assinatura gerada **não tem prazo de validade**. (fonte oficial conferida em 2026-12-12: https://www.mercadopago.com.br/developers/pt/docs/your-integrations/notifications/webhooks e https://github.com/mercadopago/sdk-nodejs/blob/master/src/utils/webhook/index.ts) | **Sim**: `ts` entra no manifesto. A página não define janela; o SDK oficial aceita `toleranceSeconds` **opcional** (sem ela **não há** janela — configure ~300 s). Regra de minúsculas para `data.id` alfanumérico: `[conferir na documentação oficial do Mercado Pago]` | Não há campo de ID de evento garantido na página; dedupe por (`type`/tópico + `data.id` + `action`) e por estado do pagamento. Se `x-request-id` se repete nos reenvios: `[conferir na documentação oficial do Mercado Pago]` | Responder **200 ou 201** em até **22 s**; sem confirmação, reenvia **a cada 15 min** (depois da 3ª tentativa o prazo é prorrogado mas os envios continuam) | **Obrigatório na prática**: após responder, buscar o recurso — `GET https://api.mercadopago.com/v1/payments/{id}` (ou `/v1/orders/{id}`, `/v1/chargebacks/{id}`, conforme o tipo). Painel "Webhooks" mostra os eventos disparados |
| **Stripe** | Cabeçalho `Stripe-Signature` = `t=<timestamp>,v1=<assinatura>` (HMAC-SHA256 do `t.corpo_cru` com o segredo `whsec_…` do endpoint); use `constructEvent`. (fonte oficial conferida em 2026-12-12: https://docs.stripe.com/webhooks) | **Sim**; bibliotecas oficiais têm tolerância padrão de **5 min**; **nunca** usar tolerância 0 (desliga a checagem de recência). Reenvio gera novo timestamp e nova assinatura | `event.id` | Reenvio por até **3 dias** com atraso exponencial em produção; em sandbox 3 vezes em poucas horas; devolver 2xx rápido antes de lógica pesada | Reler o objeto pela API quando o payload for "thin" ou o estado importar |

> Regra de leitura da tabela: **token estático (Hotmart, Asaas) e HMAC sem timestamp (Kiwify, Eduzz [conferir])** não protegem contra replay — a proteção real é (a) idempotência por ID, (b) reconsulta da API e (c) conferência de valor/produto. **HMAC com timestamp (Mercado Pago, Stripe)** exige que você valide a janela.

## Exemplo concreto: reenvio e replay

- **Reenvio legítimo (Stripe):** seu handler demora 40 s (gera nota fiscal, manda email) e estoura o timeout. O Stripe reenvia o **mesmo** `evt_...` por até ~3 dias. Sem dedup por `event.id`, cada reenvio libera acesso e dispara email de novo — e se o handler cria comissão, paga em dobro.
- **Reenvio legítimo (Mercado Pago):** se você não responder 200/201 em 22 s, o MP reenvia a cada 15 min. O certo: validar `x-signature`, deduplicar e **buscar o pagamento na API** (`GET /v1/payments/{id}`) para ler o status real, em vez de confiar no corpo.
- **Replay malicioso (Hotmart/Kiwify/Asaas):** atacante captura um webhook válido (log vazado, proxy, painel de logs compartilhado) e o reenvia depois. O token/assinatura continua válido para sempre, porque nada nele é sensível ao tempo. Sem dedup por ID e sem reconsulta, o evento é aceito como novo.

## O que procurar no código

```bash
# Rotas de webhook
grep -rnE "['\"/](webhook|webhooks|hook|callback|notification|ipn|postback)s?['\"/]" src/ app/ pages/ 2>/dev/null
# Verificação presente? (por plataforma)
grep -rnE 'constructEvent|x-signature|Stripe-Signature|X-Hub-Signature-256|X-HOTMART-HOTTOK|hottok|asaas-access-token|createHmac|hmac\.new|compare_digest|timingSafeEqual' src/ app/
grep -rnE "searchParams\.get\(['\"]signature['\"]\)|req\.query\.signature" src/ app/   # Kiwify
# Comparação insegura de assinatura/token
grep -rnE '(signature|sig|hmac|hottok|token)[^=]*===?\s*[a-zA-Z_]' src/
grep -rnE "(hottok|asaas-access-token|x-signature)['\"\]]*\s*(===?|!==?)" src/
# Body parseado antes da verificação (quebra HMAC → dev desliga a verificação)
grep -rnE 'express\.json\(\)|bodyParser\.json\(\)' src/ ; grep -rnE 'express\.raw|req\.rawBody|await req\.text\(\)|get_data\(\)' src/
# Aceita GET?
grep -rnE "(get|GET)\(['\"][^'\"]*(webhook|hook|notification)" src/ app/
# Dedup / idempotência
grep -rnE 'event\.id|evt_|processed_events|webhook_events|order_id.*event_type|x-request-id|idempoten' src/ app/
# Reconsulta à API do provedor depois do webhook
grep -rnE "v1/payments/|/sales/|myeduzz/v1/sales|payments/\$\{|payment\.get\(" src/ app/
# Log do payload cru
grep -rnE 'console\.log\(.*(req\.body|event|payload)|logger\.(info|debug)\(.*(req\.body|payload)' src/
# Ambiente (ITEM 24)
grep -rnE 'sk_live|whsec_|APP_USR-' .env.staging .env.test .env.development 2>/dev/null
# Webhooks de SAÍDA (seu sistema chamando URL do cliente): SSRF e assinatura
grep -rnE "fetch\((webhook|endpoint|destino|subscription|cliente)\.(url|callback)|axios\.(post|get)\((webhook|endpoint)\.url|got\.post\(.*url" src/ app/
grep -rnE "redirect:\s*['\"]manual|maxRedirects:\s*0|followRedirects:\s*false" src/ app/   # ausência = achado
grep -rnE "webhook-signature|webhook-timestamp|X-.*-Signature" src/ app/                   # assinatura de saída
```

## Checks com severidade (receptor)

| # | Check | Severidade |
|---|---|---|
| W1 | Webhook processado **sem NENHUMA verificação** (sem assinatura HMAC, sem token, sem nada) — qualquer um forja "pagamento aprovado" (ITEM 18) | **CRÍTICO** |
| W1b | Só **token estático** verificado (Hotmart `hottok`, Asaas `authToken`) **sem reconsulta à API e sem conferência de valor/produto** | **ALTO** |
| W2 | Webhook de test/staging tocando sistema real (`sk_live` em `.env.staging`, Slack/email de prod) — ITEM 24 | **CRÍTICO** |
| W3 | Mesmo banco / mesmo Redis / mesma fila entre staging e prod | **CRÍTICO** |
| W4 | Sem idempotência no handler (sem dedup por ID do evento) — reenvio vira acesso/cobrança duplicada | **ALTO** (**CRÍTICO** quando o reenvio gera crédito, comissão, saque, reembolso ou cobrança em dobro) |
| W5 | Plataforma que **assina timestamp** (Stripe, Mercado Pago, webhook de saída próprio) sem checar a janela (~5 min) | **ALTO** |
| W5b | Plataforma **sem** timestamp assinado (Hotmart, Kiwify, Asaas) e **sem** W4 + W9 (única defesa contra replay) | **ALTO** |
| W6 | Endpoint aceita GET (deve ser só POST) | **ALTO** |
| W7 | Log do payload sem mascarar PII (email, CPF, endereço, tokens) | **ALTO** |
| W8 | Assinatura/token comparado com `==`/`===` (não constant-time) | **ALTO** (timing attack) |
| W9 | Status do pagamento lido do corpo do webhook **sem reconsultar na API do provedor** | **ALTO** (VALIDAÇÃO HUMANA se a assinatura é verificada e a plataforma é HMAC com timestamp) |
| W9b | Valor, moeda, produto, conta ou ambiente (live/teste) do evento **não conferidos** contra o pedido salvo | **ALTO** |
| W10 | Retorna 2xx **antes** de persistir/enfileirar (sem fila) — perde o evento se cair | **MÉDIO** |
| W11 | Processamento pesado síncrono no handler (estoura timeout → reenvios; Asaas pausa a fila após 15 falhas) | **MÉDIO** |
| W12 | Endpoint público sem rate limit (POSTs forjados saturam o banco de dedup) | **MÉDIO** |
| W13 | Secret/token do webhook hardcoded/commitado em vez de env/secret manager; ou API Key da plataforma reutilizada como token de webhook (Asaas) | **ALTO** |
| W13b | Webhook sem rotação planejada de segredo (Kiwify: sem janela com dois tokens — aceitar antigo e novo durante a troca e por pelo menos 1 dia de reenvios) | **BAIXO** |
| W15 | Sem alerta para assinaturas inválidas repetidas | **BAIXO** |
| W16 | Handler responde 4xx/5xx para evento de tipo desconhecido (provedor reenvia/pausa a fila) — responder 2xx e ignorar | **MÉDIO** |
| W17 | Resposta de sucesso com código diferente do exigido pela plataforma (ex.: Asaas só considera 200 na FAQ; MP só 200/201) | **MÉDIO** |

## Webhooks de SAÍDA (seu sistema envia para a URL que o cliente cadastrou)

Se o seu produto/SaaS deixa o usuário registrar uma "URL de webhook/callback" e depois faz `POST` nela, **você é o provedor** — e a URL é um vetor clássico de **SSRF** (o seu servidor passa a fazer requisições para onde o atacante mandar, inclusive para dentro da sua rede ou para o endpoint de metadados da nuvem). Referência: OWASP SSRF Prevention Cheat Sheet (fonte oficial conferida em 2026-12-12: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

| # | Check | Severidade |
|---|---|---|
| WO1 | URL cadastrada pelo usuário usada sem bloquear destino interno: loopback (`127.0.0.0/8`, `::1`), privados (`10/8`, `172.16/12`, `192.168/16`), link-local/metadados (`169.254.0.0/16`, inclusive `169.254.169.254`; IPv6 `fd00:ec2::254`), `0.0.0.0/8`, IPv6 ULA/link-local, IPv4 embutido em IPv6 (`::ffff:10.0.0.1`) | **CRÍTICO** (alcança metadados da nuvem/painéis internos) |
| WO2 | Validação só **no cadastro** — não revalidada **a cada entrega** (o DNS do domínio pode passar a apontar para IP interno depois: **DNS rebinding**) | **ALTO** |
| WO3 | Valida o IP numa consulta DNS e **conecta em outra consulta** (janela entre validação e conexão). A OWASP exige conectar **apenas ao IP já validado** (preservando o hostname para TLS/Host) | **ALTO** |
| WO4 | Cliente HTTP **segue redirecionamentos** (um `302` para `http://169.254.169.254/` burla a validação). Desligar redirects (a Kiwify e o Asaas também não seguem — e a recomendação do Standard Webhooks é tratar 3xx como falha) ou revalidar cada salto | **ALTO** |
| WO5 | Aceita `http://` (sem TLS), esquemas além de `https`, credenciais na URL (`user:senha@`) ou portas arbitrárias sem política | **MÉDIO** |
| WO6 | Resposta do destino (corpo/cabeçalhos/tempo) exibida ao usuário no "histórico de entregas" sem limite — vira **SSRF com leitura** (exfiltra o que o interno responde). Mostrar só status + trecho truncado e sanitizado | **ALTO** |
| WO7 | Sem timeout (conexão e resposta), sem limite de tamanho de resposta, sem limite de entregas simultâneas por destino | **MÉDIO** |
| WO8 | Worker de entrega com egress irrestrito (mesma rede/credenciais do backend; IMDSv1 ligado) — rodar em rede isolada, sem credenciais de nuvem, IMDSv2 obrigatório | **ALTO** |
| WO9 | Payload de saída **sem assinatura** — o receptor não consegue distinguir o seu webhook de um forjado | **ALTO** |
| WO10 | Assinatura **sem timestamp** assinado (replay) ou sem `event_id` estável (receptor não consegue deduplicar) | **ALTO** |
| WO11 | Segredo de assinatura **único e global** para todos os clientes (vazou de um, falsifica todos) ou exibido em claro depois da criação | **ALTO** |
| WO12 | Sem retry com backoff + jitter, sem cap de tentativas, sem desativar destino que falha por dias, sem "reenviar evento" manual | **MÉDIO** |

```ts
// SAÍDA — entrega segura: valida o IP NO MOMENTO DA CONEXÃO (uma única resolução), sem redirect
import { lookup } from 'node:dns/promises'
import { Agent, fetch } from 'undici'
import ipaddr from 'ipaddr.js'

function exigirIpPublico(endereco: string) {
  let ip = ipaddr.parse(endereco)
  if (ip.kind() === 'ipv6' && (ip as ipaddr.IPv6).isIPv4MappedAddress()) ip = (ip as ipaddr.IPv6).toIPv4Address()
  if (ip.range() !== 'unicast') throw new Error(`destino bloqueado (${ip.range()})`) // private, loopback, linkLocal, uniqueLocal, reserved...
}
const agenteSeguro = new Agent({
  connect: {
    // o IP validado é o MESMO usado na conexão (evita DNS rebinding / TOCTOU)
    lookup: (host, opts, cb) => lookup(host, { all: true }).then(lista => {
      lista.forEach(l => exigirIpPublico(l.address))
      opts.all ? cb(null, lista) : cb(null, lista[0].address, lista[0].family)
    }).catch(e => cb(e as Error, '' as any, 4)),
  },
})
async function entregar(destino: { url: string; segredo: string }, evento: { id: string; tipo: string; dados: unknown }) {
  const u = new URL(destino.url)
  if (u.protocol !== 'https:' || u.username || u.password) throw new Error('url não permitida')
  const corpo = JSON.stringify(evento)
  const ts = Math.floor(Date.now() / 1000).toString()
  const assinatura = createHmac('sha256', Buffer.from(destino.segredo, 'base64'))
    .update(`${evento.id}.${ts}.${corpo}`).digest('base64')            // padrão Standard Webhooks
  return fetch(u, {
    method: 'POST', body: corpo, dispatcher: agenteSeguro, redirect: 'manual',   // 3xx = falha
    signal: AbortSignal.timeout(10_000),
    headers: { 'content-type': 'application/json',
      'webhook-id': evento.id, 'webhook-timestamp': ts, 'webhook-signature': `v1,${assinatura}` },
  })
}
```

**Assinar a saída (formato recomendado):** o padrão aberto **Standard Webhooks** define os cabeçalhos `webhook-id` (ID único, usado como chave de idempotência), `webhook-timestamp` (segundos Unix) e `webhook-signature` (`v1,<base64>`), onde a assinatura é `base64(HMAC-SHA256(segredo, "id.timestamp.corpo"))`; permite assinar com chave nova e antiga ao mesmo tempo (assinaturas separadas por espaço) para rotação sem quebrar clientes; sugere o receptor rejeitar timestamp fora da tolerância e deduplicar pelo `webhook-id`; recomenda retry exponencial com jitter por vários dias e tratar 3xx como falha (fonte oficial conferida em 2026-12-12: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md). Se preferir o formato do Stripe (`t=…,v1=…`), o princípio é o mesmo: **timestamp dentro do conteúdo assinado + ID estável + segredo por destino**. Documente para o cliente: corpo cru, comparação em tempo constante, janela de 5 min, dedup por ID.

## Padrão correto (receptor)

```ts
// Next.js App Router — Stripe: corpo cru, verificação, dedup, enfileirar, 200 rápido
export async function POST(req: Request) {
  const raw = await req.text()                                       // NÃO usar req.json() antes
  let event
  try {
    event = stripe.webhooks.constructEvent(raw, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!)
  } catch { return new Response('assinatura inválida', { status: 400 }) }   // valida HMAC + timestamp (tolerância 5 min)
  const novo = await db.webhookEvent.createMany({ data: [{ id: event.id }], skipDuplicates: true })  // PK = event.id
  if (novo.count === 0) return new Response('ok (duplicado)', { status: 200 })
  await fila.add('processar-stripe', { eventId: event.id }, { jobId: event.id })            // trabalho pesado na fila
  return new Response('ok', { status: 200 })
}
```
```ts
// Kiwify — HMAC-SHA1 na query, corpo cru, dedup por order_id + webhook_event_type
app.post('/kiwify', express.raw({ type: 'application/json' }), async (req, res) => {
  const esperado = createHmac('sha1', process.env.KIWIFY_WEBHOOK_TOKEN!).update(req.body).digest('hex')
  const recebido = String(req.query.signature ?? '')
  if (recebido.length !== esperado.length || !timingSafeEqual(Buffer.from(recebido), Buffer.from(esperado))) return res.sendStatus(401)
  const e = JSON.parse(req.body.toString('utf8'))
  const novo = await db.query('INSERT INTO eventos(chave) VALUES ($1) ON CONFLICT DO NOTHING RETURNING 1', [`${e.order_id}:${e.webhook_event_type}`])
  if (novo.rowCount) await fila.add('kiwify', { chave: `${e.order_id}:${e.webhook_event_type}` })   // worker reconsulta GET /sales/{id}
  res.sendStatus(200)
})
```
```ts
// Hotmart (v2.0.0) e Asaas — token estático em header, comparação em tempo constante
const igual = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))
if (!igual(req.headers['x-hotmart-hottok'] as string ?? '', process.env.HOTMART_HOTTOK!)) return res.sendStatus(401)   // Hotmart
if (!igual(req.headers['asaas-access-token'] as string ?? '', process.env.ASAAS_AUTH_TOKEN!)) return res.sendStatus(401) // Asaas
// depois: INSERT evento (id do evento) ON CONFLICT DO NOTHING → 200 → worker reconsulta a API e confere valor/produto
```
```py
# Eduzz — HMAC-SHA256 do corpo cru no header x-signature (codificação do digest: conferir na doc da Eduzz)
esperado = hmac.new(CHAVE.encode(), request.get_data(), hashlib.sha256).hexdigest()   # se a doc indicar base64, trocar
if not hmac.compare_digest(esperado, request.headers.get('x-signature', '')): abort(401)
```
```py
# Mercado Pago — manifesto do SDK oficial: pares ausentes são omitidos; ts em segundos; janela opcional (configure!)
import hmac, hashlib, time
partes = dict(p.split('=', 1) for p in request.headers['x-signature'].split(','))
ts, v1 = partes.get('ts', ''), partes.get('v1', '')
data_id, req_id = request.args.get('data.id'), request.headers.get('x-request-id')
manifesto = ''.join([f'id:{data_id};' if data_id else '', f'request-id:{req_id};' if req_id else '', f'ts:{ts};'])
esperado = hmac.new(SECRET.encode(), manifesto.encode(), hashlib.sha256).hexdigest()
if not hmac.compare_digest(esperado, v1) or abs(time.time() - int(ts)) > 300: abort(401)   # QR Code não é assinado
pagamento = mp.payment().get(data_id)   # status real vem da API, não do corpo
```

## Antipadrões

- Confiar só em HTTPS ou em "URL secreta" como prova de origem
- Desligar a verificação porque "dava erro de assinatura" (causa típica: body já parseado como JSON — Kiwify avisa que re-serializar o JSON muda ordem, espaços e escapes)
- Liberar acesso com base no `status` do corpo do webhook sem consultar a API do provedor
- Tratar token estático (hottok, authToken) como se fosse HMAC: ele **não** protege contra replay
- Kiwify/Eduzz cadastrado **sem token/chave** (assinatura com chave vazia não prova nada)
- Dedup só em memória (reinício do servidor esquece)
- Responder 500 para evento de tipo desconhecido (o provedor reenvia ou pausa a fila) — responder 2xx e ignorar
- Usar a mesma URL/segredo de webhook para teste e produção (ITEM 24)
- Webhook de saída que aceita qualquer URL e segue redirects

## Como explicar ao usuário leigo

- **Webhook** [aviso automático que a plataforma de pagamento manda para o seu sistema: "o cliente pagou"]. É o motoboy que chega na portaria dizendo "vim entregar o comprovante".
- **Assinatura HMAC** [selo matemático que só a plataforma e você sabem gerar]. É conferir o lacre do envelope: sem isso, qualquer um chega na portaria dizendo "o cliente pagou" e leva o produto.
- **Token (hottok, authToken)** [uma senha que a plataforma manda junto de todo aviso]. Melhor que nada, mas é como uma senha escrita no envelope: quem copiar uma vez, usa de novo. Por isso você sempre confirma na própria plataforma ("esse pagamento existe mesmo?").
- **Replay** [alguém guarda um aviso verdadeiro e entrega de novo depois]. É reapresentar um cheque já compensado. Quando o aviso tem carimbo de hora (Stripe, Mercado Pago), o carimbo impede; quando não tem (Hotmart, Kiwify, Asaas), o seu "já recebi esse" é a barreira.
- **Idempotência / reenvio** [a plataforma manda o mesmo aviso várias vezes se você demorar a responder]. Seu sistema precisa reconhecer "esse eu já recebi" — senão libera o curso duas vezes ou paga comissão em dobro.
- **Reconsulta** [em vez de acreditar no bilhete, você liga para o banco e pergunta se o pagamento existe]. É a defesa que funciona mesmo se alguém forjar o bilhete.
- **Webhook de saída com SSRF** [o seu sistema avisa a URL que o cliente cadastrou; um golpista cadastra um endereço "interno" e faz o seu servidor bater na porta dos fundos da empresa]. É o funcionário que entrega um recado onde o golpista mandar — inclusive dentro do cofre.

## Fontes

- Hotmart Developers — Webhook (v2.0.0 `X-HOTMART-HOTTOK`; v1.0.0): https://developers.hotmart.com/docs/pt-BR/2.0.0/webhook/purchase-webhook/ · https://developers.hotmart.com/docs/pt-BR/1.0.0/webhook/about-webhook/
- Kiwify — Receber e validar webhooks: https://docs.kiwify.com.br/api-reference/webhooks/receiving.md · Eventos de assinatura: https://docs.kiwify.com.br/api-reference/webhooks/subscription-events.md
- Eduzz Developers — Webhook (Segurança, Backup de eventos, Ping): https://developers.eduzz.com/docs/webhook/security · https://developers.eduzz.com/docs/webhook/backup
- Pagar.me — Webhooks e Segurança: https://docs.pagar.me/docs/webhooks.md · https://docs.pagar.me/reference/visão-geral-sobre-webhooks.md · https://docs.pagar.me/reference/seguran%C3%A7a-1.md
- Asaas — FAQ de Webhooks, Penalização de filas, Idempotência, Criar webhook pela API: https://docs.asaas.com/docs/faq-de-webhooks.md · https://docs.asaas.com/docs/penaliza%C3%A7%C3%A3o-de-filas.md · https://docs.asaas.com/docs/como-implementar-idempotencia-em-webhooks.md · https://docs.asaas.com/docs/criar-novo-webhook-pela-api.md
- Mercado Pago Developers — Webhooks: https://www.mercadopago.com.br/developers/pt/docs/your-integrations/notifications/webhooks · SDK oficial Node.js (validator): https://github.com/mercadopago/sdk-nodejs/blob/master/src/utils/webhook/index.ts
- Stripe Docs — Webhooks (assinatura, tolerância, retries, duplicados): https://docs.stripe.com/webhooks
- Standard Webhooks (assinatura de saída): https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- OWASP SSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- Meta/WhatsApp Cloud API webhooks (`X-Hub-Signature-256`): ver `references/notificacoes.md`
- GitHub Docs — Validating webhook deliveries (`X-Hub-Signature-256`); OWASP API Security Top 10 2023 (API4 Unrestricted Resource Consumption, API7 SSRF)
- `references/ai-vibe-coding.md` itens 18, 23, 24; `references/filas-jobs.md`; `references/pagamentos.md` (regras de dinheiro)

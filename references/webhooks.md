# Webhooks (assinatura HMAC, replay, idempotência, retries, isolamento de ambiente)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio Webhooks) + Stripe Webhooks docs, Mercado Pago (notificações Webhooks com `x-signature`), GitHub/Twilio webhook docs, OWASP. Fontes canônicas: assinatura = `ai-vibe-coding.md` ITEM 18; test/staging tocando sistema real = ITEM 24 (não repetido aqui).

## Princípio operacional

**Webhook é um POST que um terceiro manda para uma URL pública sua avisando "aconteceu algo" (pagamento aprovado, assinatura cancelada).** Como receptor, trate cada request como hostil: **pode ser forjado** (qualquer um sabe a URL) e **pode ser repetido** (replay do atacante ou reenvio legítimo do provedor). HTTPS prova o canal, não quem enviou — quem prova é a **assinatura HMAC** com segredo compartilhado, sobre um payload que inclui **timestamp**. E o provedor **sempre re-tenta** em timeout/5xx: o mesmo evento chega N vezes, então o handler tem que ser **idempotente**.

## Exemplo concreto: reenvio e replay

- **Reenvio legítimo (Stripe):** seu handler demora 40 s (gera nota fiscal, manda email) e estoura o timeout do Stripe. O Stripe considera falha e reenvia o **mesmo** `evt_...` com backoff por até ~3 dias. Sem dedup por `event.id`, cada reenvio libera acesso e dispara email de novo — e se o handler cria cobrança/comissão, paga em dobro.
- **Reenvio legítimo (Mercado Pago):** a notificação chega com `data.id` do pagamento; se você não responder 200/201 no prazo, o MP manda de novo. Além disso, o MP pode mandar **vários eventos para o mesmo pagamento** (criado → aprovado). O certo: deduplicar pelo par (id da notificação/`x-request-id`), e **buscar o pagamento na API do MP** (`GET /v1/payments/{id}`) para ler o status real, em vez de confiar no corpo.
- **Replay malicioso:** atacante captura um webhook válido de "pagamento aprovado" (log vazado, proxy) e o reenvia uma semana depois com outro pedido em mente. Sem checar timestamp (janela de ~5 min) e sem dedup, o evento é aceito como novo.

## O que procurar no código

```bash
# Rotas de webhook
grep -rnE "['\"/](webhook|webhooks|hook|callback|notification|ipn)s?['\"/]" src/ app/ pages/ 2>/dev/null
# Verificação de assinatura presente?
grep -rnE 'constructEvent|webhooks\.(verify|constructEvent)|x-signature|Stripe-Signature|X-Hub-Signature-256|createHmac|hmac\.new|compare_digest|timingSafeEqual' src/ app/
# Comparação insegura de assinatura
grep -rnE '(signature|sig|hmac)[^=]*===?\s*[a-zA-Z_]' src/
# Body parseado antes da verificação (quebra HMAC → dev desliga a verificação)
grep -rnE 'express\.json\(\)|bodyParser\.json\(\)' src/ ; grep -rnE 'express\.raw|req\.rawBody|await req\.text\(\)' src/
# Aceita GET?
grep -rnE "(get|GET)\(['\"][^'\"]*(webhook|hook|notification)" src/ app/
# Dedup / idempotência
grep -rnE 'event\.id|processed_events|webhook_events|x-request-id|idempoten' src/ app/
# Log do payload cru
grep -rnE 'console\.log\(.*(req\.body|event|payload)|logger\.(info|debug)\(.*(req\.body|payload)' src/
# Ambiente (ITEM 24)
grep -rnE 'sk_live|whsec_|APP_USR-' .env.staging .env.test .env.development 2>/dev/null
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| W1 | Webhook processado **sem verificar assinatura HMAC** (ITEM 18) — qualquer um forja "pagamento aprovado" | **CRÍTICO** |
| W2 | Webhook de test/staging tocando sistema real (`sk_live` em `.env.staging`, Slack/email de prod) — ITEM 24 | **CRÍTICO** |
| W3 | Mesmo banco / mesmo Redis / mesma fila entre staging e prod | **CRÍTICO** |
| W4 | Sem idempotência no handler (sem dedup por `event.id`) — reenvio vira cobrança/acesso duplicado | **ALTO** |
| W5 | Sem checagem de timestamp (janela de replay aberta) | **ALTO** |
| W6 | Endpoint aceita GET (deve ser só POST) | **ALTO** |
| W7 | Log do payload sem mascarar PII (email, CPF, endereço, últimos dígitos/tokens) | **ALTO** |
| W8 | Assinatura comparada com `==`/`===` (não constant-time) | **ALTO** (timing attack) |
| W9 | Status do pagamento lido do corpo do webhook sem confirmar na API do provedor | **ALTO** (VALIDAÇÃO HUMANA se a assinatura é verificada) |
| W10 | Retorna 200 antes de persistir/enfileirar (sem fila) — perde o evento se cair | **MÉDIO** |
| W11 | Processamento pesado síncrono no handler (estoura timeout → reenvios) | **MÉDIO** |
| W12 | Endpoint público sem rate limit (POSTs forjados saturam o banco de dedup) | **MÉDIO** |
| W13 | Secret do webhook hardcoded/commitado em vez de env/secret manager | **ALTO** |
| W14 | (Emissor) Sem retry com backoff, sem cap, sem `event_id` estável, sem timestamp assinado | **MÉDIO** |
| W15 | Sem alerta para assinaturas inválidas repetidas | **BAIXO** |

## Padrão correto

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
```py
# Mercado Pago — x-signature: "ts=...,v1=..."; manifesto conforme doc oficial do MP
ts, v1 = (p.split('=')[1] for p in request.headers['x-signature'].split(','))
manifest = f"id:{data_id};request-id:{request.headers['x-request-id']};ts:{ts};"
esperado = hmac.new(SECRET.encode(), manifest.encode(), hashlib.sha256).hexdigest()
if not hmac.compare_digest(esperado, v1): abort(401)
pagamento = mp.payment().get(data_id)   # status real vem da API, não do corpo
```
Conferir o formato exato do manifesto na doc vigente do provedor antes de implementar.

## Antipadrões

- Confiar só em HTTPS ou em "URL secreta" como prova de origem
- Desligar a verificação porque "dava erro de assinatura" (causa típica: body já parseado como JSON)
- Liberar acesso com base no `status` do corpo do webhook sem consultar a API do provedor
- Dedup só em memória (reinício do servidor esquece)
- Responder 500 para evento de tipo desconhecido (o provedor fica reenviando para sempre) — responder 200 e ignorar
- Usar a mesma URL/segredo de webhook para teste e produção (ITEM 24)

## Como explicar ao usuário leigo

- **Webhook** [aviso automático que a plataforma de pagamento manda para o seu sistema: "o cliente pagou"]. É o motoboy que chega na portaria dizendo "vim entregar o comprovante".
- **Assinatura HMAC** [selo matemático que só o Stripe/Mercado Pago e você sabem gerar]. É conferir o lacre do envelope: sem isso, qualquer um chega na portaria dizendo "o cliente pagou" e leva o produto.
- **Replay** [alguém guarda um aviso verdadeiro e entrega de novo depois]. É reapresentar um cheque já compensado. O carimbo de hora no aviso impede.
- **Idempotência / reenvio** [a plataforma manda o mesmo aviso várias vezes se você demorar a responder]. Seu sistema precisa reconhecer "esse eu já recebi" — senão libera o curso duas vezes ou paga comissão em dobro.

## Fontes

- Estudo-base 04 — Domínio Webhooks (lados emissor e receptor, antipadrões, triangulação HMAC constant-time)
- Stripe Docs — Webhooks (assinatura `Stripe-Signature`, tolerância de timestamp, retries, eventos duplicados) e Idempotent Requests
- Mercado Pago Developers — Notificações Webhooks (validação de origem com `x-signature`/`x-request-id`)
- GitHub Docs — Validating webhook deliveries (`X-Hub-Signature-256`); Twilio — Webhooks Security
- OWASP API Security Top 10 2023 (API4 Unrestricted Resource Consumption)
- `references/ai-vibe-coding.md` itens 18, 23, 24; `references/filas-jobs.md`

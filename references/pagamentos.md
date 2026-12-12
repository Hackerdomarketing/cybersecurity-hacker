# Pagamentos, checkout e fraude de lógica de negócio

> Consultado por: auditor-produto. Fonte: estudo-base 06 + Stripe Docs (idempotency, Checkout, Radar), PCI-DSS v4.0 (PCI SSC), OWASP Top 10 (A01 Broken Access Control, A04 Insecure Design), OWASP API Security Top 10 2023 (API6 Unrestricted Access to Sensitive Business Flows), OWASP WSTG (Business Logic Testing), PortSwigger Web Security Academy (Business logic vulnerabilities, Race conditions), Banco Central do Brasil (API Pix, Manual de Padrões para Iniciação do Pix, Guia MED).
>
> **Escopo deste arquivo: regras de DINHEIRO** (preço, cupom, valor pago, reembolso/chargeback, Pix, PCI). A **mecânica de webhook** (assinatura/token por plataforma, timestamp/replay, idempotência, reconsulta à API, "2xx só depois de persistir", webhooks de saída) fica em **`references/webhooks.md`** — única fonte. Aqui só se referencia pelos códigos `W1`…`W17`; as severidades abaixo são **idênticas** às de lá.

## Princípio operacional

**O navegador do comprador é território inimigo.** Tudo que vem dele (preço, desconto, cupom, quantidade, moeda, status de pagamento) pode ter sido editado no DevTools ou num proxy em 30 segundos. O servidor só aceita *intenção* (quais IDs o cliente quer, qual cupom digitou) e **recalcula tudo a partir do catálogo e das regras guardadas no banco**. O acesso ao produto só é liberado por um evento **assinado** da plataforma de pagamento, nunca por uma página que o comprador consegue abrir sozinho.

Três buracos clássicos de quem vende infoproduto:
1. **Preço vindo do cliente** -> compra por R$ 0,01.
2. **Cupom sem trava no servidor** -> 100% de desconto infinito, ou cupom de uso único usado 20 vezes.
3. **Acesso liberado pela página de "obrigado"** -> aluno entra sem pagar.

Fora da fraude, as camadas que o bundle lista: aceitação (cartão, 3DS), tax, PCI scope, reconciliação, ciclo de assinatura, reembolso/chargeback e nota fiscal (NF-e/NFS-e, retenção de 5 anos).

## O que procurar no código

**Detectar a stack:** `stripe`, `@stripe/stripe-js`, `mercadopago`, `pagarme`, `asaas`, `paypal`, `@adyen/*`, `paddle`; rotas `webhook`, `postback`, `notification`, `ipn`, `hotmart`, `kiwify`, `eduzz`; tax: `stripe.tax`, `taxjar`, `avalara`.

**Preço vindo do cliente:**
- grep: `req\.body\.(amount|price|total|unit_price|valor|preco|discount|desconto|currency|moeda)`
- grep: `<input[^>]*type=["']hidden["'][^>]*(price|amount|valor|total)`
- grep: `unit_amount:\s*(req|body|params|input)` / `amount:\s*(req|body|data)\.` (Stripe, MP)
- `price_data` montado com valor do request em vez de `price: 'price_...'` do catálogo
- `quantity` sem `Number.isInteger` / `> 0` / limite máximo
- grep: `parseFloat\(.*(qtd|quantity)` (quantidade fracionária aceita)

**Cupom:**
- validação só em arquivos de front (`components/`, `app/(client)`, `*.vue`, `useCoupon`) sem rota servidor equivalente
- grep: `coupon|cupom|promo|voucher|discount_code` e conferir se há `expires_at`, `max_uses`, `product_id`, `user_id`
- padrão de corrida: `SELECT ... usos` seguido de `if (usos < limite)` e depois `UPDATE ... usos = usos + 1` em chamadas separadas
- ausência de `UNIQUE (cupom_id, user_id)` em migrations; array `coupons: []` aceito no body (empilhamento)

**Confirmação de pagamento (lado dinheiro):**
- grep: `searchParams.get\(['"](status|collection_status|payment_status)['"]\)` / `req\.query\.status` liberando acesso
- rota `/obrigado`, `/success`, `/thank-you`, `/pago` que chama `grantAccess`, `liberarAcesso`, `enroll`, `update ... paid = true`
- polling do front (`setInterval` consultando `/status`) cujo resultado **decide** a liberação em vez de só exibir o estado do banco
- handler de `refund`, `chargeback`, `charge.dispute.created`, `subscription.deleted`, `canceled`, `PURCHASE_REFUNDED`, `order_refunded`, `PAYMENT_REFUNDED` inexistente (ver "Reversões" abaixo)
- Mecânica do webhook (assinatura/token, `express.raw`, dedup por `event.id`, reconsulta): **ver `references/webhooks.md`** — os greps estão lá.

**PCI:** `<input name="card_number">`, `cvv`, `cvc` em formulário próprio que posta para o seu servidor; colunas `card_number`/`cvv` em migrations.

**Idempotência:** chamadas `charges.create`, `paymentIntents.create`, `orders.create` sem `idempotencyKey` / header `Idempotency-Key` (ou equivalente do PSP).

## Checks com severidade

### 1. Adulteração de preço
| Check | Severidade |
|---|---|
| `amount`/`price`/`total`/`unit_price` lido do body ou de campo hidden e repassado ao PSP | CRÍTICO |
| Desconto em % ou valor vindo do cliente (`discount: 90`) | CRÍTICO |
| `product_id`/`price_id` trocável: servidor cobra o preço do ID enviado, mas libera o produto de outro campo (ex: `product_slug` caro + `price_id` barato) | CRÍTICO |
| Quantidade negativa ou zero aceita (total negativo, crédito, ou item grátis) | CRÍTICO |
| Quantidade fracionária aceita (`0.01` unidades) | ALTO |
| Moeda vinda do cliente (`currency: 'JPY'` em preço pensado em BRL; ou moeda sem casas decimais) | ALTO |
| Order bump / upsell com preço vindo do front ou de parâmetro de URL | CRÍTICO |
| Total do pedido não conferido contra o valor efetivamente pago (valor, moeda, produto — W9b em `webhooks.md`) | ALTO |

### 2. Cupom
| Check | Severidade |
|---|---|
| Cupom validado só no front (servidor aceita qualquer `discount`) | CRÍTICO |
| Cupom inexistente aceito (fallback silencioso para desconto) | CRÍTICO |
| Cupom expirado, de outro produto ou exclusivo de outro usuário aceito | ALTO |
| Vários cupons empilhados no mesmo pedido sem regra explícita | ALTO |
| Mesmo cupom aplicado várias vezes no carrinho ou em compras repetidas do mesmo usuário | ALTO |
| Cupom de uso único / limite N com corrida (ler contador, depois atualizar) | ALTO (CRÍTICO se cupom 100%) |
| Desconto final resultando em total <= 0 sem ser intencional | ALTO |
| Códigos curtos/sequenciais (`BLACK10`, `PROMO001`) e endpoint de validar cupom sem rate limit (enumeração) | MÉDIO |

### 3. Confirmação de pagamento
| Check | Severidade |
|---|---|
| Acesso liberado pela página de obrigado / redirect com `?status=approved` | CRÍTICO |
| Confirmar pagamento pelo frontend sem aguardar webhook | ALTO (CRÍTICO se libera produto) |
| Webhook sem NENHUMA verificação (assinatura/token) — **W1** | CRÍTICO |
| Webhook só com token estático, sem reconsulta à API e sem conferir valor/produto — **W1b** | ALTO |
| Webhook sem idempotência (mesmo ID de evento processado 2x libera 2x, credita 2x, envia 2 acessos) — **W4** | ALTO (CRÍTICO quando o reenvio gera crédito, comissão, saque, reembolso ou cobrança em dobro) |
| Status do pagamento lido do corpo do webhook sem reconsultar a API do provedor — **W9** | ALTO |
| Webhook aceita evento de outro produto/conta/ambiente (não confere `product_id`, valor, moeda, conta, live x teste) — **W9b** | ALTO |
| Handler responde 2xx antes de gravar/enfileirar — **W10** | MÉDIO |
| Criação de cobrança/pedido (chamada que SAI do seu sistema para o PSP) sem idempotency key (retry = cobrança duplicada) | CRÍTICO |
| Reembolso/chargeback/cancelamento não revoga acesso (ver "Reversões" abaixo) | ALTO |
| Boleto/Pix expirado ou cobrança cancelada deixa o pedido "pendente" e ainda libera depois (evento tardio) | MÉDIO |

### 4. Operação financeira
| Check | Severidade |
|---|---|
| Dados de cartão tocam seu servidor (não usa Elements/Checkout/iframe do PSP) | CRÍTICO (PCI scope completo) |
| Cartão ou CVV salvo no banco | CRÍTICO |
| Reconciliação ausente (PSP x banco x ledger interno) | ALTO |
| Pix: ver seção "Pix" abaixo (devolução/MED, `txid`, expiração, QR estático, chave) | ver seção |
| Refund/cancelamento de valor alto sem aprovação dupla | MÉDIO |
| Chargeback handler ausente (fraude amigável) | MÉDIO |
| Sem cálculo de tax em transação internacional / tax hardcoded | MÉDIO |
| Assinatura cancelada apagando registro em vez de `canceled_at` | MÉDIO |
| Conversão de moeda sem timestamp da taxa | BAIXO |
| Sem 3DS / regras antifraude além do default | MÉDIO |

## Padrão correto

**Servidor recalcula; cliente só manda IDs:**
```ts
// body aceito: { itens: [{ produtoId, quantidade }], cupom?: string }
const itens = schema.parse(req.body).itens;            // zod: quantidade int, 1..10
const produtos = await db.produtos.findMany({ where: { id: { in: itens.map(i => i.produtoId) }, ativo: true } });
let total = 0;
for (const i of itens) {
  const p = produtos.find(p => p.id === i.produtoId);
  if (!p) throw new Erro400('produto invalido');
  total += p.precoEmCentavos * i.quantidade;            // preco e moeda SEMPRE do banco
}
// Stripe: usar line_items com price: p.stripePriceId, nunca unit_amount do request
```

**Cupom de uso único sem corrida (UPDATE atômico condicional):**
```sql
UPDATE cupons SET usos = usos + 1
WHERE codigo = $1 AND usos < limite AND expira_em > now()
  AND (produto_id IS NULL OR produto_id = $2)
RETURNING id, tipo, valor;
-- 0 linhas = cupom invalido/esgotado. Fazer na MESMA transacao que cria o pedido.
```
Para "1 uso por usuário": `UNIQUE (cupom_id, user_id)` na tabela `cupom_usos` + `INSERT` dentro da transação; violação de unique = recusar. Desconto aplicado = calculado no servidor, com piso (total nunca < valor mínimo definido).

**Webhook (verificar, deduplicar, reconsultar, 2xx):** a mecânica e o código por plataforma estão em `references/webhooks.md` ("Ordem canônica do receptor" e "Padrão correto"). A parte que é **dinheiro** — o worker, depois de reconsultar a API do provedor, só libera se **tudo** bater com o pedido salvo no seu banco:
```ts
async function liberarAcessoSeConfere(pagamentoDaApi: PagamentoDoProvedor) {
  const pedido = await db.pedidos.findUnique({ where: { idNoProvedor: pagamentoDaApi.id } })
  if (!pedido) return alertar('pagamento sem pedido')                              // evento de outra conta/produto
  const confere =
    pagamentoDaApi.status === 'aprovado' &&
    pagamentoDaApi.valorEmCentavos === pedido.totalEmCentavos &&                     // valor pago == valor do pedido
    pagamentoDaApi.moeda === pedido.moeda &&
    pagamentoDaApi.produtoId === pedido.produtoId &&                                 // produto/oferta/conta
    pagamentoDaApi.ambienteReal === true                                             // não é pagamento de teste/sandbox
  if (!confere) return marcarParaRevisao(pedido, pagamentoDaApi)
  await db.$transaction([ db.pedidos.update(/* status = pago */), liberarAcesso(pedido) ])
}
```
Página de obrigado só **lê** o status do pedido no banco ("estamos confirmando seu pagamento") — nunca grava, nunca libera.

## Plataformas brasileiras e PSPs — o que é DINHEIRO em cada uma

Autenticação do webhook, ID de idempotência, retentativas e reconsulta de **cada plataforma** (Hotmart, Kiwify, Eduzz, Pagar.me, Asaas, Mercado Pago, Stripe) estão na tabela de `references/webhooks.md` (conferida nas docs oficiais em 2026-12-12). **Não duplicar aqui.** Regras de dinheiro comuns: **(a)** só liberar depois de reconsultar o recurso na API do provedor e conferir **valor, moeda, produto e ambiente** contra o pedido do seu banco; **(b)** tratar **reversões** revogando acesso; **(c)** nunca liberar por parâmetro de URL de retorno (`collection_status`, `?status=approved`).

### Reversões que DEVEM revogar acesso (conferidas nas docs oficiais em 2026-12-12)

| Plataforma | Eventos de reversão a tratar | Pegadinha |
|---|---|---|
| **Hotmart** (v2.0.0) | `PURCHASE_REFUNDED`, `PURCHASE_CHARGEBACK`, `PURCHASE_CANCELED`, `PURCHASE_EXPIRED`, `PURCHASE_DELAYED` (campo `event`); `PURCHASE_PROTEST` indica contestação aberta (https://developers.hotmart.com/docs/pt-BR/2.0.0/webhook/purchase-webhook/) | `PURCHASE_COMPLETE` marca fim da garantia, **não** é "pagou agora"; não use como liberação. Política (revogar em `PURCHASE_PROTEST` ou só em `…_CHARGEBACK`): decisão de negócio — documente |
| **Kiwify** | `order_refunded` (`refunded`), `chargeback` (`chargedback`), `subscription_canceled`; `order_rejected` (`refused`) (https://docs.kiwify.com.br/api-reference/webhooks/receiving.md) | Reembolso/chargeback de assinatura **cancela a assinatura sozinha**. No **chargeback, `customer_access` não é zerado** (`access_until` continua no fim do período pago): **revogue pelo evento `chargeback`**. `subscription_canceled` pode chegar 2x e **o período já pago continua valendo** (`access_until`) — não corte o acesso na hora do cancelamento comum |
| **Eduzz** | Fatura reembolsada, chargeback, cancelada, aguardando reembolso, expirada (páginas `myeduzz-invoice-refunded`, `-chargeback`, `-canceled`, `-waiting-refund`, `-expired`; lista em https://developers.eduzz.com/docs/webhook) | Distinguir `waiting-refund` (pedido de reembolso em andamento) de `refunded` (concluído) — política documentada |
| **Pagar.me** | `charge.refunded`, `order.canceled`, `order.payment_failed`, `charge.payment_failed`, `subscription.canceled`, `checkout.canceled` (link expirado) (https://docs.pagar.me/docs/webhooks.md) | Liberar em `order.paid` (a própria doc mapeia "Liberar pedido"); `charge.pending` não é pagamento |
| **Asaas** | `PAYMENT_REFUNDED`, `PAYMENT_PARTIALLY_REFUNDED`, `PAYMENT_REFUND_IN_PROGRESS`, `PAYMENT_CHARGEBACK_REQUESTED`, `PAYMENT_CHARGEBACK_DISPUTE`, `PAYMENT_AWAITING_CHARGEBACK_REVERSAL`, `PAYMENT_DELETED`, `PAYMENT_RECEIVED_IN_CASH_UNDONE`, `PAYMENT_REPROVED_BY_RISK_ANALYSIS` (https://docs.asaas.com/docs/webhook-para-cobrancas.md) | Estorno **parcial** (`PARTIALLY_REFUNDED`) exige regra de negócio (revogar só se passar de X%); `PAYMENT_CONFIRMED` x `PAYMENT_RECEIVED` têm significados diferentes por meio de pagamento — qual libera: `[conferir na documentação oficial do Asaas]` |
| **Mercado Pago** | Pagamento com status de estorno/chargeback pela API (`GET /v1/payments/{id}`) e tópico de chargebacks (`GET /v1/chargebacks/{id}`) (https://www.mercadopago.com.br/developers/pt/docs/your-integrations/notifications/webhooks) | Notificação de **QR Code não é assinada** — sempre reconsultar |
| **Stripe** | `charge.refunded`, `charge.dispute.created`, `customer.subscription.deleted` | Eventos podem chegar fora de ordem: não use `created` para ordenar; use o estado atual na API |

Se o código não tiver NENHUMA verificação para a plataforma usada -> CRÍTICO (W1). Se só verifica token mas não reconsulta nem confere valor/produto -> ALTO (W1b). Detalhes em `webhooks.md`.

## Pix (cobrança, confirmação, devolução, chave)

O Pix liquida na hora e **não tem "chargeback" de cartão**, mas tem **devolução** e o **MED** — e quem confirma "pago" pela tela do cliente ou pelo valor errado perde dinheiro. Fontes oficiais do Banco Central: API Pix (https://github.com/bacen/pix-api, `openapi.yaml` v2.11.0-rc1), Manual de Padrões para Iniciação do Pix v2.10.0 (https://www.bcb.gov.br/content/estabilidadefinanceira/pix/Regulamento_Pix/II_ManualdePadroesparaIniciacaodoPix.pdf) e Guia de implementação do MED v4.4 (https://www.bcb.gov.br/content/estabilidadefinanceira/pix/Guia_MED.pdf) (fonte oficial conferida em 2026-12-12).

| Check | Severidade |
|---|---|
| **Tela "Pix pago" do navegador libera acesso** (qualquer retorno JS do checkout, `onPaid`, polling cujo resultado decide). O "pago" só vale com **webhook autenticado + reconsulta** (W1/W9) | CRÍTICO |
| **Devolução (estorno) de Pix não revoga acesso**. A API Pix do BCB avisa o webhook também "sempre que uma devolução associada a um Pix atinja um status final: `DEVOLVIDO` ou `NAO_REALIZADO`" — trate `DEVOLVIDO` como reversão; a janela de devolução é de **90 dias** desde a liquidação (`CobPayloadOperacaoInvalida` na especificação). Gateways nomeiam o evento de outro jeito: mapear o do seu | ALTO |
| **MED (Mecanismo Especial de Devolução)**: o dinheiro de um Pix pode ser **recolhido depois** por suspeita de fraude ou falha operacional (natureza `MED_FRAUDE` / `MED_OPERACIONAL` na API). O Guia MED v4.4 (vigente desde 01/09/2026) fixa **80 dias** para contestação conforme o caso (o prazo do pagador conta da transação original; o do recebedor, da devolução do MED) — a Instrução Normativa BCB 766 atualizou o manual do DICT. Consequência: sem tratar a reversão, o aluno mantém o curso depois do dinheiro sair. Tratar como `refunded` | ALTO |
| **Valor/`txid` não conferidos na confirmação**: comparar `valor` recebido com `valor.original` do pedido e o `txid` com o gerado para **aquele** pedido (campo `txid`: 26 a 35 caracteres alfanuméricos na cobrança imediata). Pix a menor/maior ou de outro `txid` não libera. Em Pix **estático**, o `txid` é opcional e limitado a 25 caracteres — sem ele não há como conciliar por pedido | ALTO |
| **Usar QR Code estático (chave copia-e-cola fixa) como cobrança de produto** — o BCB define que no QR estático "todos os dados" estão contidos no próprio código, o `txid` é opcional (EMV 62-05) e o valor pode vir em branco: o pagador paga qualquer valor, quantas vezes quiser, e você concilia na mão. Para venda online use **QR dinâmico** (`cob`, 1 pedido = 1 `txid`) | ALTO |
| **Expiração do QR dinâmico ignorada**: `calendario.expiracao` (segundos; padrão **86400 = 24 h** na API Pix) deve ser curta para o seu caso (ex.: 15–60 min para checkout), e o pedido expirado/cancelado não pode liberar acesso se o dinheiro chegar tarde (evento tardio → tratar como pagamento sem pedido ativo: reembolsar ou reativar com regra explícita). A API Pix deixa a cargo do PSP responder com erro ou servir a cobrança expirada | MÉDIO |
| **Mesmo `txid`/QR reutilizado entre pedidos ou clientes** (ou `txid` previsível/sequencial) | ALTO |
| **Confirmação por valor sem `txid`** ("chegou R$ 97 do João, deve ser o pedido do João") | ALTO |
| **Webhook do PSP**: o webhook da API Pix do BCB é protegido por **mTLS** na camada do PSP; no seu receptor valem as regras de `webhooks.md` (assinatura/token do gateway que você usa, reconsulta). Não existe "webhook Pix" sem alguma autenticação | CRÍTICO se nenhuma (W1) |
| **Exposição da chave Pix**: chave CPF/CNPJ/e-mail/telefone em QR estático, página pública ou rodapé revela dado pessoal a quem lê e facilita golpe de falso comprovante; preferir **chave aleatória** (a especificação do BCB usa exemplos com chave aleatória) e QR dinâmico por pedido. Nunca expor `client_id`/`client_secret`/certificado do PSP no front | MÉDIO |
| **Comprovante/print enviado pelo cliente aceito como prova** (WhatsApp, e-mail, campo "anexar comprovante") | ALTO |
| Pix sem proteção de CPF batido (qualquer um gera cobrança em nome de qualquer um) | ALTO |

Código — conferência na confirmação (depois do webhook autenticado e da reconsulta):
```ts
// pagamento Pix reconsultado na API do PSP/gateway
const ok =
  pix.status === 'CONCLUIDA' &&
  pix.txid === pedido.txid &&                                   // este QR é DESTE pedido
  toCentavos(pix.valor) === pedido.totalEmCentavos &&           // nem a menos, nem a mais
  pedido.status === 'aguardando_pagamento' &&                   // pedido ainda ativo
  new Date(pix.horario) <= pedido.expiraEm                      // pago dentro da validade; senão fluxo de exceção
if (!ok) return marcarParaRevisao(pedido, pix)
// reversão: evento de devolução com status DEVOLVIDO → revogarAcesso(pedido)
```

## Confirmação dinâmica

Este arquivo cobre análise estática (ler o código). O **MODO C** da skill testa estes itens de verdade, em **ambiente de teste/sandbox** (nunca em produção com cartão real): ver `references/testes-ativos.md` e `scripts/testar-ataques.py`. Ele tenta: enviar preço e quantidade adulterados (`preco`), trocar `price_id` (`troca_de_produto`), aplicar cupom inventado (`cupom_falso`), repetir o cupom no carrinho (`cupom_repetido`), reusar cupom de uso único em pedidos seguidos (`cupom_reuso`) e simultâneos (`cupom_corrida`), abrir a página de obrigado com `?status=approved` sem pagar (`pagina_de_obrigado`), mandar aviso de pagamento forjado (`webhook_falso`), reenviar um aviso válido (`webhook_repetido`) e abrir o pedido de outro cliente (`idor`). Moeda adulterada, cupom expirado e reembolso que não revoga acesso continuam como teste manual guiado. Achado estático "provável" vira "confirmado" quando o MODO C reproduz.

## Antipadrões

- Preço ou desconto em campo `hidden` "porque o front já calcula"
- `price_data.unit_amount = req.body.amount` (Stripe) / `transaction_amount: req.body.valor` (MP)
- Cupom checado com `if (cupom === 'BLACK50')` no JavaScript do navegador
- Ler contador de uso do cupom e atualizar em outra query (janela de corrida)
- Liberar curso na rota de sucesso/obrigado
- Antipadrões de webhook (URL "secreta", dedup por ID local, 500 em duplicado, 2xx antes de gravar): ver `references/webhooks.md`
- Aceitar "comprovante de Pix" (print/PDF) enviado pelo cliente como prova de pagamento
- Cobrar produto digital por QR Code Pix **estático** e conciliar na mão
- Salvar cartão no banco; trial sem autorização de R$ 0; tax fixo para tudo
- Esquecer de revogar acesso no reembolso/chargeback/devolução Pix/MED

## Como explicar ao usuário leigo

- **Adulteração de preço** [o comprador muda o número do preço antes de clicar em comprar] — é como deixar o cliente escrever o próprio preço na etiqueta e o caixa aceitar sem olhar a tabela.
- **Recalcular no servidor** [o seu sistema ignora o preço que veio da tela e busca o preço certo na sua lista] — o caixa sempre consulta a tabela oficial, não a etiqueta que o cliente trouxe.
- **Race condition / corrida** [vários pedidos chegam no mesmo instante e todos passam antes do contador atualizar] — 20 pessoas entram ao mesmo tempo pela porta onde só cabia 1, porque o porteiro só anota depois que todo mundo passou.
- **UPDATE atômico** [o banco confere e anota o uso numa única operação, sem brecha] — o porteiro carimba a mão no mesmo movimento em que deixa passar.
- **Webhook** [aviso automático que a Hotmart/Stripe manda pro seu sistema dizendo "esse pagamento foi aprovado"] — é o extrato do banco, não o comprovante que o cliente mostra.
- **Assinatura do webhook / hottok** [uma senha que só você e a plataforma sabem, que prova que o aviso veio dela] — é a assinatura do gerente no cheque; sem ela, qualquer um escreve "pago".
- **Página de obrigado liberando acesso** — é entregar o produto porque o cliente disse "já paguei", sem olhar o extrato.
- **Idempotência** [o mesmo aviso chegando duas vezes conta como uma só] — carimbo de "já pago" na comanda, para não cobrar nem entregar duas vezes.
- **QR Code Pix dinâmico x estático** [o dinâmico é um boleto de uso único, com valor, prazo e número do pedido; o estático é a "plaquinha" da chave, que aceita qualquer valor a qualquer hora] — para vender online, sempre o dinâmico.
- **Devolução de Pix / MED** [o banco pode puxar o dinheiro de volta depois de um Pix, por fraude ou erro] — é como o cheque que "volta": se o dinheiro voltou, o acesso ao curso tem que voltar também.
- **`txid`** [o número do pedido dentro do Pix] — sem ele, você olha o extrato e não sabe de quem foi o pagamento.
- **PCI** [regras de segurança obrigatórias para quem mexe com cartão] — se o cartão passa pelo seu servidor, você vira responsável pelo cofre inteiro; usando o formulário da plataforma, o cofre é dela.
- **Reconciliação** [conferir se o que o sistema diz que vendeu bate com o que caiu na conta] — fechar o caixa no fim do dia.

## Fontes

- Stripe Docs: Idempotent requests, Checkout/Elements, Radar, Tax (webhooks: ver `references/webhooks.md`)
- Banco Central do Brasil — API Pix (https://github.com/bacen/pix-api: webhook, `calendario.expiracao` padrão 86400 s, `txid`, janela de devolução de 90 dias, naturezas `MED_FRAUDE`/`MED_OPERACIONAL`); Manual de Padrões para Iniciação do Pix v2.10.0 (QR estático x dinâmico, `txid`); Guia de implementação do MED v4.4 (prazo de 80 dias) — fonte oficial conferida em 2026-12-12
- PCI Security Standards Council — PCI-DSS v4.0 (SAQ A / A-EP / D)
- OWASP Top 10 2021 (A01, A04); OWASP API Security Top 10 2023 (API1 BOLA, API6 Unrestricted Access to Sensitive Business Flows)
- OWASP Web Security Testing Guide — 4.10 Business Logic Testing
- PortSwigger Web Security Academy — Business logic vulnerabilities; Race conditions (limit overrun)
- PostgreSQL Docs — UPDATE ... RETURNING, constraints UNIQUE, transações
- Documentação oficial de webhooks/postback de Hotmart, Kiwify, Eduzz, Mercado Pago, Pagar.me e Asaas: links e detalhes em `references/webhooks.md` (única fonte da mecânica); eventos de reversão por plataforma conferidos nas mesmas páginas em 2026-12-12
- Estudo-base 06 (Família Produto) — seção Pagamentos + Tax + Reconciliação

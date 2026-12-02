# Pagamentos, checkout e fraude de lógica de negócio

> Consultado por: auditor-produto. Fonte: estudo-base 06 + Stripe Docs (webhooks, idempotency, Checkout, Radar), PCI-DSS v4.0 (PCI SSC), OWASP Top 10 (A01 Broken Access Control, A04 Insecure Design), OWASP API Security Top 10 2023 (API6 Unrestricted Access to Sensitive Business Flows), OWASP WSTG (Business Logic Testing), PortSwigger Web Security Academy (Business logic vulnerabilities, Race conditions), docs oficiais de webhook de Hotmart, Kiwify, Eduzz, Mercado Pago, Pagar.me, Asaas.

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

**Confirmação de pagamento:**
- grep: `searchParams.get\(['"](status|collection_status|payment_status)['"]\)` / `req\.query\.status` liberando acesso
- rota `/obrigado`, `/success`, `/thank-you` que chama `grantAccess`, `liberarAcesso`, `enroll`, `update ... paid = true`
- webhook sem `constructEvent`, `createHmac`, `timingSafeEqual`, ou sem comparação de token
- `express.json()` antes da rota de webhook Stripe (quebra a verificação, que precisa do corpo cru: `express.raw`)
- ausência de tabela/índice de eventos processados (`processed_events`, `webhook_events` com `UNIQUE(event_id)`)
- handler de `refund`, `chargeback`, `charge.dispute.created`, `subscription.deleted`, `canceled` inexistente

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
| Total do pedido não conferido contra o valor efetivamente pago no webhook | ALTO |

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
| Webhook sem verificação de assinatura/token | CRÍTICO |
| Webhook sem idempotência (mesmo `event.id` processado 2x libera 2x, credita 2x, envia 2 acessos) | CRÍTICO |
| Criação de cobrança/pedido sem idempotency key (retry = cobrança duplicada) | CRÍTICO |
| Reembolso/chargeback não revoga acesso | ALTO |
| Webhook aceita evento de outro produto/conta (não confere `product_id`, valor, moeda, conta) | ALTO |
| Sem retry com backoff / handler responde 200 antes de gravar | MÉDIO |
| Sem tratamento de PIX/boleto expirado (pedido fica "pendente" e libera depois) | MÉDIO |

### 4. Operação financeira
| Check | Severidade |
|---|---|
| Dados de cartão tocam seu servidor (não usa Elements/Checkout/iframe do PSP) | CRÍTICO (PCI scope completo) |
| Cartão ou CVV salvo no banco | CRÍTICO |
| Reconciliação ausente (PSP x banco x ledger interno) | ALTO |
| PIX sem proteção de CPF batido (qualquer um gera cobrança em nome de qualquer um) | ALTO |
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

**Webhook: verificar, deduplicar, conferir, só então liberar:**
```ts
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const evento = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], SEGREDO); // lança se falso
  const novo = await db.query('INSERT INTO eventos_processados(event_id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING 1', [evento.id]);
  if (!novo.rowCount) return res.sendStatus(200);       // ja processado
  // conferir valor pago, moeda e produto contra o pedido salvo antes de liberar
  await liberarAcessoSeConfere(evento);
  res.sendStatus(200);
});
```
Página de obrigado só **lê** o status do pedido no banco ("estamos confirmando seu pagamento") — nunca grava.

## Plataformas brasileiras e PSPs

Regra comum a todas: **(a)** verificar a autenticidade do webhook com o mecanismo da plataforma, comparando em tempo constante (`crypto.timingSafeEqual`); **(b)** deduplicar pelo ID da transação/evento; **(c)** conferir produto, valor, moeda e status; **(d)** quando a plataforma oferecer API de consulta, **reconsultar a transação pelo ID** antes de liberar — isso neutraliza webhook forjado mesmo se a verificação falhar; **(e)** tratar eventos de reembolso, chargeback, cancelamento e assinatura cancelada revogando acesso.

| Plataforma | O que verificar (confirmar nomes exatos na doc oficial da versão em uso) |
|---|---|
| **Stripe** | Header `Stripe-Signature` validado com `stripe.webhooks.constructEvent` usando o corpo cru e o segredo `whsec_...` do endpoint; tolerância de timestamp (anti-replay); `Idempotency-Key` nas criações. |
| **Hotmart** | Token **hottok** que a Hotmart envia a cada notificação: comparar com o hottok da sua conta guardado em variável de ambiente. Conferir na doc oficial em qual campo/header ele chega na versão de webhook configurada. Conferir `product.id` e status da compra. |
| **Kiwify** | Webhook com token/assinatura configurado no painel. Conferir na doc oficial como a assinatura é enviada e calculada; validar antes de processar; conferir produto e status. |
| **Eduzz** | Notificação com chave/token de origem configurável. Conferir na doc oficial o mecanismo atual de autenticação do postback; preferir reconsultar a fatura pela API. |
| **Mercado Pago** | Notificações trazem assinatura HMAC verificável com a chave secreta do painel (conferir formato na doc oficial). Padrão recomendado: receber o ID e **buscar o pagamento na API** (`/v1/payments/{id}`) antes de liberar. Nunca confiar em `collection_status` da URL de retorno. |
| **Pagar.me** | Assinatura do postback/webhook verificável (conferir na doc oficial da versão v4/v5 qual header e algoritmo); reconsultar o pedido pela API. |
| **Asaas** | Token de autenticação de webhook definido por você no painel e enviado no request; comparar com o valor guardado. Conferir na doc oficial o nome do header. |

Se o código não tiver NENHUMA verificação para a plataforma usada -> CRÍTICO. Se só verifica token mas não reconsulta nem confere valor/produto -> ALTO.

## Confirmação dinâmica

Este arquivo cobre análise estática (ler o código). O **MODO C** da skill testa os itens 1 a 3 de verdade, em **ambiente de teste/sandbox** (nunca em produção com cartão real): ver `references/testes-ativos.md` e `scripts/testar-ataques.py`. Ele tenta: enviar preço/quantidade/moeda adulterados, trocar `price_id`, aplicar cupom inexistente/expirado/empilhado, disparar ~20 pedidos simultâneos com o mesmo cupom de uso único, abrir a página de obrigado com `?status=approved` sem pagar, e reenviar o mesmo evento de webhook (com e sem assinatura válida). Achado estático "provável" vira "confirmado" quando o MODO C reproduz.

## Antipadrões

- Preço ou desconto em campo `hidden` "porque o front já calcula"
- `price_data.unit_amount = req.body.amount` (Stripe) / `transaction_amount: req.body.valor` (MP)
- Cupom checado com `if (cupom === 'BLACK50')` no JavaScript do navegador
- Ler contador de uso do cupom e atualizar em outra query (janela de corrida)
- Liberar curso na rota de sucesso/obrigado
- Webhook "secreto" só porque a URL é difícil de adivinhar (security by obscurity)
- Idempotência por `request_id` local em vez do `event.id` do provedor
- Responder 500 em evento duplicado (o PSP reenvia em loop) ou 200 antes de gravar
- Salvar cartão no banco; trial sem autorização de R$ 0; tax fixo para tudo
- Esquecer de revogar acesso no reembolso/chargeback

## Como explicar ao usuário leigo

- **Adulteração de preço** [o comprador muda o número do preço antes de clicar em comprar] — é como deixar o cliente escrever o próprio preço na etiqueta e o caixa aceitar sem olhar a tabela.
- **Recalcular no servidor** [o seu sistema ignora o preço que veio da tela e busca o preço certo na sua lista] — o caixa sempre consulta a tabela oficial, não a etiqueta que o cliente trouxe.
- **Race condition / corrida** [vários pedidos chegam no mesmo instante e todos passam antes do contador atualizar] — 20 pessoas entram ao mesmo tempo pela porta onde só cabia 1, porque o porteiro só anota depois que todo mundo passou.
- **UPDATE atômico** [o banco confere e anota o uso numa única operação, sem brecha] — o porteiro carimba a mão no mesmo movimento em que deixa passar.
- **Webhook** [aviso automático que a Hotmart/Stripe manda pro seu sistema dizendo "esse pagamento foi aprovado"] — é o extrato do banco, não o comprovante que o cliente mostra.
- **Assinatura do webhook / hottok** [uma senha que só você e a plataforma sabem, que prova que o aviso veio dela] — é a assinatura do gerente no cheque; sem ela, qualquer um escreve "pago".
- **Página de obrigado liberando acesso** — é entregar o produto porque o cliente disse "já paguei", sem olhar o extrato.
- **Idempotência** [o mesmo aviso chegando duas vezes conta como uma só] — carimbo de "já pago" na comanda, para não cobrar nem entregar duas vezes.
- **PCI** [regras de segurança obrigatórias para quem mexe com cartão] — se o cartão passa pelo seu servidor, você vira responsável pelo cofre inteiro; usando o formulário da plataforma, o cofre é dela.
- **Reconciliação** [conferir se o que o sistema diz que vendeu bate com o que caiu na conta] — fechar o caixa no fim do dia.

## Fontes

- Stripe Docs: Webhooks (signature verification, best practices), Idempotent requests, Checkout/Elements, Radar, Tax
- PCI Security Standards Council — PCI-DSS v4.0 (SAQ A / A-EP / D)
- OWASP Top 10 2021 (A01, A04); OWASP API Security Top 10 2023 (API1 BOLA, API6 Unrestricted Access to Sensitive Business Flows)
- OWASP Web Security Testing Guide — 4.10 Business Logic Testing
- PortSwigger Web Security Academy — Business logic vulnerabilities; Race conditions (limit overrun)
- PostgreSQL Docs — UPDATE ... RETURNING, constraints UNIQUE, transações
- Documentação oficial de webhooks/postback: Hotmart Developers, Kiwify, Eduzz, Mercado Pago Developers, Pagar.me, Asaas
- Estudo-base 06 (Família Produto) — seção Pagamentos + Tax + Reconciliação

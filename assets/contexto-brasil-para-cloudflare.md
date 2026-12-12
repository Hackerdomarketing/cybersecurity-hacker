# Security context: plataformas brasileiras de venda e pagamento

<!--
Arquivo de contexto para a skill de auditoria do Cloudflare (formato de ORG-CONTEXT-TEMPLATE.md dela).
scripts/gerar-mapa-de-ameacas.py copia para .security-audit/context.md do projeto só os temas das plataformas que o
projeto usa. Cada tema é entregue só ao revisor cujo código usa as palavras da linha Signals:, no máximo 2 KB por
pedaço. Fonte dos fatos: references/webhooks.md e references/pagamentos.md desta skill (conferidos em fonte oficial;
itens marcados "conferir" estão em aberto lá). Mudou um fato lá? Mude aqui também.
-->

## Hotmart webhook (postback)
Signals: hotmart, hottok
- Hotmart signs nothing: webhook 2.0.0 sends a static token in the header X-HOTMART-HOTTOK. Is it compared with the account hottok from an environment variable, in constant time, before any state change?
- The token never expires and carries no timestamp, so a captured postback can be replayed. Is each event deduplicated by its id, and is the purchase re-read from the Hotmart API before access is granted?

## Kiwify webhook
Signals: kiwify
- Kiwify sends HMAC-SHA1 (hex) of the raw body in the query string ?signature=, keyed with the webhook token; the token itself is never sent. Is the HMAC computed over the raw bytes, not over re-serialized JSON?
- No timestamp is signed. Is the event deduplicated by order_id plus webhook_event_type?

## Eduzz webhook
Signals: eduzz, myeduzz
- Eduzz sends HMAC-SHA256 of the raw body in the header x-signature. Is it checked before any state change, with a non-empty key?

## Mercado Pago notification
Signals: mercadopago, mercado_pago, x_signature, x_request_id
- Mercado Pago sends x-signature as ts=<unix>,v1=<hmac> (HMAC-SHA256, hex) over the manifest id:<data.id>;request-id:<x-request-id>;ts:<ts>; (pairs without a value are left out); data.id comes in the query string. Is the manifest built exactly so, and is ts checked against a time window?
- Is the payment status read from GET /v1/payments/{id} instead of trusting the notification body?

## Asaas webhook
Signals: asaas, asaas_access_token
- Asaas sends a static authToken in the header asaas-access-token on every notification. Is it compared in constant time, and is it different from the Asaas API key?
- PAYMENT_REFUNDED, PAYMENT_CHARGEBACK_REQUESTED and PAYMENT_DELETED must revoke access. Does the handler do that?

## Pagar.me webhook
Signals: pagarme, pagar_me
- The official v5 guides do not state the signature header or algorithm. Which check does this code apply, and where does its secret come from?

## Pix charge and confirmation
Signals: pix, txid, e2eid, end_to_end, qrcode, qr_code, copia_e_cola
- A Pix order is paid only when the received txid is the one created for this order and the received amount equals valor.original. Does the code confirm by amount or by the payer name alone?
- A static QR code carries no fixed amount and an optional txid. Is a static key or QR used to sell a product?
- A Pix refund (status DEVOLVIDO) or a MED return can take the money back later. Does it revoke access?

## Price and coupon in checkout
Signals: checkout, cupom, coupon, desconto, discount, preco, price, carrinho, cart, pedido, order
- The price, quantity and discount of an order must come from the server catalog, never from the browser. Does any amount in this code come from the request body?
- A coupon must exist, be active, belong to this product and user, and respect its usage limit under concurrent requests (unique constraint or atomic update). Is the usage counted inside the same transaction as the order?
- A thank-you or success page must not grant access by itself: access follows the confirmed payment.

## WhatsApp messaging
Signals: whatsapp, z_api, zapi, evolution, wa_me, cloud_api
- Unofficial APIs (Z-API, Evolution API) call the app with their own webhooks; how the provider proves that a call is theirs is not confirmed in our sources. What does this handler check before it acts on a message, and can anyone on the internet send the same request?
- Meta Cloud API webhooks carry X-Hub-Signature-256 (HMAC-SHA256 of the raw body with the app secret). Is it checked?

## Brazilian personal data (LGPD)
Signals: cpf, cnpj, rg, lgpd, titular, consentimento
- CPF and similar identifiers are personal data under LGPD. Do logs, analytics events, URLs or error messages carry them in clear text?

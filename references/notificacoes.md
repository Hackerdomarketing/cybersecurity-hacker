# Notificações (push FCM/APNs, email transacional, SMS)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + FCM e APNs docs oficiais, Twilio (Verify, Anti-Fraud, Messaging Compliance/10DLC), OWASP Mass Notification Cheat Sheet, RFC 8058, LGPD (Lei 13.709/2018), CAN-SPAM, Google/Yahoo Sender Guidelines (fev/2024).

## Princípio operacional

**Notificação é canal de alto custo de reputação e baixo custo de envio — assimetria perigosa.** Push é grátis, mas abuso faz o usuário desinstalar; SMS custa dinheiro real e é o vetor preferido de fraude (SMS pumping); email orquestrado herda os problemas de deliverability de `dns-email.md` e os amplifica no volume. Compliance (LGPD/GDPR/CAN-SPAM) exige opt-in granular e descadastro fácil. Todo endpoint que dispara notificação é um endpoint que o atacante pode usar para gastar seu dinheiro ou queimar seu domínio.

## O que procurar no código

- Push: `firebase-admin` (`messaging().send`, `sendToTopic`, `sendMulticast`), `apn`/`@parse/node-apn`, `expo-server-sdk`, `web-push`, OneSignal
- Email: `@sendgrid/mail`, `postmark`, `mailgun.js`, `@aws-sdk/client-ses`, `resend`, `nodemailer`; templates (`*.hbs`, `*.mjml`, `react-email`)
- SMS: `twilio`, Zenvia, Vonage, AWS SNS
- Webhooks de status: rotas `/webhooks/sendgrid`, `/bounce`, `/twilio/status`

```bash
grep -rnE "SG\.[A-Za-z0-9_-]{20,}|AC[a-f0-9]{32}|SK[a-f0-9]{32}" --include='*.{js,ts,tsx,jsx,vue}' src app pages public
grep -rnE "NEXT_PUBLIC_.*(SENDGRID|TWILIO|POSTMARK|RESEND|FIREBASE_ADMIN)" .
grep -rnE "sendToTopic|topic:\s*['\"]" .                 # tópico global?
grep -rnE "condition:|'all'|\"all\"" .
grep -rnE "unsubscribe|List-Unsubscribe" .
grep -rnE "bounce|complaint|spamreport|Unregistered|registration-token-not-registered" .
grep -rnE "messages\.create\(|verify\.v2" .              # SMS direto vs Verify
grep -rnE "\{\{\s*\w+\s*\}\}" templates/ emails/         # placeholders
```

## Checks com severidade

| Check | Severidade |
|---|---|
| API key de SendGrid/Twilio/Postmark/Firebase Admin no frontend ou bundle público | CRÍTICO (cruza com `auditor-seguranca`) |
| SMS sem opt-in registrado | CRÍTICO em alguns países (multa) |
| Push sem isolamento por usuário (tópico global, `sendToTopic("all")` com conteúdo pessoal, token de outro usuário aceito) | ALTO |
| Sem rate limit em endpoint que dispara notificação (OTP, convite, "reenviar código", "esqueci senha") | ALTO (ver `api-gateway.md`) |
| SMS sem proteção anti-pumping (sem geo-block, sem CAPTCHA, sem velocity check por número/país) | ALTO |
| Email de marketing/transacional recorrente sem unsubscribe (link + `List-Unsubscribe-Post`, RFC 8058) | ALTO (LGPD + CAN-SPAM + regras Gmail/Yahoo) |
| Sem bounce/complaint handling (continua enviando para email/token morto) | ALTO |
| Dado sensível no payload de push (aparece na tela bloqueada) | ALTO |
| Transacional e marketing no mesmo domínio/IP/subuser | MÉDIO |
| OTP por SMS enviado "na mão" em vez de Verify API (sem proteção de fraude do provedor) | MÉDIO |
| APNs com certificado `.p12` legado em vez de token `.p8` (JWT) | BAIXO |
| Tokens FCM/APNs sem `device_id`/data de atualização, nunca limpos | BAIXO |
| Sem preference center / opt-in por tipo (transacional vs marketing) | MÉDIO |
| Sem audit log de envios | BAIXO |
| Template com placeholder não preenchido (`Olá {{nome}}`) | BAIXO |
| Push de teste em produção (`Title: Test 123`) | BAIXO |

## Padrão correto

```ts
// Push: sempre por token do próprio usuário, payload só com ID
const tokens = await db.tokensPush.findMany({ where: { usuarioId: pedido.usuarioId } });
await admin.messaging().sendEachForMulticast({
  tokens: tokens.map(t => t.token),
  notification: { title: "Seu pedido foi atualizado" },  // sem dado sensível
  data: { pedidoId: pedido.id },                         // app busca detalhe autenticado
});

// Webhook de erro FCM: remover token inválido
if (erro.code === "messaging/registration-token-not-registered") {
  await db.tokensPush.delete({ where: { token } });
}

// OTP: Verify API + rate limit por número antes
await limitar(`otp:${telefone}`, 3, "10 m");
await twilio.verify.v2.services(SERVICO).verifications.create({ to: telefone, channel: "sms" });
```

Email: cabeçalhos `List-Unsubscribe: <https://dominio.com/descadastro?t=...>` + `List-Unsubscribe-Post: List-Unsubscribe=One-Click`; webhook do provedor marca `bounce`/`spamreport` e suprime o endereço.

## Antipadrões

- Reusar token de push após reinstalação do app (vai para device errado ou falha em silêncio)
- "Welcome series" com vários emails em 24h — gatilho de denúncia de spam
- Confiar só no throttle do provedor: o atacante estoura a cota em minutos
- Webhook de bounce não processado — a lista apodrece e a reputação cai
- Descadastro que exige login ou SMS pago
- Misturar transacional e marketing: uma denúncia de spam derruba o email de "redefinir senha"
- Não distinguir "usuário desativou notificação no celular" de "token inválido"

## Como explicar ao usuário leigo

- **Opt-in** [a pessoa marcou "sim, quero receber"]. Sem esse registro, mandar SMS pode dar multa, como ligar para quem pediu para não ser incomodado.
- **Unsubscribe / descadastro em 1 clique** [botão "não quero mais" que funciona na hora]. Gmail e Yahoo passaram a exigir em envios em massa.
- **Bounce** [carta devolvida porque o endereço não existe mais]. Continuar mandando para endereços mortos faz o correio desconfiar de você.
- **SMS pumping** [golpista faz seu site disparar SMS em massa para números que dão lucro a ele]. A fatura chega para você.
- **Isolamento de push por usuário** [cada aviso vai para o celular do dono certo]. Sem isso, o aviso "seu exame ficou pronto" de um cliente aparece para todos.
- **Chave da SendGrid/Twilio no site** [deixar o talão de cheques da empresa no balcão]. Qualquer visitante pode mandar milhares de emails/SMS por sua conta.

## Fontes

- Firebase Cloud Messaging docs (tokens, erros, limite de payload 4KB)
- Apple APNs docs — Sending Notification Requests, token-based authentication (.p8)
- Twilio docs — Verify API, Anti-Fraud / SMS Pumping, Messaging Compliance (10DLC, toll-free verification), SHAKEN/STIR
- OWASP Mass Notification Cheat Sheet
- RFC 8058 (One-Click List-Unsubscribe); Google Gmail Sender Guidelines e Yahoo Sender Best Practices (fev/2024); M3AAWG
- LGPD (Lei 13.709/2018), GDPR, CAN-SPAM Act
- Estudo-base 05, domínio "Notificações"

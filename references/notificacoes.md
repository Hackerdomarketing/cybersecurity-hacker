# Notificações (WhatsApp, push FCM/APNs, email transacional, SMS)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + WhatsApp Business Platform / Meta docs oficiais (webhooks, Business Messaging Policy), docs oficiais da Z-API e da Evolution API, FCM e APNs docs oficiais, Twilio (Verify, Anti-Fraud, Messaging Compliance/10DLC), OWASP Mass Notification Cheat Sheet, RFC 8058, LGPD (Lei 13.709/2018), CAN-SPAM, Google/Yahoo Sender Guidelines (fev/2024).

## Princípio operacional

**Notificação é canal de alto custo de reputação e baixo custo de envio — assimetria perigosa.** Push é grátis, mas abuso faz o usuário desinstalar; SMS custa dinheiro real e é o vetor preferido de fraude (SMS pumping); email orquestrado herda os problemas de deliverability de `dns-email.md` e os amplifica no volume. Compliance (LGPD/GDPR/CAN-SPAM) exige opt-in granular e descadastro fácil. Todo endpoint que dispara notificação é um endpoint que o atacante pode usar para gastar seu dinheiro ou queimar seu domínio.

## O que procurar no código

- Push: `firebase-admin` (`messaging().send`, `sendToTopic`, `sendMulticast`), `apn`/`@parse/node-apn`, `expo-server-sdk`, `web-push`, OneSignal
- Email: `@sendgrid/mail`, `postmark`, `mailgun.js`, `@aws-sdk/client-ses`, `resend`, `nodemailer`; templates (`*.hbs`, `*.mjml`, `react-email`)
- SMS: `twilio`, Zenvia, Vonage, AWS SNS
- Webhooks de status: rotas `/webhooks/sendgrid`, `/bounce`, `/twilio/status`
- **WhatsApp (canal dominante no Brasil):** API oficial (`graph.facebook.com/.../messages`, `WHATSAPP_TOKEN`, `APP_SECRET`, `hub.verify_token`) ou API **não oficial** (`@whiskeysockets/baileys`/`baileys`, Z-API `api.z-api.io`, Evolution API `apikey`/`AUTHENTICATION_API_KEY`). Detalhes na seção "WhatsApp" abaixo.

```bash
grep -rnE "SG\.[A-Za-z0-9_-]{20,}|AC[a-f0-9]{32}|SK[a-f0-9]{32}" --include='*.{js,ts,tsx,jsx,vue}' src app pages public
grep -rnE "NEXT_PUBLIC_.*(SENDGRID|TWILIO|POSTMARK|RESEND|FIREBASE_ADMIN)" .
grep -rnE "sendToTopic|topic:\s*['\"]" .                 # tópico global?
grep -rnE "condition:|'all'|\"all\"" .
grep -rnE "unsubscribe|List-Unsubscribe" .
grep -rnE "bounce|complaint|spamreport|Unregistered|registration-token-not-registered" .
grep -rnE "messages\.create\(|verify\.v2" .              # SMS direto vs Verify
grep -rnE "\{\{\s*\w+\s*\}\}" templates/ emails/         # placeholders
# WhatsApp: oficial x não oficial, tokens, verificação de webhook
grep -rnE "graph\.facebook\.com|X-Hub-Signature-256|hub\.verify_token|hub\.challenge|APP_SECRET|WHATSAPP_(TOKEN|ACCESS)" src app pages 2>/dev/null
grep -rnE "baileys|whatsapp-web\.js|z-api\.io|Client-Token|evolution|AUTHENTICATION_API_KEY|apikey" src app docker-compose* .env* 2>/dev/null
grep -rnE "NEXT_PUBLIC_.*(WHATSAPP|ZAPI|Z_API|EVOLUTION|INSTANCE)" . 2>/dev/null          # token no front
grep -rnE "/instances/[A-Za-z0-9]+/token/[A-Za-z0-9]+" . --include='*.{js,ts,tsx,jsx,vue,html,json,md}' 2>/dev/null   # ID+token da Z-API na URL
grep -rnE "creds\.json|useMultiFileAuthState|auth_info|\.wwebjs_auth" . 2>/dev/null        # sessão do número (quem tem = assume a conta)
```

## Checks com severidade

| Check | Severidade |
|---|---|
| API key de SendGrid/Twilio/Postmark/Firebase Admin no frontend ou bundle público | CRÍTICO (cruza com `auditor-seguranca`) |
| SMS sem opt-in registrado | CRÍTICO em alguns países (multa) |
| Push sem isolamento por usuário (tópico global, `sendToTopic("all")` com conteúdo pessoal, token de outro usuário aceito) | ALTO |
| Sem rate limit em endpoint que dispara notificação (OTP, convite, "reenviar código", "esqueci senha") | ALTO; CRÍTICO quando dispara custo (SMS) — mesma regra de `api-gateway.md` |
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

## WhatsApp (API oficial da Meta x APIs não oficiais)

Para infoprodutor brasileiro o WhatsApp é o canal de venda, suporte e entrega. Duas famílias, com riscos diferentes. Tudo abaixo foi conferido nas documentações oficiais em 2026-12-12; onde a doc oficial não mostra o detalhe, está marcado `[conferir ...]`.

### A) WhatsApp Business Platform (Cloud API, oficial da Meta)

- **Verificação do endpoint (GET, uma vez ao cadastrar):** a Meta chama sua URL com `hub.mode=subscribe`, `hub.challenge` e `hub.verify_token`. Você deve (1) conferir que `hub.verify_token` é igual ao "Verify Token" que você definiu no painel do app e (2) responder com o valor de `hub.challenge`. (fonte oficial conferida em 2026-12-12: https://developers.facebook.com/docs/graph-api/webhooks/getting-started)
- **Autenticidade de cada evento (POST):** a Meta assina **todos** os payloads com SHA256 e envia no cabeçalho **`X-Hub-Signature-256`** com prefixo `sha256=`; gere a assinatura do **corpo cru** com o **App Secret** do app e compare com o que vem depois de `sha256=`. A doc diz "você não precisa validar, mas deveria" — **para nós, validar é obrigatório**. (mesma fonte oficial). O `verify_token` **não** autentica eventos: só vale no handshake do GET.
- **Resposta e reenvio:** responda `200 OK`; se falhar, a Meta reenvia "imediatamente e depois algumas vezes com frequência decrescente nas próximas **36 horas**" e **descarta** depois disso — a própria doc manda o seu servidor **deduplicar**. Eventos vêm em lote (até 1000 atualizações; "não dá para garantir lote"): processe cada item individualmente, deduplicando por `messages[].id` / `statuses[].id`. Não há como consultar o histórico de webhooks depois: **persista o que importa**. (mesma fonte)
- **Endurecimento extra:** a Meta suporta **mTLS** para webhooks (https://developers.facebook.com/docs/whatsapp/cloud-api/guides/set-up-webhooks) e publica a lista de IPs dos servidores de webhook (consulta por AS32934). IP/mTLS são camadas **extras**, não substituem a assinatura (os IPs mudam).
- **Opt-in e janela de 24 h (política oficial):** só é permitido contatar quem (a) forneceu o número ou usuário e (b) deu **permissão de opt-in** confirmando que quer receber mensagens/ligações; **você** é responsável pelo método de opt-in e por cumprir a lei aplicável; é obrigatório **respeitar pedidos de bloqueio/parar** (on ou off WhatsApp). Conversas iniciadas pela empresa só com **Message Template aprovado**; resposta livre apenas dentro da **janela de 24 horas** aberta pela última mensagem do usuário; os usuários podem bloquear/denunciar e a plataforma **limita o volume** conforme o feedback. (fonte oficial conferida em 2026-12-12: https://www.whatsapp.com/legal/business-policy)
- **Segredos:** token de acesso e **App Secret** só no servidor/cofre — nunca em `NEXT_PUBLIC_*`, app mobile, front ou repositório; o App Secret vazado permite forjar webhooks "da Meta" para você.

### B) APIs não oficiais (Z-API, Evolution API, bibliotecas baseadas em WhatsApp Web como Baileys)

São soluções que conectam **um número comum** (leitura de QR Code), não a Cloud API. Funcionam, mas carregam riscos que o dono do negócio precisa saber:

- **Risco de banimento do número de vendas.** Os Termos de Serviço do WhatsApp proíbem "mensagens em massa, mensagens automáticas, discagem automática e semelhantes" e uso não pessoal sem autorização (fonte oficial conferida em 2026-12-12: https://www.whatsapp.com/legal/terms-of-service), e a política de negócio permite à Meta "limitar ou remover" o acesso de quem usa serviço que envia mensagens em escala de forma não autorizada. A **própria Z-API** documenta que o banimento depende de conteúdo (cita "boleto", "PIX" e "cartão" como palavras de maior risco), de **número novo enviando para muitos destinatários únicos** e de reuso de padrões, e que "apenas conectar um número novo pode gerar banimento" (https://developer.z-api.io/tips/blockednumbernew.md). Para quem vende por Pix/boleto, isso é o dia a dia. Baileys é uma biblioteca de código aberto para o protocolo do **WhatsApp Web** (https://github.com/WhiskeySockets/Baileys), não um produto da Meta. **Plano de contingência:** número reserva, base de contatos exportada do seu CRM (não só dentro do WhatsApp), e migração para a Cloud API quando o volume justificar.
- **Tomada de instância (instance takeover).** Na Z-API, o **ID da instância + token** vão na URL (`/instances/{id}/token/{token}/...`) e "qualquer pessoa que tiver essas informações poderá enviar mensagens em seu nome"; a doc manda chamar a API **só de servidor, nunca do front** (https://developer.z-api.io/security/introduction.md). Ela oferece o **Token de Segurança da Conta** (cabeçalho `Client-Token`), que **nasce desabilitado** e só protege depois de você clicar em "Ativar Token" (https://developer.z-api.io/security/client-token.md) — ativar é obrigatório para nós. Nas URLs com token: não logar a URL inteira (proxy, Sentry, access log) nem expor em erro. Quem consegue **ler o QR Code** ou a **sessão salva** (pasta/credenciais do Baileys/Evolution) vincula o número a outro aparelho e lê **todas as conversas**.
- **Evolution API (auto-hospedada).** A chave global é `AUTHENTICATION_API_KEY` ("chave da API usada para autenticação global"; nome do cabeçalho em que ela viaja: `[conferir na documentação oficial da Evolution API]`) e, por ser global, deve ser tratada como acesso administrativo a **todas** as instâncias; a doc oficial de variáveis traz um **valor de exemplo público** nessa variável, `CORS_ORIGIN` com padrão `*` e `AUTHENTICATION_EXPOSE_IN_FETCH_INSTANCES` com padrão `true` (https://docs.evolutionfoundation.com.br/evolution-api/configuration/env.md). Trocar a chave por valor longo e aleatório, restringir CORS, não expor a porta direto na internet (proxy reverso com TLS: https://docs.evolutionfoundation.com.br/evolution-api/install/nginx.md) e restringir por firewall/VPN são o mínimo.
- **Autenticidade do webhook.** A documentação oficial **consultada** da Z-API (https://developer.z-api.io/webhooks/introduction.md) e da Evolution (https://docs.evolutionfoundation.com.br/evolution-api/configuration/webhooks.md) descreve o envio de `POST` em JSON para a sua URL, **sem mostrar assinatura HMAC** nem cabeçalho de autenticação do emissor: `[conferir na documentação oficial da Z-API e da Evolution API se existe cabeçalho/segredo de webhook na versão em uso]`. Até confirmar, trate o webhook como **não autenticado**: URL com segredo aleatório longo no caminho (`/wa/<48 caracteres>`), checar `instanceId`/número de destino do payload contra os seus, allowlist de IP/rede quando possível, rate limit, e **nunca** executar ação sensível (liberar acesso, reembolsar, pagar comissão) só porque chegou uma mensagem/webhook — reconsultar a fonte da verdade (gateway de pagamento) como em `webhooks.md`.
- **LGPD (Lei 13.709/2018).** Conversa de WhatsApp é **dado pessoal** (telefone, nome, conteúdo, às vezes CPF/saúde/financeiro). Pontos práticos: base legal para tratar (art. 7º; o consentimento, quando usado, precisa ser por escrito ou outro meio que demonstre a vontade e, se escrito, em cláusula destacada — art. 8º e §1º); direitos do titular, como acesso e eliminação (art. 18); **medidas de segurança** técnicas e administrativas contra acesso não autorizado (art. 46); **comunicar incidente** (vazamento de conversas/instância tomada) à ANPD e ao titular quando houver risco ou dano relevante (art. 48) (fonte oficial conferida em 2026-12-12: https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm). Ao usar provedor terceiro (Z-API, hospedagem da Evolution, IA que lê conversas), o conteúdo passa por ele: contrato/DPA e aviso ao titular são tema do auditor-conformidade; aqui o que se audita é o **sintoma**: conversas em log aberto, backup de sessão sem criptografia, bucket de mídia público, chat exportado em planilha compartilhada.

### Checks com severidade (WhatsApp)

| Check | Severidade |
|---|---|
| Token/App Secret da Cloud API, ID+token da Z-API, `Client-Token`, `apikey` da Evolution ou sessão do número (`creds`, auth state) no front, bundle, app, repositório ou log | CRÍTICO |
| Webhook da Cloud API processado **sem** validar `X-Hub-Signature-256` (corpo cru + App Secret, comparação em tempo constante) — equivale a W1 em `webhooks.md` | CRÍTICO |
| Webhook de API não oficial **sem nenhuma** camada de autenticação (nem segredo no caminho, nem allowlist) disparando ação de negócio | CRÍTICO se libera produto/pagamento; ALTO nos demais casos |
| Liberar acesso/pedido/reembolso por **mensagem ou print recebido no WhatsApp** ("paguei") sem reconsultar o gateway | ALTO (CRÍTICO se libera produto) |
| Evolution API com `AUTHENTICATION_API_KEY` de exemplo/curta, exposta direto à internet, ou `CORS_ORIGIN=*` | CRÍTICO (administra todas as instâncias e lê todas as conversas) |
| Z-API sem "Token de Segurança da Conta" ativado | ALTO |
| `hub.verify_token` fraco, hardcoded no repositório ou igual ao App Secret | MÉDIO |
| Sem dedup por `messages[].id`/`statuses[].id` (a Meta reenvia por até 36 h) — W4 | ALTO |
| Disparo/lista sem **opt-in registrado** (quem, quando, de onde veio, texto aceito) — Cloud API exige; lista comprada/raspada | ALTO (CRÍTICO se lista comprada ou raspada) |
| Sem tratamento de pedido de parar/descadastro (palavra-chave "SAIR/PARAR" ignorada; contato continua na lista) | ALTO |
| Mensagem iniciada pela empresa fora da janela de 24 h sem template aprovado (ou tentativa de contornar a regra) | MÉDIO |
| API não oficial como **único** canal de venda/suporte em produção, sem número reserva, sem cópia da base de contatos e sem plano de migração | ALTO (risco de continuidade do negócio) |
| Envio em massa por API não oficial (muitos destinatários únicos, número novo, conteúdo com "Pix/boleto" repetido) | ALTO (banimento) |
| Conversas, mídias e telefones em log/banco/planilha/bucket sem controle de acesso e sem retenção definida (LGPD art. 46) | ALTO |
| Não existe plano de resposta a incidente (instância tomada, chave vazada) com revogação de token, desconexão do aparelho e notificação (LGPD art. 48) | MÉDIO |
| Conteúdo de conversa enviado a terceiros (IA, CRM, hospedagem) sem informar o titular/sem contrato | MÉDIO (cruza com auditor-conformidade) |

```ts
// Cloud API — GET de verificação + POST assinado (corpo cru!)
app.get('/wa/webhook', (req, res) => {
  if (req.query['hub.mode'] === 'subscribe' && igual(String(req.query['hub.verify_token']), process.env.WA_VERIFY_TOKEN!))
    return res.status(200).send(String(req.query['hub.challenge']))          // devolve só o challenge
  res.sendStatus(403)
})
app.post('/wa/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const recebido = String(req.headers['x-hub-signature-256'] ?? '').replace(/^sha256=/, '')
  const esperado = createHmac('sha256', process.env.WA_APP_SECRET!).update(req.body).digest('hex')   // App Secret, não o verify_token
  if (!igual(recebido, esperado)) return res.sendStatus(401)
  await salvarEventosComDedup(JSON.parse(req.body.toString('utf8')))          // dedup por messages[].id / statuses[].id; processar em fila
  res.sendStatus(200)                                                          // reenvio por até 36 h se falhar
})
```
Nota: a doc da Meta descreve a assinatura como "SHA256 gerada com o payload e o App Secret"; a implementação padrão é HMAC-SHA256 em hexadecimal do corpo cru com o App Secret como chave (conferir no exemplo oficial da versão em uso).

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
- **API oficial x não oficial do WhatsApp** [a oficial é o "balcão credenciado" da Meta; a não oficial é entrar pela porta dos fundos usando um número comum]. Funciona, mas o WhatsApp pode banir o número — e se esse número é o seu canal de vendas, a venda para.
- **Token da instância (Z-API/Evolution)** [a senha-mestra do seu número de WhatsApp]. Quem tiver essa senha manda mensagem como se fosse você e lê as conversas dos seus clientes.
- **Opt-in do WhatsApp** [o cliente disse "pode me chamar por aqui"]. Sem esse registro, você pode ser bloqueado/denunciado e perder o número; com lista comprada é pior ainda.

## Fontes

- Firebase Cloud Messaging docs (tokens, erros, limite de payload 4KB)
- Apple APNs docs — Sending Notification Requests, token-based authentication (.p8)
- Meta for Developers — Webhooks (verificação `hub.*`, `X-Hub-Signature-256`, retry 36 h, mTLS): https://developers.facebook.com/docs/graph-api/webhooks/getting-started e https://developers.facebook.com/docs/whatsapp/cloud-api/guides/set-up-webhooks
- WhatsApp Business Messaging Policy (opt-in, templates, janela de 24 h): https://www.whatsapp.com/legal/business-policy · WhatsApp Terms of Service (mensagens em massa/automáticas): https://www.whatsapp.com/legal/terms-of-service
- Z-API — Segurança (ID/Token, Client-Token), Bloqueios e Banimentos (2026), Webhooks: https://developer.z-api.io/security/introduction.md · https://developer.z-api.io/security/client-token.md · https://developer.z-api.io/tips/blockednumbernew.md · https://developer.z-api.io/webhooks/introduction.md
- Evolution API — Variáveis de ambiente e Webhooks: https://docs.evolutionfoundation.com.br/evolution-api/configuration/env.md · https://docs.evolutionfoundation.com.br/evolution-api/configuration/webhooks.md; Baileys: https://github.com/WhiskeySockets/Baileys
- LGPD (Lei 13.709/2018, arts. 7º, 8º, 18, 46, 48): https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm
- `references/webhooks.md` (mecânica de webhook: assinatura, dedup, reconsulta)
- Twilio docs — Verify API, Anti-Fraud / SMS Pumping, Messaging Compliance (10DLC, toll-free verification), SHAKEN/STIR
- OWASP Mass Notification Cheat Sheet
- RFC 8058 (One-Click List-Unsubscribe); Google Gmail Sender Guidelines e Yahoo Sender Best Practices (fev/2024); M3AAWG
- LGPD (Lei 13.709/2018), GDPR, CAN-SPAM Act
- Estudo-base 05, domínio "Notificações"

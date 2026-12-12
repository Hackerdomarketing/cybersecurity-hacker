# Estudo-base 05: Família Interface com o Mundo

**Última verificação: 2026-12-12 (correções pontuais; o restante reflete pesquisa de 2026-05)**

**Domínios cobertos:** DNS & Email Deliverability, API Gateway & Versionamento, Real-time (WebSocket/SSE/pub-sub), Notificações (push/SMS/email orquestrado), Processamento de Mídia
**Fontes consultadas:** RFCs (7208 SPF, 6376 DKIM, 8301 algoritmos DKIM, 9989 DMARC [obsoleta o RFC 7489 desde 2026-05], 8617 ARC, 6797 HSTS, 6455 WebSocket, 8594 Sunset, 9745 Deprecation), M3AAWG Sender BCP, Google Email sender guidelines, Microsoft Outlook sender requirements, Google Postmaster Tools, Microsoft SNDS, BIMI Group spec, OWASP (REST Security, WebSocket Security, File Upload, Webhook Security cheat sheets), AWS API Gateway docs, Kong, Apigee, FCM/APNS oficiais, Twilio anti-fraud + SHAKEN/STIR, ImageMagick CVE DB (CVE-2016-3714 ImageTragick e sucessores), ffmpeg docs e security advisories, EXIF/IPTC privacy literatura (EFF, Mozilla)
**Tier predominante:** Ouro (RFCs, CVEs oficiais, specs IETF) + Prata (M3AAWG, OWASP, vendors)

---

## Domínio: DNS E EMAIL DELIVERABILITY

### Princípio operacional

**Email não é "entregar mensagem", é "passar 3 portões de identidade" (SPF + DKIM + DMARC) e ainda convencer o filtro de reputação.** SPF autoriza IP, DKIM autoriza conteúdo via assinatura, DMARC alinha os dois ao domínio visível (`From:`) e diz o que fazer se falhar (a especificação vigente é o RFC 9989, publicado em 2026-05 como Proposed Standard, que obsoleta o RFC 7489 e o RFC 9091; conferido em 2026-12-12: https://datatracker.ietf.org/doc/html/rfc9989). BIMI só funciona com DMARC em `p=quarantine` ou `p=reject` (enforcement real). DNS continua sendo a superfície mais subestimada — sem DNSSEC e CAA, qualquer takeover de DNS quebra TUDO acima.

### Checks operacionais

- [ ] **SPF publicado** com `v=spf1 ... -all` (hard fail) ou `~all` (soft) — nunca `+all` ou ausência
- [ ] **SPF dentro do limite de 10 DNS lookups** (RFC 7208 §4.6.4) — usar `include:` com parcimônia, achatar quando passar
- [ ] **DKIM com chave RSA de 2048 bits** (mínimo normativo 1024, recomendado 2048: RFC 8301 §3.2 — "Signers MUST use RSA keys of at least 1024 bits" e "SHOULD use ... at least 2048"; o Google exige ≥ 1024 para Gmail e recomenda 2048) (conferido em 2026-12-12: https://www.rfc-editor.org/rfc/rfc8301.html e https://support.google.com/a/answer/81126). Correção histórica: o caso de 2012 (Zachary Harris, divulgado pela Wired e pelo US-CERT) envolveu chaves de **512 bits** (Google) e 768 bits (outros), fatoradas em horas; o CERT registra que RSA-768 e menores já foram fatoradas (https://kb.cert.org/vuls/id/268267, conferido em 2026-12-12). Isso não torna 1024 "quebrável" na prática hoje, mas 1024 é o piso e não é recomendado para chaves novas; rotacionar a cada 6-12 meses (prática comum, sem norma)
- [ ] **DKIM com seletor versionado** (`s1._domainkey`, `s2._domainkey`) para permitir rotação sem downtime
- [ ] **DMARC publicado** em `_dmarc.dominio.com` com `p=reject` ou no mínimo `p=quarantine` em produção
- [ ] **DMARC com `rua=`** (relatórios agregados) e idealmente `ruf=` (forense) para visibilidade de abuso
- [ ] **Alinhamento DMARC** (aspf/adkim) testado — `r` (relaxed) é comum, `s` (strict) para domínios bancários
- [ ] **BIMI configurado APENAS após DMARC enforcement** + logo SVG Tiny PS + VMC (Verified Mark Certificate) para Gmail/Apple
- [ ] **CAA records** publicados (`0 issue "letsencrypt.org"`) — restringe quem pode emitir certificado TLS para o domínio
- [ ] **DNSSEC ativo no domínio** (DS record no registrar + RRSIG nos registros) — previne cache poisoning e MITM em resolução
- [ ] **MTA-STS publicado** (`_mta-sts.dominio.com`) + TLS-RPT (`_smtp._tls.dominio.com`) para forçar TLS em SMTP inbound
- [ ] **Subdomínios órfãos** auditados (CNAMEs apontando para S3/Heroku/Azure deletados = subdomain takeover)
- [ ] **DNS rebinding mitigado** no app (validar `Host` header, bloquear respostas DNS para IPs privados/loopback em SSRF guards)
- [ ] **Wildcards DNS** evitados em zonas sensíveis (`*.dominio.com` facilita phishing interno)
- [ ] **Postmaster Tools (Google) e SNDS (Microsoft)** monitorados — bounce rate, spam complaint rate, IP reputation
- [ ] **Spam rate no Postmaster Tools < 0,10% e nunca atingir 0,30%** (exigência das diretrizes de remetente do Google/Gmail: "Keep spam rates ... below 0.10% and avoid ever reaching ... 0.30%"; conferido em 2026-12-12: https://support.google.com/a/answer/81126 — o valor não vem do M3AAWG). Bounce rate < 2% é regra de bolso de provedores de e-mail, sem fonte primária conferida
- [ ] **Lista de unsubscribe via List-Unsubscribe (RFC 8058)** com one-click POST (Gmail: mensagens de marketing e assinadas devem suportar one-click para quem envia mais de 5.000 mensagens/dia ao Gmail, com requisitos em vigor desde 2024-02-01 conforme a página do Google; Yahoo alinhou-se) (conferido em 2026-12-12: https://support.google.com/a/answer/81126)
- [ ] **Requisitos do Microsoft Outlook (consumer: outlook.com, hotmail.com, live.com) para quem envia > 5.000 e-mails/dia:** SPF e DKIM passando, DMARC com no mínimo `p=none` e alinhamento com SPF ou DKIM (de preferência ambos); a partir de 2025-05-05 a Microsoft passou a rotear mensagens de domínios não conformes para Junk, com rejeição (erro 550 5.7.515) prevista para etapa posterior — Safe Senders não contorna (conferido em 2026-12-12: https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730)
- [ ] **Aquecimento (warm-up) de IP** em envios novos — começar com volumes baixos e escalar 2x/dia
- [ ] **Feedback Loops (FBL)** registrados com Yahoo, Hotmail, AOL, Comcast para processar complaints
- [ ] **ARC (RFC 8617)** considerado para forwarders/mailing lists que quebram SPF/DKIM

### Antipadrões críticos

- SPF com `+all` ou múltiplos registros SPF (RFC 7208 permite apenas 1 — concatenar)
- DMARC em `p=none` permanente "para coletar dados" — vira apenas relatório, sem proteção; transicionar em ≤ 90 dias
- BIMI publicado sem DMARC enforcement — simplesmente é ignorado por Gmail/Apple
- Reutilizar mesma chave DKIM por anos sem rotação
- Hostname do remetente (PTR reverso) não casar com EHLO/HELO — fail em filtros estritos
- Ignorar relatórios DMARC RUA — toda anomalia de envio legítimo passa despercebida
- Confiar em "marca verificada no Gmail" sem VMC pago (DigiCert/Entrust)
- DNS sem DNSSEC em domínio crítico — comprometimento de registrar = redirect total

---

## Domínio: API GATEWAY, VERSIONAMENTO E DEPRECAÇÃO

### Princípio operacional

**API Gateway é o ponto único de controle de identidade, throttling, observabilidade e contrato.** Sem ele, autenticação vira sopa de boilerplate em cada serviço e rate limit vira sugestão. Versionamento e deprecação não são "boa prática" — são contrato com clientes que pode quebrar negócio se mal gerenciado. Prática de mercado (Stripe/Twilio/GitHub; janela exata varia e não é norma): anunciar a deprecação com 6-12 meses de antecedência antes do sunset, sinalizada por headers HTTP: `Deprecation` (RFC 9745, março de 2025: indica que o recurso está ou será deprecado e a data) e `Sunset` (RFC 8594: quando o recurso deixará de responder), mais um link `deprecation` para a documentação de migração (conferido em 2026-12-12: https://www.rfc-editor.org/rfc/rfc9745.html).

### Checks operacionais

- [ ] **Gateway único como ponto de entrada** (Kong, AWS API Gateway, Apigee, Envoy, Tyk) — não exposição direta de microserviços
- [ ] **Autenticação centralizada** no gateway (OAuth2/OIDC, mTLS, API Key) — serviços upstream confiam em claims propagados
- [ ] **Rate limit por API key + por IP + por endpoint** (defense in depth, não só global)
- [ ] **Throttling com algoritmo correto** (token bucket > leaky bucket para burst tolerance; sliding window para fairness)
- [ ] **Quotas mensais/diárias** por plano de cliente (free/pro/enterprise) com hard limit + soft warning
- [ ] **Headers `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`** retornados (padrão GitHub/Stripe)
- [ ] **HTTP 429 com `Retry-After`** em throttling — clientes bem comportados respeitam
- [ ] **Versionamento explícito** via URL (`/v1/`, `/v2/`) ou header (`Accept: application/vnd.api+json;version=2`) — escolher 1 e seguir
- [ ] **Breaking change policy documentada** publicamente (changelog, migration guides, semver para SDKs)
- [ ] **`Deprecation` header (RFC 9745)** + **`Sunset` header (RFC 8594)** + link de migração retornados em endpoints obsoletos
- [ ] **Janela mínima de deprecação 6-12 meses** antes do sunset definitivo (Stripe, Twilio, GitHub)
- [ ] **OpenAPI/Swagger spec** versionado em git, com lint (Spectral) em CI
- [ ] **Schema validation** no gateway (rejeita request malformado antes de bater no upstream)
- [ ] **CORS configurado restritivamente** (não `Access-Control-Allow-Origin: *` em endpoints autenticados)
- [ ] **Request/response size limits** (default Kong/Nginx é generoso demais — limitar body a o que faz sentido)
- [ ] **Logging com request_id propagado** (W3C Trace Context) para correlação cross-service
- [ ] **Circuit breaker / retries com backoff exponencial** no gateway (proteção contra cascading failure upstream)
- [ ] **WAF acoplado** (AWS WAF, Cloudflare, Imperva) para OWASP Top 10 antes do gateway
- [ ] **API discoverability controlada** — endpoints internos não documentados publicamente (catálogo separado)
- [ ] **Métricas por endpoint** (p50/p95/p99 latência, error rate, requests/sec) expostas em dashboard

### Antipadrões críticos

- Quebrar contrato sem aviso (`/v1/users` muda campo `name` de string para objeto) — destrói confiança
- Versionar tudo (cada microserviço com seu schema externo) — clientes precisam de cohesão
- Rate limit só por IP — quebra com clientes atrás de NAT/proxy corporativo
- Não retornar `Retry-After` — clientes implementam backoff próprio (mal)
- Documentação OpenAPI desatualizada vs implementação — pior que não ter doc
- API Gateway expondo erros internos (stack trace, query SQL) em 5xx — vaza arquitetura
- Sunset sem migration path documentado — força clientes a engenharia reversa
- "Soft" deprecation que dura anos — endpoints zumbi com manutenção custosa
- Autenticação delegada a cada microserviço sem padrão único — superfície de ataque multiplicada

---

## Domínio: REAL-TIME (WebSocket, SSE, pub/sub, presence)

### Princípio operacional

**WebSocket NÃO segue Same-Origin Policy do browser por padrão** — o handshake é HTTP, mas o upgrade ignora CORS. Origin validation no servidor é o check mais esquecido (OWASP WebSocket Security Cheat Sheet). SSE é mais simples mas só unidirecional; pub/sub adiciona problema de garantia (at-most-once vs at-least-once vs exactly-once) que afeta semântica de chat/notificação/order. Backpressure não é opcional — sem ele, um cliente lento derruba o servidor inteiro.

### Checks operacionais

- [ ] **Origin header validado** no handshake WebSocket (allowlist explícita, não regex permissivo)
- [ ] **wss:// (TLS) obrigatório** em produção — ws:// permite MITM trivial
- [ ] **Autenticação no upgrade**, não na primeira mensagem (token via cookie, header `Sec-WebSocket-Protocol`, ou query param assinado)
- [ ] **Token de WS expira** e é re-emitido — sessões WS de horas/dias precisam de refresh
- [ ] **Rate limit por conexão WS** (mensagens/sec, bytes/sec) — sem isso, 1 cliente abusivo derruba servidor
- [ ] **Limite de conexões simultâneas por usuário** + limite global por IP
- [ ] **Heartbeat (ping/pong)** configurado para detectar conexões zombies — fechar após N pings perdidos
- [ ] **Backpressure tratado** — quando buffer do cliente enche, pausar envio (não acumular em memória até OOM)
- [ ] **Subprotocolo declarado** (`Sec-WebSocket-Protocol`) e validado — não aceitar protocolo arbitrário
- [ ] **Validação de payload** (JSON schema, tamanho max) em cada mensagem recebida
- [ ] **SSE com `EventSource` reconecta automaticamente** — servidor deve respeitar `Last-Event-ID` para idempotência
- [ ] **SSE atrás de proxy** considerar buffering (Nginx `proxy_buffering off` para SSE funcionar)
- [ ] **Pub/sub com semântica explícita** (at-most-once / at-least-once / exactly-once) — escolher consciente
- [ ] **Idempotency key** em comandos pub/sub críticos (pagamento, mutação de estado)
- [ ] **Dead Letter Queue (DLQ)** para mensagens não processáveis após N retries
- [ ] **Presence channels** com TTL e cleanup (Pusher/Ably padrão) — não acumular usuários fantasma
- [ ] **Authorization por canal/tópico** (não basta autenticar — autorizar leitura/escrita por canal)
- [ ] **Sticky sessions** ou bus compartilhado (Redis pub/sub, NATS) para multi-instância
- [ ] **Métricas de WS** expostas: conexões abertas, msg/sec entrada+saída, latência ping-pong
- [ ] **CSWSH (Cross-Site WebSocket Hijacking)** prevenido: Origin check + CSRF token no upgrade quando cookie-auth

### Antipadrões críticos

- Autenticar só na primeira mensagem do WS — handshake completo já abre superfície
- Aceitar `Origin: null` ou wildcard — atacante força hijack a partir de qualquer site
- Confiar em CORS para proteger WebSocket — CORS não se aplica ao upgrade
- Buffer ilimitado por cliente — 1 cliente lento + 1 publisher rápido = OOM garantido
- Pub/sub at-most-once em pagamentos — perda silenciosa de transação
- Reusar sessão HTTP cookie sem expiração curta em WS — sessão zumbi de 24h
- SSE sem `Cache-Control: no-cache` — proxies acumulam stream e quebram realtime
- Ignorar reconexão — clientes mobile perdem conexão constantemente; backoff exponencial obrigatório
- Logar payload de WS sem mascarar PII — vaza dados de chat em logs

---

## Domínio: NOTIFICAÇÕES (push, SMS, email orquestrado)

### Princípio operacional

**Notificação é canal de alto custo de reputação e baixo custo de envio — assimetria perigosa.** Push (FCM/APNS) tem custo zero mas usuário desinstala se abusar; SMS tem custo real e é vetor preferido de fraude (pumping, premium SMS); email orquestrado herda problema de deliverability mas amplifica em throughput. Compliance: LGPD/GDPR exigem base legal documentada (consentimento granular quando for essa a base) e canal de opt-out. Nos EUA, **CAN-SPAM regula e-mail comercial** (o guia da FTC o define como "electronic mail message the primary purpose of which is the commercial advertisement or promotion"; conferido em 2026-12-12: https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business) e **SMS/texto cai sob o TCPA**, em que a FCC entende que "texts are included in the term 'call'" (conferido em 2026-12-12: https://www.govinfo.gov/content/pkg/FR-2024-01-26/html/2023-28832.htm): exige consentimento prévio (por escrito para marketing) e opt-out. Twilio Verify (o Authy API está em End of Support e fechado a novos clientes; use Verify v2) e SHAKEN/STIR atacam fraude de OTP e de caller ID (SMS/voz).

### Checks operacionais

- [ ] **Opt-in explícito e granular** por canal (push/SMS/email) e por tipo (transacional/marketing/produto)
- [ ] **Unsubscribe em 1 clique** (RFC 8058 List-Unsubscribe-Post + link na web sem login)
- [ ] **Transacional separado de marketing** em domínios/subusers distintos (não derrubar reputação de notificação crítica)
- [ ] **Tokens FCM/APNS armazenados com user_id + device_id + data_atualizacao** — limpar tokens > 60 dias inativos
- [ ] **Tratamento de bounces** (FCM HTTP v1: `UNREGISTERED`, HTTP 404 — token inválido, remover imediatamente — e `INVALID_ARGUMENT` para token malformado; `InvalidRegistration` e `NotRegistered` são nomes da API legada, descontinuada; APNS: `Unregistered`/410) (conferido em 2026-12-12: https://firebase.google.com/docs/reference/fcm/rest/v1/ErrorCode)
- [ ] **APNS via JWT (token-based) com chave .p8** — não usar certificados .p12 legados
- [ ] **Push payload ≤ 4KB (APNS) / 4KB (FCM)** — não enviar dados sensíveis (apenas IDs para fetch posterior)
- [ ] **Silent push (content-available)** com rate limit por dispositivo — APNS pune throttling agressivo
- [ ] **SMS com Twilio Messaging Service** (não números crus) — permite failover entre sender IDs
- [ ] **Sender ID dedicado (shortcode/longcode/toll-free)** registrado em 10DLC (EUA), TRAI (Índia), regulador local
- [ ] **SHAKEN/STIR** para chamadas de voz (FCC obrigatório nos EUA desde 2021) — Twilio Voice Insights
- [ ] **Anti SMS pumping** — geo-block destinos suspeitos, captcha em cadastro, monitor de country code anômalo
- [ ] **Velocity check** — N msgs/usuário/dia por canal; bloquear acima de threshold
- [ ] **Twilio Verify v2** (ou equivalente) para OTP em vez de envio direto — traz Fraud Guard e bloqueio de prefixos suspeitos (o Authy API está em End of Support: conferido em 2026-12-12: https://www.twilio.com/docs/verify/authy-vs-verify)
- [ ] **Email orquestrado via provider** (SendGrid, Postmark, SES, Mailgun) — não SMTP próprio sem reputação
- [ ] **Subusers/IPs separados por tipo de envio** (notificação ≠ newsletter ≠ password reset)
- [ ] **Preference center** acessível ao usuário (escolhe frequência, canais, categorias)
- [ ] **Audit log de envios** (quem disparou, payload, destinatário, status) por N dias para compliance
- [ ] **Conformidade LGPD/GDPR** (e, por canal, CAN-SPAM para e-mail e TCPA para SMS nos EUA) — base legal documentada (consentimento, execução de contrato, legítimo interesse)
- [ ] **Quiet hours respeitadas** (não enviar push entre 22h-8h locais sem justificativa) — boa prática de UX; a atribuição a "política de Apple/Google" não foi encontrada em fonte oficial (sem fonte). Para SMS de marketing nos EUA existe restrição de horário (em geral 8h-21h no fuso do destinatário; regra citada de memória, não reconferida em fonte primária nesta rodada)

### Antipadrões críticos

- Reutilizar mesmo token FCM/APNS após reinstalação do app — envia para device antigo (silently fail ou pior)
- Enviar push com `Title: Test 123` em produção — vaza para usuários reais
- Exigir que o destinatário pague (número premium/toll) para sair da lista de SMS — contraria o princípio de facilidade de revogação do consentimento da LGPD e as regras de opt-out de SMS (TCPA/CTIA; detalhe não reconferido). CAN-SPAM não se aplica: é só e-mail
- "Welcome series" 5 emails em 24h após cadastro — gatilho garantido de spam complaint
- Confiar só em throttle do provider — atacante explode quota em minutos
- Webhook de bounce não processado — lista vai apodrecendo
- Envio de OTP via SMS direto sem Verify — custo + fraude SIM swap não monitorada
- Push notification com dados sensíveis no payload (exibido na lock screen) — vaza por design
- Misturar transacional e marketing no mesmo IP — 1 spam complaint derruba reset de senha
- Não distinguir "user desativou notificação no OS" de "token inválido" — falsos negativos

---

## Domínio: PROCESSAMENTO DE MÍDIA (transcode, resize)

### Princípio operacional

**Processar mídia enviada por usuário é RCE-by-default sem precaução.** ImageMagick teve vulnerabilidade categórica (ImageTragick, CVE-2016-3714) por executar comandos shell embutidos em headers de imagem; ffmpeg teve casos de SSRF (HLS playlists com `file://` e `http://` interno). Image polyglot (arquivo que é JPEG válido + JS executável) é vetor de XSS quando servido sem `Content-Type` correto. EXIF/IPTC vazam GPS, equipamento, software — privacy by default é stripar.

### Checks operacionais

- [ ] **MIME type validado pelo conteúdo, não pela extensão** (magic bytes / libmagic) — `.jpg` pode ser PHP
- [ ] **Content-Type retornado correto** + `X-Content-Type-Options: nosniff` para impedir MIME sniffing do browser
- [ ] **ImageMagick policy.xml restritivo** — desabilitar coders perigosos (`MSL`, `URL`, `EPHEMERAL`, `MVG`, `HTTPS`, `HTTP`, `FTP`, `TEXT`, `SHOW`, `WIN`, `PLT`, `LABEL`, `PS`, `PS2`, `PS3`, `EPS`, `PDF`, `XPS`)
- [ ] **Atualizar ImageMagick/GraphicsMagick** para versão pós-ImageTragick (≥ 6.9.3-10 / 7.x) — CVE-2016-3714 e sucessores
- [ ] **Considerar libvips em vez de ImageMagick** — menos surface area, mais performático, sem histórico CVE comparável
- [ ] **ffmpeg em sandbox** (firejail, seccomp, container sem network e sem acesso ao filesystem do host, usuário sem privilégios) — bloquear SSRF e leitura de arquivos via HLS/M3U8
- [ ] **Não aceitar de usuário formatos que referenciam outros recursos** (HLS `.m3u8`, DASH `.mpd`, `concat`/ffconcat, legendas externas) e **forçar o formato de entrada** (`-f mp4` etc.) após validar os magic bytes. A documentação do ffmpeg diz que "All protocols are allowed by default" em `protocol_whitelist` (conferido em 2026-12-12: https://ffmpeg.org/ffmpeg-protocols.html), mas **`-protocol_whitelist file,crypto,data,http,https` NÃO é seguro para entrada não confiável**: `file` permite ler arquivos locais (playlist apontando para `file:///...`) e `http/https` permitem SSRF para rede interna e metadata de cloud. Para entrada não confiável: alimentar por `pipe:`/stdin (`-protocol_whitelist pipe`) ou por arquivo local num diretório temporário isolado, sem http(s) no ffmpeg; se precisar importar por URL, baixe você mesmo com validação anti-SSRF (resolver DNS, bloquear IP privado/loopback/link-local/metadata, desligar redirects) e processe o arquivo baixado como entrada local. Opções de apoio documentadas: concat `safe=1` (padrão) rejeita caminhos com protocolo e `extension_picky`/`allowed_extensions` limitam extensões no HLS (conferido em 2026-12-12: https://ffmpeg.org/ffmpeg-formats.html), mas a documentação não as apresenta como controles de segurança
- [ ] **Limite de tamanho de input** (max bytes, max dimensões, max duração de vídeo)
- [ ] **Limite de tempo de processamento** (timeout duro 30-60s) — decompression bomb (zip bomb equivalente em imagem)
- [ ] **Pixel bomb prevention** — rejeitar imagens com width × height > limite (ex: > 50 megapixels)
- [ ] **EXIF/IPTC/XMP stripado por default** em imagens de usuário (GPS, modelo de câmera, software) — `exiftool -all=` ou `convert -strip`
- [ ] **EXIF preservado opt-in** quando legítimo (fotografia profissional) — UI explícita
- [ ] **Output em formato canônico** (re-encode sempre) — não passar bytes originais para frente
- [ ] **Servir mídia processada em domínio/origem separado** (`usercontent.dominio.com`) — sandbox contra XSS via SVG/HTML polyglot
- [ ] **SVG sanitizado** (DOMPurify, svg-sanitizer) — SVG é XML executável (pode conter `<script>`)
- [ ] **PDF processado em sandbox** ou convertido para imagem antes de exibir
- [ ] **Worker isolado** para processamento (não no processo web) — crash não derruba app
- [ ] **Queue com retry limitado** — arquivo malicioso não fica em retry infinito gastando CPU
- [ ] **Antivirus scan** (ClamAV) opcional em uploads de alto risco (anexos de email, documentos)
- [ ] **Métricas de falha de processamento** monitoradas — pico anômalo = ataque em curso
- [ ] **CSP `img-src` e `media-src`** restritivo no frontend — defesa em profundidade contra polyglot

### Antipadrões críticos

- Aceitar arquivo "porque a extensão é .jpg" — magic bytes contam, extensão é dica
- Rodar ImageMagick com policy.xml default (ImageTragick ainda explorável em delegates)
- ffmpeg com `-i userinput.m3u8` sem restringir protocolos e sem sandbox de rede — SSRF para metadata service da AWS e leitura de arquivos locais (e atenção: uma whitelist com `file,http,https` ainda deixa os dois vetores abertos)
- Não strippar EXIF de foto de usuário — vaza GPS de casa/escritório em rede social
- Servir SVG de usuário com `Content-Type: image/svg+xml` mesma origem — XSS por design
- Processamento síncrono no request HTTP — DoS trivial com arquivo de 100MB
- Confiar em `image/jpeg` do header `Content-Type` enviado pelo cliente — controlado pelo atacante
- Nome de arquivo original preservado no storage (`../../../etc/passwd.jpg`) — path traversal
- Image polyglot (JPEG + JS válido) servido como `text/html` por sniff — executa no browser
- ImageMagick rodando como root no container — escalation completa em RCE

---

## Fontes consultadas

### Ouro (RFCs e specs oficiais)
- **RFC 7208** — Sender Policy Framework (SPF)
- **RFC 6376** — DomainKeys Identified Mail (DKIM)
- **RFC 9989** — DMARC (Proposed Standard, 2026-05; obsoleta o RFC 7489 e o RFC 9091). Os RFCs 7489/9091 continuam citados em material antigo
- **RFC 8463** — A New Cryptographic Signature Method for DKIM (Ed25519)
- **RFC 8617** — Authenticated Received Chain (ARC)
- **RFC 8058** — One-Click List-Unsubscribe
- **RFC 8594** — Sunset HTTP Header Field
- **RFC 9745** — The Deprecation HTTP Response Header Field
- **RFC 8301** — Cryptographic Algorithm and Key Usage Update to DKIM (RSA ≥ 1024, recomendado 2048)
- **RFC 6455** — The WebSocket Protocol
- **RFC 8446** — TLS 1.3
- **BIMI Group Specification** (bimigroup.org / authindicators.github.io)
- **CAA (RFC 8659)**, **DNSSEC (RFC 4033-4035)**, **MTA-STS (RFC 8461)**, **TLS-RPT (RFC 8460)**
- **W3C Trace Context** (traceparent header)
- **CVE database (NVD)** — CVE-2016-3714 (ImageTragick) e CVEs subsequentes ImageMagick/GraphicsMagick/ffmpeg

### Prata (vendors oficiais e padrões setoriais)
- **M3AAWG Sender Best Common Practices** v3.0
- **Google Postmaster Tools** docs + Gmail Sender Guidelines (fev/2024)
- **Microsoft SNDS** (Smart Network Data Services)
- **Yahoo Sender Best Practices** (alinhamento com Google fev/2024)
- **AWS API Gateway** Developer Guide + Best Practices
- **Kong Gateway** docs + plugin hub (rate-limiting, oauth2, jwt)
- **Apigee** API Management Best Practices
- **Stripe API versioning** + GitHub API deprecation policy
- **OWASP REST Security Cheat Sheet**, **OWASP WebSocket Security Cheat Sheet**, **OWASP Webhook Security Cheat Sheet** (existem; conferido em 2026-12-12: https://cheatsheetseries.owasp.org/). "OWASP Mass Notification Cheat Sheet" e "OWASP SVG Security" **não existem** no índice do OWASP Cheat Sheet Series e foram removidos
- **OWASP File Upload Cheat Sheet**
- **FCM Documentation** (firebase.google.com)
- **APNS Documentation** (developer.apple.com — Sending Notification Requests)
- **Twilio docs** — Anti-Fraud, SHAKEN/STIR, Verify API, Messaging Compliance (10DLC, toll-free verification)
- **ImageMagick security policy** (imagemagick.org/script/security-policy.php)
- **libvips** documentation (security comparison)
- **ffmpeg security** advisories (ffmpeg.org/security.html)

### Bronze (análises técnicas qualificadas)
- **Cloudflare blog** — DNSSEC, DMARC adoption, WebSocket performance
- **Tavis Ormandy** + Google Project Zero — análises ImageMagick
- **Stripe Engineering blog** — API versioning at scale
- **Mozilla Hacks** — SSE patterns, WebSocket pitfalls
- **EFF Surveillance Self-Defense** — EXIF privacy
- **Datatracker IETF** — drafts de evolução SPF/DMARC

## Triangulação (claims com 3+ fontes)

| Claim | Fontes | Nível de certeza |
|---|---|---|
| BIMI exige DMARC em `p=quarantine` ou `p=reject` (enforcement) | BIMI Group spec, Google Gmail BIMI docs, Apple Mail BIMI docs | Ouro |
| SPF limita a 10 DNS lookups | RFC 7208 §4.6.4, M3AAWG BCP, Google Postmaster | Ouro |
| WebSocket NÃO segue Same-Origin Policy por padrão — Origin check no servidor é obrigatório | RFC 6455, OWASP WebSocket Cheat Sheet, MDN Web Docs, Christian Schneider (CSWSH) | Ouro |
| ImageMagick policy.xml deve desabilitar coders MSL/URL/EPHEMERAL/MVG/HTTPS após ImageTragick | ImageMagick security advisory oficial, CVE-2016-3714, Tavis Ormandy análise | Ouro |
| Sinalizar deprecação com `Deprecation` (RFC 9745) + `Sunset` (RFC 8594); janela de 6-12 meses é prática, não norma | RFC 9745 e RFC 8594 (Ouro para os headers), Stripe API changelog, GitHub API deprecation policy, Twilio (Prata para a janela) | Ouro (headers) / Prata (janela) |
| EXIF strip por default em uploads de usuário (privacy) | EFF, Mozilla, Twitter/X Engineering (faz por default), Facebook (faz por default) | Prata convergente |
| Gmail exige one-click List-Unsubscribe (RFC 8058) para remetentes > 5.000 msgs/dia (requisitos em vigor desde 2024-02-01 na página do Google); Yahoo alinhado; Microsoft Outlook passou a exigir SPF/DKIM/DMARC (p=none no mínimo) para > 5.000 e-mails/dia a partir de 2025-05-05 | Google Email sender guidelines e Microsoft Tech Community (conferidos); Yahoo e M3AAWG não reconferidos | Ouro para Google/Microsoft (docs oficiais do próprio provedor) |
| SHAKEN/STIR obrigatório para tráfego de voz nos EUA (FCC) desde jun/2021 | FCC ruling, Twilio docs, TransNexus whitepapers | Ouro |
| Whitelist de protocolos do ffmpeg sozinha não protege entrada não confiável; é preciso rejeitar playlists/concat, forçar formato e isolar em sandbox sem rede | docs ffmpeg (protocol_whitelist, concat `safe`, HLS `allowed_extensions`; conferidas), relatos públicos de HackerOne (Facebook, Vimeo; não reconferidos nesta rodada) | Prata (as opções existem na doc oficial; a eficácia como mitigação não tem fonte primária conferida) |
| Push payload APNS/FCM ≤ 4KB | Apple APNS docs, Firebase FCM docs, multiple SDK implementações | Ouro |
| SMS pumping (artificially inflated traffic) é vetor financeiro real; geo-block/limites de destino são mitigação comum | Twilio Support ("SMS traffic pumping": https://support.twilio.com/hc/en-us/articles/8360406023067) e blog Twilio, Vonage. Os casos nomeados "Booking" e "Authy" não foram confirmados em nenhuma fonte e foram removidos; "CFCA telecom fraud report" não foi reconferido | Prata (docs de vendor; sem norma) |

## Status

- [x] Nível 1 (diagnóstico de lacuna) executado por domínio
- [x] Nível 2 (hierarquia de fontes Ouro/Prata/Bronze) aplicado
- [x] Nível 3 (triangulação) executado em 11 claims críticos
- [x] Nível 6 (síntese operacional: checks + antipadrões + fontes) entregue
- [x] Correções pontuais de 2026-12-12 (RFC 9745/8594, DMARC RFC 9989, DKIM RFC 8301, TCPA vs CAN-SPAM, FCM v1, ffmpeg, Microsoft Outlook, fontes inexistentes) conferidas
- [ ] Nível 4 (escavação sistêmica de cada CVE, changelog vendor, GameDay) — deferido para `references/` da skill
- [ ] Nível 5 (busca por ausência de evidência por subdomínio) — parcialmente coberto via antipadrões; deferido
- [ ] Nível 7 (monitoramento contínuo de CVEs ImageMagick/ffmpeg + mudanças Gmail/Yahoo/Microsoft sender guidelines) — não há arquivo de monitoramento; acompanhamento manual. LGPD está em `references/lgpd.md`

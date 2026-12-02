# Estudo-base 03: Família Segurança Avançada

**Domínios cobertos:** Autorização granular (RBAC/ABAC), Secret Management avançado, WAF/DDoS/Anti-bot, TLS e certificados
**Fontes consultadas:** OWASP Authorization Cheat Sheet, NIST SP 800-162 (ABAC), NIST SP 800-52r2 (TLS), RFC 8446 (TLS 1.3), Mozilla Server Side TLS, AWS KMS / GCP KMS / HashiCorp Vault, AWS WAF / Cloudflare WAF / OWASP CRS, Let's Encrypt, Sigstore/Cosign
**Tier predominante:** Ouro (RFCs, NIST, OWASP, docs oficiais de vendor) + Prata (cheat sheets, blogs oficiais)

---

## Domínio: AUTORIZAÇÃO GRANULAR (≠ Authentication)

### Distinção fundamental (conhecimento tácito)

**Authentication ≠ Authorization.** Confusão recorrente:

- **Authentication (AuthN):** "Quem é você?" — valida identidade (senha, MFA, certificado, OIDC token).
- **Authorization (AuthZ):** "O que você pode fazer?" — valida permissão sobre recurso/ação.

Usuário autenticado NÃO está autorizado por padrão. Toda rota/ação precisa de check de AuthZ explícito. **BOLA (Broken Object Level Authorization)** é #1 do OWASP API Top 10 justamente por equipes assumirem AuthN = AuthZ.

### Modelos: RBAC vs ABAC vs ReBAC

| Modelo | Decisão baseada em | Quando usar | Trade-off |
|---|---|---|---|
| **RBAC** (NIST INCITS 359) | Papel do usuário | Org com hierarquia estável, poucos papéis | Explode em multi-tenant (role per tenant) |
| **ABAC** (NIST SP 800-162) | Atributos (user, resource, action, env) | Multi-tenant SaaS, regras dinâmicas, contexto (hora, IP, device) | Difícil de auditar; policy engine necessário |
| **ReBAC** (Google Zanzibar) | Relações entre objetos | Compartilhamento social (Docs, Drive), grafos | Latência de consistência; tooling escasso |

**Regra prática SaaS B2B multi-tenant:** RBAC dentro do tenant + ABAC para isolation entre tenants (claim `tenant_id` no token + filtro obrigatório em toda query).

### Checks operacionais

- [ ] **Autorização verificada em TODA rota** (não confiar só em middleware de AuthN) — deny-by-default
- [ ] **Object-level authorization** em todo endpoint que recebe ID de recurso (prevenir BOLA / IDOR)
- [ ] **Function-level authorization** em endpoints administrativos (prevenir BFLA — OWASP API4)
- [ ] **Tenant isolation** validado em toda query a banco multi-tenant (`WHERE tenant_id = current_tenant`) — preferir row-level security do PostgreSQL/Supabase
- [ ] **Policy engine externo** (OPA/Rego, Cedar, Casbin, OpenFGA) quando regras passam de 20+ combinações de role/recurso
- [ ] **Princípio do menor privilégio** aplicado em definição de roles (default = nada)
- [ ] **Separação de funções (SoD)** em ações sensíveis (quem aprova ≠ quem executa em fluxos financeiros)
- [ ] **JWT validado corretamente** — algoritmo fixo no servidor (não confiar em `alg` do header), `exp`/`nbf`/`iss`/`aud` checados
- [ ] **Token revogation strategy** definida (introspection endpoint, denylist, ou tokens curtos + refresh)
- [ ] **Scopes do OAuth2 mapeados a permissões reais** (não usar `scope=read` como wildcard pra tudo que é leitura)
- [ ] **Decisões de autorização logadas** (allow + deny) com user_id, resource, action, decision, policy_version
- [ ] **Testes automatizados de autorização** — para cada role, validar acessos permitidos E negados (matriz)
- [ ] **Mass assignment protegido** — allowlist de campos editáveis por endpoint (OWASP API6)
- [ ] **Step-up authentication** para ações sensíveis (reautenticar pra trocar senha, ver chave de API, transferir valor)

### Antipadrões críticos

❌ **JWT algorithm confusion (RS256 → HS256)** — atacante troca `alg` no header e assina com a chave pública como se fosse HMAC. Fix: hardcode algoritmo aceito no servidor, nunca aceitar `alg: none`
❌ **AuthN sem AuthZ** — "se autenticou, vê tudo" → BOLA garantido
❌ **Role check no frontend só** — esconder botão não impede chamada direta à API
❌ **IDs sequenciais previsíveis em URLs** sem object-level check (`/api/orders/123` → atacante itera)
❌ **Tenant_id vindo do request** em vez do token validado (atacante muda no body)
❌ **Role explosion** (`admin_acme`, `viewer_acme`, `admin_globex`...) — sintoma de RBAC mal aplicado em multi-tenant
❌ **Policy hardcoded em código de aplicação** espalhada em N services — vira inauditável

---

## Domínio: SECRET MANAGEMENT AVANÇADO

### Princípio operacional

**Secret zero problem:** todo sistema precisa de UMA credencial pra acessar o vault. Como protegê-la? A resposta moderna NÃO é "outra senha guardada em outro lugar" — é **workload identity** (a infra atesta quem é o caller via OIDC/IMDS, sem secret pré-compartilhada).

### Hierarquia de soluções por contexto

| Solução | Quando usar | Anti-uso |
|---|---|---|
| **KMS gerenciado** (AWS/GCP/Azure) | Criptografia at-rest, envelope encryption, integração nativa | Não é vault de secret arbitrário — é gerenciador de chaves |
| **HSM** (CloudHSM, KeyVault Premium) | Compliance FIPS 140-2/3 nível 3, chaves nunca saem do hardware | Caro; latência maior; só quando regulação exige |
| **HashiCorp Vault / OpenBao** | Secret dinâmico (DB creds, cloud creds short-lived), múltiplos engines, transit encryption | Adicionar dependência crítica — precisa HA + DR |
| **AWS Secrets Manager / GCP Secret Manager** | Equipe já cloud-native, rotação automática para serviços nativos | Lock-in; menos features que Vault |
| **SOPS + age/PGP + KMS** | Secrets em git encriptados (GitOps) | Não tem rotação automática nem audit log de leitura |

### Conceitos críticos

- **Envelope encryption:** dado encriptado por DEK (Data Encryption Key) que é encriptada por KEK (Key Encryption Key) no KMS. Só a KEK fica no HSM, DEKs são descartáveis.
- **Workload identity (OIDC federation):** GitHub Actions, k8s ServiceAccount, GCE/EC2 metadata trocam token OIDC por credencial cloud sem secret estático.
- **Dynamic secrets:** Vault gera credencial de DB sob demanda com TTL curto (ex: 1h). Revogação automática no expire.
- **Secret rotation:** secret novo coexiste com antigo por janela de overlap (dual-secret), apps recarregam, antigo é revogado.

### Checks operacionais

- [ ] **Zero secrets em código-fonte** validado por scanner (gitleaks, trufflehog) em pre-commit + CI
- [ ] **Zero secrets em `.env` commitados** — `.env` no `.gitignore`; usar `.env.example` só com nomes
- [ ] **Secret manager centralizado** (Vault, Secrets Manager, GCP Secret Manager) — não secrets espalhados por variáveis de ambiente em vários lugares
- [ ] **Workload identity / OIDC federation** em CI/CD em vez de long-lived access keys (GitHub Actions → AWS via OIDC, sem `AWS_ACCESS_KEY_ID`)
- [ ] **Rotação automática** habilitada para credenciais de DB, API keys de terceiros, certs (cadência ≤ 90d para keys, ≤ 1 ano para certs públicos)
- [ ] **Dual-secret window** durante rotação (secret novo válido antes do antigo expirar, para deploy sem janela)
- [ ] **Envelope encryption** (KMS DEK/KEK) para dados sensíveis at-rest (não criptografar diretamente com chave em variável de ambiente)
- [ ] **Chaves de aplicação NUNCA descem para disco em claro** — em memória apenas, vinculadas ao runtime
- [ ] **Key rotation do KMS** habilitada (AWS KMS automatic rotation anual ou customer-managed)
- [ ] **Audit log de leitura de secret** ativo (quem acessou qual secret quando) — não só de escrita
- [ ] **Acesso a secrets por princípio do menor privilégio** — policy por path/secret específico, não wildcard
- [ ] **Secrets short-lived (dynamic)** preferidos quando suportado (Vault DB engine, AWS STS AssumeRole com 15min-1h)
- [ ] **HSM (FIPS 140-2 nível 3+)** para chaves que assinam liberações/binários ou que regulação exige
- [ ] **Assinatura de cargas/binários** (Sigstore/Cosign + transparency log Rekor) para artefatos publicados
- [ ] **Break-glass procedure** documentado (como recuperar acesso se vault cair) com chaves split entre N pessoas
- [ ] **Backup do KMS/Vault** testado (incluindo Shamir's Secret Sharing para unseal do Vault)

### Antipadrões críticos

❌ **Secret zero como variável de ambiente long-lived** — usar workload identity
❌ **`AWS_ACCESS_KEY_ID` em GitHub Secrets** quando OIDC federation está disponível desde 2021
❌ **Rotação manual "quando der"** — sem cadência forçada, ninguém roda
❌ **Mesma chave KMS pra tudo** — comprometer chave compromete todo o blast radius
❌ **Secret no log** ("Connecting with password=hunter2") — scrub no logger
❌ **Cofre como serviço opcional** — sem ele, o sistema simplesmente não sobe (forçar uso)
❌ **Sem audit de leitura** — atacante exfiltrou secret e ninguém vê
❌ **Chave de assinatura de binários sem HSM** — comprometer = supply-chain attack

---

## Domínio: WAF / DDoS / ANTI-BOT / FRAUD

### Princípio operacional

**Defesa em camadas no edge.** Aplicação nunca deve receber tráfego malicioso óbvio direto. Camadas típicas (do externo pro interno):

1. **DNS/Anycast + DDoS L3/L4** (Cloudflare Magic Transit, AWS Shield, GCP Cloud Armor)
2. **WAF L7** com regras genéricas (OWASP CRS) + custom rules
3. **Bot management** (assinatura JS challenge, behavioral)
4. **Rate limiting** por IP, por user, por API key
5. **Origin shield / IP allowlist** — origem só aceita do CDN

### OWASP Top 10 mais bloqueado por WAF

- SQL Injection (A03 Injection)
- XSS (A03)
- Path Traversal / LFI
- SSRF (A10)
- Command Injection
- XXE
- Log4Shell e CVEs conhecidas de runtime

**OWASP CRS (Core Rule Set)** é o conjunto padrão open-source. AWS WAF tem "Core rule set" managed, Cloudflare tem "Managed Rules", Azure Front Door idem.

### Distinção: DDoS vs Bot vs Fraud

| Vetor | Característica | Mitigação |
|---|---|---|
| **DDoS volumétrico (L3/L4)** | Saturar pipe/CPU com SYN flood, UDP amplification | Anycast scrubbing (Cloudflare, AWS Shield Advanced) |
| **DDoS aplicacional (L7)** | Requests HTTP "legítimos" em volume | WAF rate limiting + challenge JS |
| **Bots de scraping** | Coleta de preço/conteúdo, sem fraude | robots.txt + rate limit + JS challenge + Bot Management |
| **Credential stuffing** | Login com leaks de outros sites | MFA + device fingerprint + bot management + rate per user |
| **Carding / fraud** | Compra com cartão roubado | Stripe Radar, Sift, Forter — risk score por transação |
| **Account Takeover (ATO)** | Sessão hijacked, troca de senha | Behavioral analytics, step-up auth, alerta de novo device |

### Checks operacionais

- [ ] **WAF na frente da origem** (Cloudflare, AWS WAF, Azure FD, GCP Cloud Armor) com OWASP CRS managed
- [ ] **Modo blocking** em produção (não só "count" / "detect") após período de tuning
- [ ] **DDoS L3/L4 protection** ativa (AWS Shield Standard grátis; Advanced + Cloudflare/Akamai para alvos visíveis)
- [ ] **Rate limiting por IP** em login, signup, password-reset, endpoints de busca caros
- [ ] **Rate limiting por user/token** (não só IP — NAT bypassa) em APIs autenticadas
- [ ] **Bot management** ativo em fluxos de scraping/fraude (Cloudflare Bot Management, AWS WAF Bot Control, DataDome, PerimeterX)
- [ ] **Captcha invisível / managed challenge** em fluxos de risco (não captcha em todo lugar — UX morre)
- [ ] **Origin shielding** — origem (ALB/Cloud Run/EC2) só aceita tráfego do CDN (WAF tokens, allowlist de IPs do CDN, mTLS)
- [ ] **MFA obrigatório** em login (preferir FIDO2/passkey > TOTP > SMS)
- [ ] **Credential stuffing protection** (Have I Been Pwned API, Cloudflare leaked-credential check, password breach detection)
- [ ] **Device fingerprinting** em sessões críticas (alerta em novo device/geolocalização)
- [ ] **Fraud scoring** integrado em checkout (Stripe Radar, Sift, Adyen RevenueProtect)
- [ ] **3D Secure (3DSv2)** habilitado em cobranças (shift de liability)
- [ ] **Custom WAF rules** para padrões específicos do produto (ex: bloquear endpoint X de país Y)
- [ ] **WAF logs em SIEM** com alertas de spike de bloqueios (sinal de ataque em curso)
- [ ] **Geo-blocking** se mercado é restrito (mas validar legalmente — pode violar leis de discriminação)
- [ ] **HTTP method allowlist** (não aceitar TRACE, OPTIONS em endpoints que não usam)

### Antipadrões críticos

❌ **WAF em "count mode" eterno** — nunca bloqueia, vira teatro de segurança
❌ **Rate limit só por IP** — corporate NAT, ISPs móveis, atacantes com botnet contornam
❌ **Captcha em tudo** — fricção mata conversão; usar managed challenge invisível
❌ **Origem com IP público sem allowlist do CDN** — atacante descobre via DNS history e bypassa WAF
❌ **OWASP CRS em paranoia level 4 sem tuning** — false positives quebram aplicação legítima
❌ **MFA opcional** em conta administrativa
❌ **SMS como único 2FA** — SIM swap é ataque real e barato
❌ **Bot detection só por User-Agent** — trivial de forjar
❌ **Fraud score ignorado** — Stripe marca review e o time aprova tudo sem olhar

---

## Domínio: TLS E CERTIFICADOS

### Princípio operacional

**TLS 1.3 ou nada.** TLS 1.0/1.1 deprecados (RFC 8996, 2021). TLS 1.2 aceitável só por compatibilidade legada com cipher suites modernos. SSL 3.0 e anteriores: nunca.

### Versões e suporte

| Versão | Status | Uso |
|---|---|---|
| SSL 2.0/3.0 | Quebrado (POODLE) | Nunca |
| TLS 1.0/1.1 | Deprecated (RFC 8996, 2021) | Nunca |
| TLS 1.2 | Aceito | Compatibilidade legada com cipher suites AEAD apenas |
| **TLS 1.3** (RFC 8446) | **Padrão atual** | Default em tudo novo |

### Cipher suites — Mozilla Server Side TLS

- **Modern (TLS 1.3 only):** `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`
- **Intermediate (TLS 1.2+1.3):** + ECDHE + AES-GCM / ChaCha20-Poly1305 — usar para compatibilidade ampla
- **Old:** evitar; só se precisar suportar Windows XP / IE6

**Banidos sempre:** RC4, DES, 3DES, MD5, SHA-1, NULL, EXPORT, anonymous, CBC com TLS 1.0/1.1.

### Provisão e rotação

- **Let's Encrypt / ZeroSSL via ACME** para certs públicos — validade 90 dias, renovação automatizada obrigatória (cert-manager em k8s, certbot, Caddy automático, AWS ACM)
- **Validade máxima de cert público:** 398 dias (CA/Browser Forum desde 2020; tendência a cair para 90 dias até 2027 conforme proposta Apple/Google)
- **Internal CA / mTLS:** SPIFFE/SPIRE, HashiCorp Vault PKI, Smallstep para serviços internos
- **AWS Certificate Manager (ACM) / GCP Certificate Manager:** rotação automática transparente

### Conceitos avançados

- **mTLS (mutual TLS):** cliente e servidor apresentam cert. Padrão em service-to-service (Istio, Linkerd, AWS App Mesh).
- **OCSP stapling:** servidor anexa prova de revogação ao handshake (latência ↓, privacidade ↑). Cliente não precisa consultar CA.
- **Must-Staple:** extensão X.509 que força stapling — sem ele, cliente rejeita.
- **CAA (Certification Authority Authorization, RFC 8659):** registro DNS que define quais CAs podem emitir cert para o domínio. Anti-misissuance.
- **HSTS (HTTP Strict Transport Security):** header `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` + submissão ao HSTS preload list.
- **Certificate Transparency (CT):** todo cert público vai pra log público auditável — monitorar via crt.sh / Cert Spotter detecta misissuance.

### Checks operacionais

- [ ] **TLS 1.2 e 1.3 apenas** habilitados; 1.0/1.1 desligados (validar com `testssl.sh` ou SSL Labs)
- [ ] **Cipher suites Mozilla Intermediate ou Modern** — sem RC4, 3DES, CBC legado, anon, NULL
- [ ] **Perfect Forward Secrecy (PFS)** garantida — ECDHE/DHE obrigatório (TLS 1.3 já só tem PFS)
- [ ] **HSTS habilitado** com `max-age >= 31536000`, `includeSubDomains`, e domínio na **HSTS preload list**
- [ ] **Certificados via ACME (Let's Encrypt/ZeroSSL)** com renovação automatizada (cert-manager, certbot timer, ACM auto)
- [ ] **Alerta de expiração** ≥ 30 dias antes (Prometheus blackbox_exporter, Datadog, UptimeRobot)
- [ ] **CAA records** configurados no DNS limitando CAs autorizadas
- [ ] **Certificate Transparency monitoring** ativo (Cert Spotter, Sectigo, crt.sh) para detectar emissões não-autorizadas
- [ ] **OCSP stapling** habilitado no servidor (nginx `ssl_stapling on`, Caddy default)
- [ ] **mTLS em service-to-service** crítico (service mesh: Istio/Linkerd; ou Vault PKI + sidecar)
- [ ] **Chave privada do cert nunca em git** — gerar in-place ou via HSM
- [ ] **Chaves RSA ≥ 2048 bits** ou **ECDSA P-256/P-384** (ECDSA preferido — menor, mais rápido)
- [ ] **TLS termination point definido** (CDN, LB, ou app?) e tráfego interno também encriptado (não terminar TLS no edge e mandar HTTP plain pro backend)
- [ ] **Header `Strict-Transport-Security`** servido em TODA resposta HTTPS
- [ ] **Redirect 301 HTTP → HTTPS** sem exceção (HSTS depende disso)
- [ ] **Versão de TLS / cipher logada** em conexões inbound para detectar downgrade attacks
- [ ] **SSL Labs Score ≥ A** em ferramentas públicas, ≥ A+ recomendado
- [ ] **Plano de revogação** documentado (CRL/OCSP) — testar fluxo de revogação de cert comprometido
- [ ] **CAA com `iodef`** apontando para email de segurança (notificação de tentativa de emissão violando CAA)

### Antipadrões críticos

❌ **TLS 1.0/1.1 ainda habilitado** "pra compatibilidade" — quebra PCI-DSS e LGPD/GDPR
❌ **Cert auto-assinado em prod** sem CA interna controlada — clientes precisam confiar
❌ **Renovação manual** — cert expira em fim-de-semana, site cai
❌ **TLS terminado no LB e HTTP plain pro backend dentro da VPC** — assume "VPC = confiável" (zero-trust diz o oposto)
❌ **Sem HSTS** — primeiro acesso HTTP é vulnerável a MitM (sslstrip)
❌ **HSTS sem preload** — primeiro acesso ainda exposto
❌ **Sem CAA** — qualquer CA pode emitir cert pro seu domínio
❌ **Chave privada compartilhada entre N servidores** sem rotação — comprometer um = comprometer todos
❌ **mTLS configurado mas só servidor valida** — cliente aceita qualquer cert do servidor (defeat the purpose)
❌ **Cipher suite com CBC + TLS 1.2** — vulnerável a Lucky13, padding oracle. Usar só AEAD (GCM, ChaCha20-Poly1305)
❌ **OCSP stapling habilitado mas sem `resolver` no nginx** — silenciosamente desativado
❌ **Cert wildcard `*.empresa.com` espalhado em todos os hosts** — comprometer um host = comprometer todos os subdomínios

---

## Fontes consultadas

### Tier Ouro (primárias)

- **OWASP Authorization Cheat Sheet** (cheatsheetseries.owasp.org)
- **OWASP API Security Top 10 (2023)** — BOLA, BFLA, BOPLA
- **OWASP ASVS 4.0** — capítulo V4 (Access Control)
- **NIST SP 800-162** — Guide to ABAC Definition and Considerations
- **NIST SP 800-207** — Zero Trust Architecture
- **NIST SP 800-52 Rev 2** — Guidelines for TLS Implementations
- **NIST SP 800-57** — Key Management
- **RFC 8446** — TLS 1.3
- **RFC 8996** — Deprecating TLS 1.0/1.1
- **RFC 8659** — DNS CAA
- **RFC 6797** — HSTS
- **CA/Browser Forum Baseline Requirements** (validade máxima de cert)
- **AWS KMS docs** — envelope encryption, key rotation, policies
- **GCP Cloud KMS docs** — symmetric/asymmetric, HSM, EKM
- **HashiCorp Vault docs** — dynamic secrets, transit, PKI, auth methods
- **AWS WAF / Shield docs**
- **Cloudflare WAF / Bot Management / Magic Transit docs**
- **OWASP Core Rule Set (CRS)** v4 — github.com/coreruleset
- **Let's Encrypt documentation** — ACME, rate limits, best practices
- **Sigstore / Cosign docs** — assinatura de cargas, transparency log Rekor
- **SPIFFE / SPIRE specs** — workload identity

### Tier Prata (autoritativas secundárias)

- **Mozilla Server Side TLS** (wiki.mozilla.org/Security/Server_Side_TLS) — Modern/Intermediate/Old + generator
- **SSL Labs Best Practices** (Ivan Ristić)
- **Google Zanzibar paper** (ReBAC reference)
- **Cedar policy language** (AWS) — docs oficiais
- **OpenFGA docs** (CNCF) — implementação open de Zanzibar
- **Open Policy Agent (OPA) docs**

### Tier Bronze

- **Cloudflare Learning Center** — explicações de DDoS, bot management
- **AWS Security Blog** — patterns de KMS, IAM
- **HashiCorp Learn** — tutoriais de Vault

## Triangulação (claims com 3+ fontes Ouro)

| Claim | Fontes | Nível de certeza |
|---|---|---|
| TLS 1.0/1.1 deprecados, usar 1.2+/1.3 | RFC 8996, NIST SP 800-52r2, Mozilla SSL, PCI-DSS v4 | Verdade Absoluta |
| BOLA é #1 do OWASP API Top 10 | OWASP API Top 10 2019 e 2023, OWASP ASVS | Verdade Absoluta |
| JWT `alg: none` e algorithm confusion são vulnerabilidades reais | RFC 8725 (JWT BCP), OWASP JWT Cheat Sheet, Auth0 blog, PortSwigger | Verdade Absoluta |
| ABAC > RBAC para multi-tenant dinâmico | NIST SP 800-162, AWS Cedar docs, Google Zanzibar paper | Verdade Provável Forte |
| Envelope encryption (DEK/KEK) é padrão para dados at-rest em volume | AWS KMS docs, GCP KMS docs, Vault Transit docs | Verdade Absoluta |
| Workload identity (OIDC federation) substitui long-lived keys em CI | GitHub Actions docs, AWS IAM docs, GCP Workload Identity Federation docs | Verdade Absoluta |
| Rotação automática de cert é mandatória (validade ≤ 398d) | CA/Browser Forum BR, Let's Encrypt docs, Apple/Google announcements | Verdade Absoluta |
| HSTS preload é necessário para proteger primeiro acesso | RFC 6797, hstspreload.org (Chromium), Mozilla MDN | Verdade Absoluta |
| OWASP CRS é o conjunto padrão de regras WAF | OWASP CRS docs, AWS WAF managed rules, Cloudflare docs | Verdade Provável Forte |
| Cipher suites AEAD (GCM, ChaCha20-Poly1305) são os únicos seguros em TLS 1.2+ | RFC 8446, Mozilla TLS, NIST SP 800-52r2 | Verdade Absoluta |
| MFA via SMS é fraco (SIM swap) — preferir FIDO2/TOTP | NIST SP 800-63B, CISA, Microsoft Identity blog | Verdade Absoluta |
| CAA records previnem misissuance de cert | RFC 8659, Let's Encrypt docs, Sectigo docs | Verdade Absoluta |

## Ausências e alertas

- **Verdade Popular sem Validação Primária:** "VPC privada é zona de confiança" — refutada por NIST SP 800-207 (Zero Trust); tráfego interno também deve ser autenticado/encriptado (mTLS).
- **Silêncio significativo:** documentação de muitos vendors omite que OCSP stapling sem resolver DNS no servidor é silenciosamente desativado — bug clássico em nginx.
- **Desatualização temporal:** posts pré-2020 ainda recomendam SHA-1 / TLS 1.0 "pra compatibilidade" — ignorar.

## Status

- [x] Nível 1 (diagnóstico de lacuna: erro de profundidade — domínio amplo, dispersão de fontes)
- [x] Nível 2 (hierarquia: Ouro priorizado — RFCs, NIST, OWASP, docs oficiais)
- [x] Nível 3 (triangulação ≥3 fontes para claims críticos)
- [x] Nível 6 (síntese operacional executável)
- [ ] Nível 4 (escavação por vendor específico — deferido para `references/` da skill)
- [ ] Nível 7 (monitoramento contínuo — definir em `08-monitoramento.md` do bundle final)

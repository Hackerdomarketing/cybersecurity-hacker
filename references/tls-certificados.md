# TLS e Certificados
> Consultado por: auditor-seguranca. Fonte: estudo-base 03 + RFC 8446 (TLS 1.3), RFC 8996 (deprecação TLS 1.0/1.1), RFC 6797 (HSTS), RFC 8659 (CAA), NIST SP 800-52 Rev 2, Mozilla Server Side TLS, CA/Browser Forum Baseline Requirements, Let's Encrypt docs.

## Princípio operacional

- **TLS 1.3 por padrão; TLS 1.2 só com cipher suites AEAD; TLS 1.0/1.1 e SSL nunca** (RFC 8996).
- **Renovação automática ou nada.** Certificado com renovação manual expira num domingo e o site cai.
- **HTTPS sempre:** redirect 301 de HTTP para HTTPS + HSTS em toda resposta.
- **VPC não é zona de confiança** (NIST SP 800-207): se o TLS termina no balanceador, o tráfego até o backend também deve ir cifrado.
- **Stack-aware:** em Vercel, Netlify, Cloudflare, Render e similares, TLS e renovação são gerenciados pela plataforma — o auditor verifica só HSTS, redirect, domínios customizados e CAA. Configuração de cipher só importa quando há servidor próprio (nginx, Caddy, Apache, Node `https`, balanceador em IaC).
- **Este auditor roda local:** avaliar por configuração. Rodar `testssl.sh` ou SSL Labs contra o domínio é teste externo — sugerir ao usuário, não executar sem autorização.

### Versões

| Versão | Status | Uso |
|---|---|---|
| SSL 2.0/3.0 | Quebrado | Nunca |
| TLS 1.0/1.1 | Deprecado (RFC 8996) | Nunca |
| TLS 1.2 | Aceito | Só com ECDHE + AES-GCM / ChaCha20-Poly1305 |
| TLS 1.3 (RFC 8446) | Padrão atual | Default |

**Cipher suites (Mozilla):** Modern = só TLS 1.3 (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`). Intermediate = TLS 1.2 + 1.3 com ECDHE + AEAD — escolha padrão para site público. **Banidos:** RC4, DES, 3DES, MD5, SHA-1 em assinatura, NULL, EXPORT, anônimos, CBC.

### Conceitos

- **HSTS:** `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` + inscrição em hstspreload.org para proteger até o primeiro acesso.
- **CAA (RFC 8659):** registro DNS que diz quais autoridades podem emitir certificado para o domínio; `iodef` avisa tentativas.
- **Certificate Transparency:** todo certificado público vai para logs públicos; monitorar (crt.sh, Cert Spotter) revela emissão indevida.
- **Revogação (OCSP x CRL):** OCSP stapling é o servidor anexar a prova de que o certificado não foi revogado, mas **só faz sentido se a CA do certificado ainda opera OCSP**. Desde o ballot SC-063 (em vigor em 2024-03-15) o OCSP é **opcional** para as CAs públicas e as CRLs passaram a ser obrigatórias (Baseline Requirements, histórico de versões: 2.0.1 "Make OCSP optional, require CRLs"). O **Let's Encrypt encerrou o OCSP em 2025**: a partir de 2025-01-30 pedidos com a extensão Must-Staple passaram a falhar (exceto para contas que já tinham emitido um certificado assim), em 2025-05-07 removeu as URLs de OCSP dos certificados (e Must-Staple falha para todos, inclusive renovações) e em 2025-08-06 desligou os responders; a revogação passou a ser publicada só por CRL. Resultado: para certificados do Let's Encrypt, **stapling não tem o que anexar e Must-Staple é obsoleto** — não recomendar nenhum dos dois. Para CAs comerciais que ainda emitem com URL de OCSP no certificado, stapling continua válido como otimização de desempenho e privacidade; em nginx, sem diretiva `resolver` ele fica silenciosamente desligado. (fonte oficial conferida em 2026-12-12: https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life e https://letsencrypt.org/2024/12/05/ending-ocsp/ ; Baseline Requirements https://github.com/cabforum/servercert/blob/main/docs/BR.md)
- **mTLS:** cliente e servidor apresentam certificado; padrão entre serviços internos (service mesh, Vault PKI, SPIFFE).
- **Validade (ballot SC-081v3, já aprovado e em vigor desde 2025-05-16):** o máximo para certificados públicos cai em degraus, conforme a data de **emissão**: até 2026-03-14 = 398 dias; de **2026-03-15** = **200 dias**; de **2027-03-15** = **100 dias**; de **2029-03-15** = **47 dias**. O período de reaproveitamento da validação de domínio (DCV) também encolhe: 398 dias antes de 2026-03-15, 200 dias, 100 dias e, a partir de 2029-03-15, **10 dias** — ou seja, a validação manual de domínio fica inviável e a automação (ACME) passa a ser obrigatória na prática. (fonte oficial conferida em 2026-12-12: Baseline Requirements §4.2.1 e §6.3.2, https://github.com/cabforum/servercert/blob/main/docs/BR.md ; ballot https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)
- **Let's Encrypt:** o padrão ainda é 90 dias; certificados de 6 dias estão disponíveis como opção para todos; o plano publicado é reduzir o máximo para 45 dias até fevereiro de 2028, antes do teto de 47 dias de 2029. Renovar "a cada 60 dias" fixo no cron ou assumir 90 dias em qualquer script é frágil — usar o intervalo de renovação do cliente ACME (certbot, cert-manager, Caddy) ou ARI. (fonte oficial conferida em 2026-12-12: https://letsencrypt.org/docs/cert-lifetimes/ ; o item sobre ARI não foi conferido nessa página — [conferir na fonte oficial])
- Tratar renovação manual como inaceitável: com 200 dias hoje e 100 dias em 2027, um certificado comprado e instalado à mão passa a exigir 2 a 4 trocas por ano e, em 2029, cerca de 8.
- **Pinning em app mobile:** fixar o certificado no app impede MitM, mas se o pin for hardcoded sem pins de backup/atualização remota, a rotação do certificado quebra o app de todos os usuários.

## O que procurar no código

```bash
# nginx / Apache / Caddy
rg -n 'ssl_protocols|SSLProtocol|ssl_ciphers|SSLCipherSuite|ssl_stapling|resolver |ssl_prefer_server_ciphers|tls ' -g '*.conf' -g 'Caddyfile' -g 'httpd*'
rg -n -i 'must-staple|must_staple|status_request|ocsp' -g '*.conf' -g '*.tf' -g '*.yaml' -g '*.yml' -g '*.sh'   # Must-Staple / OCSP em cert do Let's Encrypt = obsoleto
rg -n 'TLSv1(\.0|\.1)?\b|SSLv3|RC4|3DES|DES-CBC|NULL|EXPORT|aNULL' -g '*.conf'

# Node / Python
rg -n "minVersion|secureProtocol|ciphers:|rejectUnauthorized: *false|NODE_TLS_REJECT_UNAUTHORIZED|verify=False|CERT_NONE|InsecureSkipVerify"

# IaC: balanceadores e CDN
rg -n 'ssl_policy|security_policy|minimum_protocol_version|ELBSecurityPolicy|TLSv1\.2_2021|min_tls_version' -g '*.tf' -g '*.yaml'
rg -n 'protocol *= *"HTTP"|listener.*port *= *80' -g '*.tf'

# Certificado autoassinado / chave no repo
git ls-files | grep -E '\.(pem|key|crt|p12|pfx)$'
rg -n 'selfsigned|self-signed|openssl req -x509' .

# Renovação
rg -n 'certbot|cert-manager|ClusterIssuer|acme|aws_acm_certificate|google_certificate_manager' .
rg -n 'renew|--days|-days [0-9]+|validity|duration:|renewBefore' -g '*.sh' -g '*.yaml' -g '*.yml' -g 'crontab' -g '*.tf' .   # intervalos de renovação fixos e validade pedida
crontab -l 2>/dev/null | grep -i certbot; systemctl list-timers 2>/dev/null | grep -i certbot

# HSTS e redirect
rg -n 'Strict-Transport-Security|return 301 https|forceSSL|force_https|redirect.*https' .

# Pinning mobile
rg -n 'network_security_config|pin-set|TrustKit|CertificatePinner|NSPinnedDomains|ssl_pinning' .
```

## Checks com severidade

| Check | Severidade |
|---|---|
| Certificado autoassinado em produção (sem CA interna controlada) | CRÍTICO |
| Verificação de certificado desligada no cliente (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify`) em produção | CRÍTICO |
| Chave privada do certificado versionada no git | CRÍTICO (ver `secrets.md`) |
| TLS < 1.2 aceito | ALTO |
| Ciphers fracos (RC4, 3DES, NULL, EXPORT, anônimos) | ALTO |
| Sem renovação automática (Let's Encrypt sem cert-manager/certbot agendado; cert comprado renovado à mão) | ALTO (sobe para CRÍTICO em domínio de pagamento/login sem alerta de expiração, porque a validade máxima cai para 200 dias desde 2026-03-15, 100 em 2027 e 47 em 2029) |
| Renovação com intervalo fixo que assume 90 dias (cron "a cada 60 dias", `duration`/`renewBefore` hardcoded) ou emissão manual por DNS-01 sem automação | MÉDIO (quebra quando a validade encurtar) |
| Must-Staple (`--must-staple`, `tls-feature`/`status_request` no CSR) pedido a certificado do Let's Encrypt | MÉDIO (obsoleto: a emissão com Must-Staple foi desativada em 2025; risco de falha de emissão/renovação) |
| HTTPS opcional / redirect HTTP→HTTPS ausente | ALTO |
| TLS termina no balanceador e segue HTTP puro até backend com dado sensível | ALTO (MÉDIO se rede isolada e sem dado sensível) |
| HSTS ausente em SaaS público | MÉDIO |
| HSTS com `max-age` < 1 ano ou sem `includeSubDomains` | BAIXO |
| CBC em TLS 1.2 (padding oracle) — usar só AEAD | MÉDIO |
| Pinning hardcoded em app mobile sem pin de backup/atualização | MÉDIO |
| mTLS configurado mas só um lado valida | MÉDIO |
| Chave RSA < 2048 bits | ALTO; ECDSA P-256/P-384 preferido |
| Wildcard `*.dominio` espalhado em muitos hosts | MÉDIO |
| Sem alerta de expiração ≥ 30 dias antes | MÉDIO (BAIXO se plataforma gerencia) |
| OCSP stapling ligado (`ssl_stapling on`) com certificado de CA que **não** publica OCSP (ex.: Let's Encrypt desde 2025) | BAIXO (diretiva inútil; nginx registra aviso "no OCSP responder URL") |
| OCSP stapling ligado em CA que ainda opera OCSP, mas sem `resolver` (nginx) | BAIXO |
| Servidor/cliente configurado para **exigir** OCSP (hard-fail) com CA sem OCSP | MÉDIO (derruba conexões) |
| CAA ausente no DNS | BAIXO |
| Certificate Transparency monitoring ausente (crt.sh, Cert Spotter) | BAIXO |
| Domínio fora da HSTS preload list | BAIXO |

## Padrão correto

```nginx
server {
  listen 80;  server_name exemplo.com.br;
  return 301 https://$host$request_uri;
}
server {
  listen 443 ssl;  http2 on;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
  # OCSP stapling: só ligar se a CA do seu certificado ainda publica OCSP.
  # Let's Encrypt encerrou o OCSP em 2025 — com ele, deixar estas 2 linhas de fora:
  # ssl_stapling on; ssl_stapling_verify on; resolver 1.1.1.1 8.8.8.8 valid=300s;
  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
}
```
```
; DNS — só Let's Encrypt pode emitir, avisos por e-mail
exemplo.com.br. CAA 0 issue "letsencrypt.org"
exemplo.com.br. CAA 0 iodef "mailto:seguranca@exemplo.com.br"
```
Para gerar configuração atualizada por servidor, usar o Mozilla SSL Configuration Generator (perfil Intermediate).

## Antipadrões

- Manter TLS 1.0/1.1 "por compatibilidade" — quebra PCI-DSS.
- Certificado autoassinado em produção e `rejectUnauthorized: false` para "fazer funcionar".
- Renovação manual com lembrete na agenda.
- TLS terminado no balanceador e HTTP puro dentro da VPC.
- Sem HSTS (primeiro acesso exposto a sslstrip); HSTS sem preload.
- Sem CAA: qualquer autoridade pode emitir para o domínio.
- Mesma chave privada em N servidores sem rotação.
- `ssl_stapling on` sem `resolver`, ou stapling/Must-Staple copiado de tutorial antigo para certificado do Let's Encrypt (OCSP acabou em 2025).
- Script de renovação que assume validade de 90 dias (ou 398) para sempre.

## Como explicar ao usuário leigo

- **TLS / HTTPS** [o cadeado do navegador: a conversa entre o visitante e o site vai embaralhada] — é mandar a carta num envelope lacrado em vez de cartão-postal que o carteiro lê.
- **Certificado** [o documento digital que prova que o site é mesmo seu] — é o RG do site; se for "autoassinado", é um RG que você mesmo imprimiu em casa.
- **Renovação automática** — o certificado tem validade curta e as regras do setor a estão encurtando de propósito (hoje no máximo 200 dias, em 2027 só 100, em 2029 só 47); renovar à mão é como depender de lembrar de renovar o seguro do carro toda semana. Um esquecimento e o site mostra "não seguro" para todo cliente.
- **Revogação / OCSP** [a lista de "certificados cancelados" que o navegador consulta] — antes cada cartório atendia por telefone (OCSP); o Let's Encrypt fechou esse telefone em 2025 e agora publica uma lista impressa (CRL). Configurar "grampo" de resposta do telefone (stapling) para um cartório que já desligou o telefone não adianta nada.
- **HSTS** [instrução que manda o navegador nunca mais abrir seu site sem cadeado] — é avisar o porteiro: "esse morador só entra pela porta blindada".
- **Versões antigas de TLS / ciphers fracos** [jeitos antigos de embaralhar que já foram quebrados] — é um cadeado que já tem chave-mestra vendida na internet.
- **CAA** [registro que diz quais empresas podem emitir certificado para o seu domínio] — é deixar no cartório o nome de quem pode tirar segunda via do seu documento.

## Fontes

- Estudo-base 03, domínio TLS e certificados (versões, ciphers, conceitos, checks, antipadrões)
- RFC 8446 (TLS 1.3); RFC 8996 (deprecação TLS 1.0/1.1); RFC 6797 (HSTS); RFC 8659 (CAA)
- NIST SP 800-52 Rev 2 (TLS); NIST SP 800-207 (Zero Trust)
- Mozilla Server Side TLS + SSL Configuration Generator
- CA/Browser Forum Baseline Requirements (validade máxima e reuso de validação, §4.2.1 e §6.3.2): https://github.com/cabforum/servercert/blob/main/docs/BR.md ; ballot SC-081v3: https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/ (conferido em 2026-12-12)
- Let's Encrypt: fim do OCSP (https://letsencrypt.org/2024/12/05/ending-ocsp/ e https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life) e tempos de vida (https://letsencrypt.org/docs/cert-lifetimes/), conferidos em 2026-12-12; docs ACME; hstspreload.org; SSL Labs Best Practices
- OWASP Mobile (certificate pinning)

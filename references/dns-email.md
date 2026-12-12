# DNS e Email Deliverability (SPF, DKIM, DMARC, MX, BIMI, DNSSEC, CAA)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + RFC 7208 (SPF), RFC 6376 + RFC 8301 (DKIM e tamanhos de chave), RFC 9989 (DMARC, maio/2026, obsoleta a RFC 7489 e a RFC 9091), RFC 8617 (ARC), RFC 8058 (One-Click Unsubscribe), RFC 7505 (null MX), RFC 8659 (CAA), RFC 4033-4035 (DNSSEC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), BIMI Group spec, M3AAWG Sender BCP, Google/Yahoo Sender Guidelines (fev/2024) e Microsoft Outlook.com high-volume senders (maio/2025). Revisado em 2026-12-12.

## Princípio operacional

**Email não é "entregar mensagem", é passar 3 portões de identidade (SPF + DKIM + DMARC) e ainda convencer o filtro de reputação.** SPF autoriza IPs, DKIM assina o conteúdo, DMARC alinha os dois ao domínio visível no `From:` e diz o que fazer quando falha. BIMI só vale com DMARC em `p=quarantine`/`p=reject`. DNS é a superfície mais subestimada: sem DNSSEC e CAA, um takeover de DNS ou emissão indevida de certificado quebra tudo acima.

**Regra inviolável do auditor:** verificação é estática (IaC, docs, configs). NÃO rodar `dig`/`nslookup`. Se precisar confirmar o registro real, marcar como VALIDAÇÃO HUMANA. Se o projeto não envia email, deliverability vai para "não-aplicáveis".

## O que procurar no código

- Terraform: `aws_route53_record`, `cloudflare_record`, `google_dns_record_set`, `dns.tf`; `aws_route53_zone` + `aws_route53_key_signing_key` (DNSSEC)
- `vercel.json`, `wrangler.toml`, `netlify.toml`, zone files (`*.zone`, `db.*`)
- Vendors de email: `@sendgrid/mail`, `postmark`, `mailgun.js`, `@aws-sdk/client-ses`, `resend`, `nodemailer`
- Documentação de setup (`docs/`, `README`) com registros a publicar

```bash
grep -rnE 'v=spf1' .                        # SPF
grep -rnE '\+all|\?all' .                    # SPF permissivo
grep -rnE '_domainkey' .                     # DKIM
grep -rnE 'v=DMARC1' . ; grep -rnE 'p=none' .
grep -rnE 'v=DMARC1' . | grep -vE '\bsp='        # DMARC sem sp= (subdomínios herdam p=; ver abaixo)
grep -rnE 'v=DMARC1.*pct=' .                        # pct= é legado (removido da RFC 9989)
grep -rniE 'type\s*=\s*"MX"|\bMX\b' --include='*.tf' --include='*.zone' .   # MX; domínio sem e-mail deveria ter null MX (RFC 7505)
grep -rnE 'mynetworks|smtpd_relay_restrictions|smtpd_recipient_restrictions|permit_mynetworks|relay_domains' .   # configs de servidor SMTP próprio (relay)
grep -rnE 'type\s*=\s*"CAA"|issue "' --include='*.tf'
grep -rnE 'type\s*=\s*"CNAME"' -A3 --include='*.tf' | grep -E 's3|herokuapp|azurewebsites|github\.io|cloudfront|netlify|vercel'
grep -rnE 'ttl\s*=\s*(86400|172800|604800)' --include='*.tf'
grep -rnE '(mailgun|sendgrid|google-site-verification|_amazonses)' --include='*.tf'
```

## Checks com severidade

| Check | Severidade |
|---|---|
| Servidor SMTP próprio configurado de forma que sugere relay aberto (`mynetworks = 0.0.0.0/0`, `permit` sem restrição em `smtpd_relay_restrictions`/`smtpd_recipient_restrictions`, conector que aceita relay de qualquer origem) | ALTO por leitura estática da configuração; CRÍTICO somente se a VALIDAÇÃO HUMANA confirmar relay aberto. Não se aplica quando o MX aponta para provedor gerenciado (Google Workspace, Microsoft 365, Zoho etc.): o relay é responsabilidade do provedor |
| Confirmar se um MX realmente aceita relay aberto | **VALIDAÇÃO HUMANA** — não dá para provar por leitura de arquivos e o auditor não roda `dig`/`telnet`/`swaks`. Verificação segura, a cargo do dono: só no servidor que ele mesmo opera, a partir de uma máquina fora da rede dele, tentar enviar uma mensagem com remetente e destinatário ambos externos ao domínio e que ele controla (duas caixas dele em provedores diferentes), por exemplo com o teste "Test Mail Server" de um serviço de diagnóstico de e-mail conhecido ou com `swaks`; o servidor correto recusa (resposta 5xx de relay negado). Nunca testar servidor de terceiros nem enviar para destinatários que não sejam do dono |
| Subdomain takeover risk (CNAME para S3/Heroku/Azure/GitHub Pages deletado) | CRÍTICO |
| SPF ausente, `+all`, ou `~all` quando a postura exige `-all` | ALTO |
| Mais de um registro SPF no mesmo nome (RFC 7208 permite só 1) ou SPF acima de 10 lookups DNS (RFC 7208 §4.6.4) | ALTO |
| DKIM ausente | ALTO |
| DMARC ausente, ou `p=none` permanente depois de SPF+DKIM consolidados | ALTO |
| DMARC com `p=reject`/`quarantine` mas sem `sp=` explícito quando subdomínios têm política diferente (sem `sp=`, subdomínios existentes herdam `p=`; subdomínios que não enviam e-mail deveriam ter `sp=reject`) | BAIXO (informativo se a herança é desejada) |
| DMARC usando `pct=` para rampa gradual (legado: a RFC 9989 removeu `pct` e criou `t=y/n`; receptores podem ainda honrar `pct`, mas só 0 e 100 são tratados de forma confiável) | BAIXO |
| Domínio que não recebe e-mail sem null MX (`MX 0 .`, RFC 7505) | BAIXO (MÉDIO se o domínio é alvo de phishing/spoofing: sem null MX, remetentes insistem em A/AAAA por dias) |
| Remetente em volume (5.000+ mensagens/dia para Gmail ou para Outlook.com/Hotmail/Live) sem SPF, DKIM e DMARC alinhados | ALTO (Gmail/Yahoo desde fev/2024; Outlook.com desde 2025-05-05: tráfego não conforme vai para Junk e a rejeição `550 5.7.515` está prevista) |
| DMARC sem `rua=` (ninguém lê relatório de abuso) | MÉDIO |
| DKIM com chave RSA < 1024 bits (RFC 8301: verificadores NÃO devem considerar a assinatura válida) ou assinatura `rsa-sha1` (RFC 8301: NÃO deve ser usada) | ALTO |
| DKIM com chave RSA de exatamente 1024 bits (aceita pela RFC 8301, que exige no mínimo 1024; o recomendado é 2048) ou sem seletor versionado para rotação | MÉDIO (BAIXO se a rotação é regular) |
| Sem registro CAA (qualquer CA pode emitir certificado) | MÉDIO |
| DNSSEC ausente em domínio crítico (pagamento, login, email) | MÉDIO |
| Sem MTA-STS/TLS-RPT em domínio que recebe email sensível | MÉDIO |
| Wildcard DNS (`*.dominio.com`) em zona sensível | MÉDIO |
| App sem validação de `Host` header / guard contra DNS rebinding em fetch de URL | MÉDIO (cruza com `midia.md` SSRF) |
| BIMI publicado sem DMARC enforcement (é ignorado) | BAIXO |
| TXT de verificação antigos (Mailgun de anos atrás esquecido) | BAIXO (limpeza) |
| TTLs muito longos em registros que mudam (impede rollback rápido) | BAIXO |
| Envio de marketing sem `List-Unsubscribe` + `List-Unsubscribe-Post` (RFC 8058) | ALTO (ver `notificacoes.md`) |
| Status real dos registros publicados (o que está no DNS de verdade) | VALIDAÇÃO HUMANA |

## Padrão correto

```dns
dominio.com.             TXT  "v=spf1 include:_spf.google.com include:sendgrid.net -all"
s1._domainkey.dominio.com CNAME s1.domainkey.u123.wl.sendgrid.net.
_dmarc.dominio.com.      TXT  "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:dmarc@dominio.com; adkim=r; aspf=r"
dominio.com.             CAA  0 issue "letsencrypt.org"
dominio.com.             CAA  0 iodef "mailto:seguranca@dominio.com"
; Domínio que NÃO recebe e-mail (parked ou só de envio): null MX + SPF/DMARC restritivos
parked.com.              MX   0 .
parked.com.              TXT  "v=spf1 -all"
_dmarc.parked.com.       TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@dominio.com"
_mta-sts.dominio.com.    TXT  "v=STSv1; id=20261201"
_smtp._tls.dominio.com.  TXT  "v=TLSRPTv1; rua=mailto:tls@dominio.com"
```

Transição DMARC: `p=none` (coletar) → `p=quarantine` → `p=reject`, sem ficar em `none` indefinidamente (o bundle recomenda transicionar em até 90 dias).

**Tags DMARC (RFC 9989, maio/2026, obsoleta a RFC 7489):** `p=` política do domínio; `sp=` política para subdomínios existentes (se ausente, valem o `p=` ou o `np=`); `np=` política para subdomínios inexistentes (veio da RFC 9091); `t=y|n` (modo de teste, padrão `n`; `y` pede que o receptor aplique um nível abaixo da política, ex. `reject` vira `quarantine`) substitui o uso gradual de `pct=`; `psd=` marca domínios de sufixo público. **`pct`, `rf` e `ri` foram removidos**: `pct` ainda aparece em muitos registros e em implementações antigas, mas não faz parte do protocolo atual — para rampa gradual, preferir mudar `p=` por etapas e usar `t=y`. Em subdomínio, `sp=` é ignorado se publicado no próprio subdomínio (vale na descoberta de política). (fonte oficial conferida em 2026-12-12: https://www.rfc-editor.org/rfc/rfc9989.html , seções 4.7, Apêndice A.6 e C.5)

**Null MX (RFC 7505):** domínio que não recebe e-mail publica um único MX com preferência 0 e destino `.` e nenhum outro MX; assim remetentes recebem falha imediata em vez de tentar A/AAAA por dias. (fonte oficial conferida em 2026-12-12: https://www.rfc-editor.org/rfc/rfc7505)

**DKIM — tamanho de chave (RFC 8301):** quem assina DEVE usar RSA de pelo menos 1024 bits e DEVERIA usar pelo menos 2048; verificadores DEVEM validar de 1024 a 4096 bits e NÃO DEVEM considerar válida assinatura com chave menor que 1024; `rsa-sha1` NÃO DEVE ser usado. (fonte oficial conferida em 2026-12-12: https://www.rfc-editor.org/rfc/rfc8301 , seções 3.1 e 3.2)

**Remetentes em volume — requisitos dos grandes provedores (conferidos em 2026-12-12):**
- *Gmail* (5.000+ mensagens/dia para contas Gmail, desde 2024-02-01): SPF e DKIM, DMARC publicado (pode ser `p=none`) com alinhamento do `From:` com SPF ou DKIM, DKIM com pelo menos 1024 bits (2048 recomendado), DNS direto e reverso válidos, TLS, taxa de spam no Postmaster Tools abaixo de 0,30%, cancelamento em um clique (`List-Unsubscribe` + `List-Unsubscribe-Post`) para mensagens de marketing/assinadas. Fonte: https://support.google.com/a/answer/81126
- *Yahoo*: SPF e DKIM, DMARC pelo menos `p=none` com alinhamento, cancelamento em um clique processado em até 2 dias, spam abaixo de 0,3%, DNS direto/reverso. A página oficial não informa o limite de 5.000/dia — [conferir na fonte oficial]. Fonte: https://senders.yahooinc.com/best-practices/
- *Outlook.com / Hotmail / Live (Microsoft consumer)*: vale para domínios que enviam mais de 5.000 mensagens por dia para essas caixas; a partir de **2025-05-05**; SPF deve passar, DKIM deve passar e DMARC publicado com pelo menos `p=none` alinhado a SPF ou DKIM (ambos preferível). Mensagens não conformes vão para Junk; a Microsoft diz que a rejeição (`550 5.7.515 Access denied, sending domain ... does not meet the required authentication level`) virá em data a anunciar — a versão 4.0 do comunicado (30/04/2025) não traz data; não encontrei data posterior, [conferir na fonte oficial]. Recomenda também cancelamento funcional e endereço From/Reply-To válido; SPF com mais de 10 consultas DNS pode falhar. Fontes: https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730 e https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com
- Conformidade para volume não vale só para quem envia marketing: se o projeto envia e-mail transacional em escala, tratar do mesmo jeito.

## Antipadrões

- SPF com `+all` ou dois registros SPF separados (concatenar em um só)
- DMARC `p=none` "para coletar dados" que vira permanente
- BIMI sem DMARC enforcement; achar que "marca verificada" no Gmail vem sem VMC
- Mesma chave DKIM por anos sem rotação
- PTR reverso não casando com EHLO/HELO
- Ignorar relatórios DMARC RUA
- CNAME apontando para app deletado no Heroku/S3 (qualquer um registra o nome e assume o subdomínio)
- Domínio crítico sem DNSSEC: comprometer o registrar = redirecionar tudo
- Transacional e marketing no mesmo domínio/IP de envio

## Como explicar ao usuário leigo

- **SPF** [lista pública dos carteiros autorizados a entregar cartas em nome da sua empresa]. Sem ela, qualquer um manda email "como se fosse você".
- **DKIM** [lacre com carimbo da empresa no envelope]. Se alguém abrir e mexer, o lacre quebra e o destinatário percebe.
- **DMARC** [instrução ao correio: "se a carta não tiver carteiro autorizado nem lacre, jogue fora"]. `p=none` = "só me avise", não protege.
- **Subdomain takeover** [placa da sua loja apontando para um ponto comercial que você já devolveu]. Quem alugar o ponto passa a usar sua placa para enganar clientes.
- **CAA** [lista de quais cartórios podem emitir o RG (certificado de segurança) do seu site].
- **DNSSEC** [assinatura que prova que o endereço do seu site na "lista telefônica da internet" não foi trocado].
- **Relay aberto** [caixa de correio que aceita postar carta de qualquer um em seu nome]. Vira fábrica de spam e seu domínio vai para lista negra. Não dá para descobrir só lendo os arquivos do projeto: quem administra o servidor precisa fazer um teste de envio controlado no próprio servidor, como pedir para um conhecido tentar postar uma carta de teste no seu correio para ver se ele recusa.
- **`sp=` no DMARC** [a regra do porteiro para as filiais (subdomínios) da empresa]. Sem ela, as filiais seguem a regra da matriz; com ela, dá para ser mais rígido com as filiais que nunca enviam carta.
- **Null MX** [uma placa na porta dizendo "aqui não recebemos cartas"]. Quem tenta mandar para esse endereço recebe a recusa na hora, em vez de ficar tentando por dias.

## Fontes

- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 8301 (DKIM: tamanhos de chave e algoritmos), RFC 8463 (DKIM Ed25519), RFC 9989 (DMARC; obsoleta RFC 7489 e RFC 9091), RFC 7505 (null MX), RFC 8617 (ARC), RFC 8058 (One-Click Unsubscribe)
- RFC 8659 (CAA), RFC 4033-4035 (DNSSEC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT)
- BIMI Group Specification
- M3AAWG Sender Best Common Practices
- Google Gmail Sender Guidelines e Yahoo Sender Best Practices (fev/2024); Microsoft Outlook.com high-volume sender requirements (comunicado de 2025-04-02, atualizado 2025-04-30); Google Postmaster Tools; Microsoft SNDS
- Estudo-base 05, domínio "DNS e Email Deliverability"

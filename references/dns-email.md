# DNS e Email Deliverability (SPF, DKIM, DMARC, MX, BIMI, DNSSEC, CAA)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8617 (ARC), RFC 8058 (One-Click Unsubscribe), RFC 8659 (CAA), RFC 4033-4035 (DNSSEC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), BIMI Group spec, M3AAWG Sender BCP, Google/Yahoo Sender Guidelines (fev/2024).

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
grep -rnE 'type\s*=\s*"CAA"|issue "' --include='*.tf'
grep -rnE 'type\s*=\s*"CNAME"' -A3 --include='*.tf' | grep -E 's3|herokuapp|azurewebsites|github\.io|cloudfront|netlify|vercel'
grep -rnE 'ttl\s*=\s*(86400|172800|604800)' --include='*.tf'
grep -rnE '(mailgun|sendgrid|google-site-verification|_amazonses)' --include='*.tf'
```

## Checks com severidade

| Check | Severidade |
|---|---|
| MX apontando para servidor que aceita relay aberto | CRÍTICO |
| Subdomain takeover risk (CNAME para S3/Heroku/Azure/GitHub Pages deletado) | CRÍTICO |
| SPF ausente, `+all`, ou `~all` quando a postura exige `-all` | ALTO |
| Mais de um registro SPF no mesmo nome (RFC 7208 permite só 1) ou SPF acima de 10 lookups DNS (RFC 7208 §4.6.4) | ALTO |
| DKIM ausente | ALTO |
| DMARC ausente, ou `p=none` permanente depois de SPF+DKIM consolidados | ALTO |
| DMARC sem `rua=` (ninguém lê relatório de abuso) | MÉDIO |
| DKIM com chave < 2048 bits ou sem seletor versionado para rotação | MÉDIO |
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
_dmarc.dominio.com.      TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@dominio.com; adkim=r; aspf=r"
dominio.com.             CAA  0 issue "letsencrypt.org"
dominio.com.             CAA  0 iodef "mailto:seguranca@dominio.com"
_mta-sts.dominio.com.    TXT  "v=STSv1; id=20261201"
_smtp._tls.dominio.com.  TXT  "v=TLSRPTv1; rua=mailto:tls@dominio.com"
```

Transição DMARC: `p=none` (coletar) → `p=quarantine` → `p=reject`, sem ficar em `none` indefinidamente (o bundle recomenda transicionar em até 90 dias).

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
- **Relay aberto** [caixa de correio que aceita postar carta de qualquer um em seu nome]. Vira fábrica de spam e seu domínio vai para lista negra.

## Fontes

- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 8463 (DKIM Ed25519), RFC 7489 (DMARC), RFC 8617 (ARC), RFC 8058 (One-Click Unsubscribe)
- RFC 8659 (CAA), RFC 4033-4035 (DNSSEC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT)
- BIMI Group Specification
- M3AAWG Sender Best Common Practices
- Google Gmail Sender Guidelines e Yahoo Sender Best Practices (fev/2024); Google Postmaster Tools; Microsoft SNDS
- Estudo-base 05, domínio "DNS e Email Deliverability"

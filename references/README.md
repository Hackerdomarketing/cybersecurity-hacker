# Índice das referências — cybersecurity-hacker

37 manuais de domínio + estudo-base. Cada auditor do MODO B lê só os da sua família.
Todo manual segue o mesmo formato: princípio → o que procurar no código → checks com severidade → padrão correto → antipadrões → como explicar ao leigo → fontes.

## Transversais

| Arquivo | Uso |
|---|---|
| `ai-vibe-coding.md` | 24 checks para apps feitos com IA (Claude Code, Cursor, Lovable…). MODO A + vários auditores |
| `testes-ativos.md` | Protocolo do MODO C (ataque real em ambiente de teste) + scripts `testar-ataques.py` e `procurar-chaves-expostas.py` |
| `estudo-base/` | Pesquisa de origem dos manuais. Consultar para fontes e triangulação |

## Família Operação — `auditor-operacao`
`observabilidade.md` · `disaster-recovery.md` · `incident-response.md` · `finops.md`

## Família Segurança — `auditor-seguranca`
`secrets.md` (chaves expostas, padrões regex) · `secret-management.md` · `iam-authz.md` (IDOR, RBAC) · `waf-ddos.md` · `tls-certificados.md`

## Família Dados — `auditor-dados`
`codigo-owasp.md` (XSS, SQL/NoSQL injection, login bypass) · `dependencias.md` · `storage-objetos.md` · `filas-jobs.md` · `webhooks.md` · `migrations.md` · `search.md` · `etl-dw.md` · `logs.md` · `backup.md`

## Família Interface — `auditor-interface`
`api-gateway.md` (rate limit, CORS) · `infra-rede.md` · `dns-email.md` · `real-time.md` · `notificacoes.md` · `midia.md` (upload, SVG, SSRF)

## Família Produto — `auditor-produto`
`pagamentos.md` (preço adulterado, cupom, corrida, webhook, plataformas BR) · `analytics.md` · `feature-flags.md` · `i18n-a11y.md` · `admin-panel.md` · `multi-tenancy.md`

## Família Conformidade — `auditor-conformidade`
`lgpd.md` (bases legais, direitos do titular, cookies, ANPD, checklist de infoprodutor) · `iac.md` · `devex.md` · `ml-ai-infra.md` (OWASP LLM Top 10)

## Itens marcados para conferir na fonte oficial

Os manuais marcam com **[conferir na fonte oficial]** o que não foi possível confirmar em 3 fontes durante a construção. Principais:
- `lgpd.md`: números e prazos das Resoluções CD/ANPD 2/2022, 4/2023, 15/2024, 18/2024, 19/2024; versão vigente do guia de cookies.
- `webhooks.md` / `pagamentos.md`: formato exato da assinatura de webhook de Mercado Pago, Kiwify, Eduzz, Pagar.me, Asaas.
- `secrets.md`: tamanhos de alguns formatos de chave (aproximados); formatos novos Supabase `sb_secret_`/`sb_publishable_`.
- `ml-ai-infra.md`: numeração da edição 2025 do OWASP LLM Top 10 (citar pelo nome do risco).
- `iac.md`: `use_lockfile` do Terraform e criptografia de state do OpenTofu nas versões atuais.

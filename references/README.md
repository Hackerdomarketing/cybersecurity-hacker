# Índice das referências — cybersecurity-hacker

38 manuais de domínio + estudo-base. Cada auditor do MODO B lê só os da sua família.
Última revisão geral: 2026-12-12 — afirmações corrigidas levam "(fonte oficial conferida em 2026-12-12: URL)" ao lado.
Todo manual segue o mesmo formato: princípio → o que procurar no código → checks com severidade → padrão correto → antipadrões → como explicar ao leigo → fontes.

## Transversais

| Arquivo | Uso |
|---|---|
| `ai-vibe-coding.md` | 24 checks para apps feitos com IA (Claude Code, Cursor, Lovable…). MODO A + vários auditores |
| `testes-ativos.md` | Protocolo do MODO C (ataque real em ambiente de teste) + scripts `testar-ataques.py` e `procurar-chaves-expostas.py` |
| `estudo-base/` | Pesquisa de origem dos manuais (retrato de 2026-05 com correções pontuais em 2026-12-12). Os auditores só abrem quando um manual não responde |

## Família Operação — `auditor-operacao`
`observabilidade.md` · `disaster-recovery.md` · `incident-response.md` · `finops.md`

## Família Segurança — `auditor-seguranca`
`secrets.md` (chaves expostas, padrões regex) · `secret-management.md` · `iam-authz.md` (IDOR, RBAC) · `waf-ddos.md` · `tls-certificados.md`

## Família Dados — `auditor-dados`
`codigo-owasp.md` (OWASP Top 10:2025, XSS, SQL/NoSQL injection, login bypass, CSRF, clickjacking, prototype pollution, GraphQL, ReDoS) · `dependencias.md` · `storage-objetos.md` · `filas-jobs.md` · `webhooks.md` (fonte única da mecânica de webhook: assinatura por plataforma, idempotência, reconsulta, webhooks de saída) · `migrations.md` · `search.md` · `etl-dw.md` · `logs.md` · `backup.md`

## Família Interface — `auditor-interface`
`api-gateway.md` (rate limit, IP real do cliente, CORS — fonte única de CORS) · `infra-rede.md` · `dns-email.md` · `real-time.md` · `notificacoes.md` (inclui WhatsApp oficial e não oficial) · `midia.md` (upload, SVG, SSRF, zip bomb, vídeo de curso pago)

## Família Produto — `auditor-produto`
`pagamentos.md` (preço adulterado, cupom, corrida, Pix, reversões; mecânica de webhook em `webhooks.md`) · `analytics.md` · `feature-flags.md` · `i18n-a11y.md` · `admin-panel.md` · `multi-tenancy.md` (inclui RLS/views/funções/Realtime do Supabase)

## Família Conformidade — `auditor-conformidade`
`lgpd.md` (bases legais, direitos do titular, cookies, ANPD, checklist de infoprodutor) · `iac.md` · `devex.md` · `ml-ai-infra.md` (OWASP LLM Top 10:2025, agentes de IA e MCP) · `containers.md` (Docker e Kubernetes)

## Itens marcados para conferir na fonte oficial

Os manuais marcam com **[conferir na fonte oficial]** (ou `[conferir na documentação oficial da <plataforma>]`) o que não foi possível confirmar em documentação oficial. Pendências da revisão de 2026-12-12:
- `webhooks.md`: política de retentativa e reconsulta da Hotmart; codificação da assinatura da Eduzz; mecanismo de assinatura do Pagar.me v5; regras de `data.id` do Mercado Pago.
- `notificacoes.md`: assinatura de webhook da Z-API e da Evolution API (não documentada pelos fornecedores).
- `midia.md`: restrição por domínio da VTurb.
- `analytics.md`: nomes de atributos do Hotjar e sanitizadores do LogRocket.
- `dns-email.md`: data de rejeição do Outlook.com para remetentes em massa.
- `codigo-owasp.md` / `ml-ai-infra.md`: tabelas de correspondência 2021→2025 e 2023→2025 montadas por tema (a OWASP não publica uma tabela única); alcance da proteção CSRF das Server Actions do Next.js.
- `lgpd.md`: números e prazos das Resoluções CD/ANPD; versão vigente do guia de cookies.

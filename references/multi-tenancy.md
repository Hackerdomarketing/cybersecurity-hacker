# Multi-tenancy

> Consultado por: auditor-produto. Fonte: estudo-base 06 + AWS Well-Architected SaaS Lens, Microsoft Azure Multitenant SaaS patterns, PostgreSQL Docs (Row Security Policies), Supabase Docs (RLS), OWASP API Security Top 10 2023 (API1 BOLA), Auth0 multi-tenant patterns.

## Princípio operacional

**Multi-tenancy é a prioridade nº 1 do auditor-produto: vazar dado entre clientes é sempre o achado mais grave.** Tenant [cada cliente/empresa/escola/workspace dentro do seu sistema] precisa ser isolado em **todas** as camadas — query, cache, storage, busca, jobs, backup, logs, analytics. Uma camada esquecida basta.

Regra de ouro: **o `tenant_id` vem da sessão autenticada, nunca do pedido.** E o isolamento é defense-in-depth: escopo obrigatório no ORM + RLS no banco + teste automatizado de vazamento cruzado (AWS SaaS Lens, Microsoft, Postgres docs — nível Ouro).

| Modelo | Isolamento | Custo | Uso típico |
|---|---|---|---|
| Pool (banco compartilhado, `tenant_id` por linha) | Baixo | Baixo | muitos tenants pequenos |
| Bridge (schema por tenant) | Médio | Médio | B2B médio porte |
| Silo (banco por tenant) | Alto | Alto | enterprise, regulados |
| Híbrido (free em pool, enterprise em silo) | Variável | Variável | tiers |

## O que procurar no código

**Mapear o modelo:** colunas `tenant_id`, `org_id`, `organization_id`, `workspace_id`, `account_id`, `escola_id`, `company_id`; `search_path` por schema; múltiplas connection strings.

**Query sem filtro de tenant (IDOR entre tenants / BOLA):**
- grep: `findUnique\(\{\s*where:\s*\{\s*id` / `findById\(` / `WHERE id = \$1` / `.eq\('id'` sem `tenant_id`/`org_id` na mesma cláusula
- rotas `/:id` (`/api/projetos/:id`, `/api/alunos/:id`) que buscam por ID e não comparam o tenant do registro com o da sessão
- `update`/`delete` por ID sem tenant (pior que leitura)

**tenant_id vindo do request:**
- grep: `req\.headers\[['"]x-(tenant|org|workspace)` / `req\.(body|query|params)\.(tenantId|tenant_id|orgId|org_id|workspaceId)`
- tenant derivado só do subdomínio (`req.hostname.split('.')[0]`) sem conferir vínculo do usuário com aquele tenant

**JWT:** claims sem `tenant_id`/`org_id`, forçando lookup ou, pior, confiança no header.

**RLS:**
- Postgres: `ENABLE ROW LEVEL SECURITY` ausente nas tabelas com `tenant_id`; policies `USING (true)`; app conectando como owner/superuser (RLS não se aplica ao owner sem `FORCE ROW LEVEL SECURITY`)
- Supabase: tabelas no schema `public` sem RLS; uso de `service_role` no cliente (ver `ai-vibe-coding.md`, item 9)

**Storage:** chaves S3/R2/Supabase Storage sem prefixo de tenant (`uploads/${arquivo}` em vez de `tenants/${tenantId}/...`); signed URL gerada para qualquer `key` recebida (ver `ai-vibe-coding.md`, item 16).

**Cache/busca:** Redis keys sem tenant (`cache:user:${id}`); índice Algolia/Meilisearch/Elastic/Typesense único sem filtro obrigatório ou sem API key com filtro embutido (secured/tenant token).

**Jobs:** workers (`bullmq`, `sidekiq`, `celery`, `inngest`, `trigger.dev`, cron) que processam sem receber/definir `tenant_id`, ou que fazem `SELECT * FROM ...` global e agem em nome de um tenant.

**Backup/export:** scripts de export/restore por tenant que fazem dump completo; restore de um tenant sobrescrevendo/expondo outros.

**Impersonation entre tenants:** funções `loginAs`/`switchOrg`/`assumeTenant` sem checar que o operador é staff da plataforma e sem log (ver `admin-panel.md`).

## Checks com severidade

| Check | Severidade |
|---|---|
| `tenant_id` ausente em queries (`SELECT ... WHERE id = ?` sem tenant) — IDOR entre tenants | CRÍTICO |
| `tenant_id` vindo de header/body/query sem validar contra a sessão | CRÍTICO |
| Multi-tenancy só por subdomínio sem reforço no backend | CRÍTICO |
| Pool model sem Row-Level Security (ou RLS com `USING (true)` / app como owner) | CRÍTICO |
| Storage de objetos sem path prefix por tenant / signed URL para qualquer key | CRÍTICO |
| Backup/export que não respeita fronteira de tenant | CRÍTICO |
| Admin de um tenant consegue agir em outro (troca de `org_id` na URL) | CRÍTICO |
| Impersonation entre tenants sem restrição a staff e sem audit log | CRÍTICO |
| JWT sem `tenant_id` no claim | ALTO |
| Search index sem partição/filtro obrigatório por tenant | ALTO |
| Background job sem contexto de tenant | ALTO |
| Cache com key sem tenant | ALTO |
| Erro/stack trace expondo dado ou ID de outro tenant | ALTO |
| Sem teste automatizado de vazamento cruzado (2 tenants, A não vê B) | ALTO |
| Offboarding que apaga só o banco principal (esquece storage, busca, cache, backup, vendors) | ALTO |
| Rate limit / quotas globais em vez de por tenant (noisy neighbor) | MÉDIO |
| Flags/config/branding de tenant não isolados | MÉDIO |
| Estratégia (pool/bridge/silo) não documentada | BAIXO |

## Padrão correto

```ts
// tenant vem da sessão; repositório com escopo obrigatório
const tenantId = req.sessao.tenantId;                 // nunca req.headers['x-tenant-id']
const projeto = await db.projeto.findFirst({ where: { id: req.params.id, tenantId } });
if (!projeto) return res.sendStatus(404);             // 404, não 403: não confirmar existência
```
```sql
-- defense-in-depth no Postgres
ALTER TABLE projetos ENABLE ROW LEVEL SECURITY;
ALTER TABLE projetos FORCE ROW LEVEL SECURITY;
CREATE POLICY isolamento_tenant ON projetos
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
-- por transação: SET LOCAL app.tenant_id = '<tenant da sessão>';
```
Teste obrigatório: criar tenant A e B, autenticar como A, tentar ler/editar/apagar cada recurso de B por ID (API, storage, busca, export) — tudo deve falhar. Jobs recebem `tenantId` no payload e definem o contexto antes de qualquer query. Cache: `tenant:${tenantId}:...`. Storage: `tenants/${tenantId}/...` + signed URL só após checar dono.

## Antipadrões

- Query sem `WHERE tenant_id = X` (bug clássico)
- Confiar em `X-Tenant-Id` ou no subdomínio sem checar vínculo do usuário
- Cache global com key sem tenant
- Índice de busca único com filtro aplicado só no front
- Deletar tenant apagando só linhas do banco principal
- Free tier em pool sem limites (um tenant pesado derruba os outros)
- `service_role`/superuser na aplicação, desligando RLS na prática

## Como explicar ao usuário leigo

- **Tenant** [cada cliente que usa o seu sistema como se fosse só dele — uma escola, uma empresa, um aluno-produtor] — cada apartamento de um prédio.
- **Vazamento entre tenants / IDOR** [trocar um número na URL e ver os dados de outro cliente] — a chave do apartamento 101 abrir o 102.
- **tenant_id da sessão** [o sistema sabe de qual cliente você é pelo seu login, não pelo que você diz] — o porteiro confere o seu cadastro, não acredita quando você diz "sou do 102".
- **RLS** [regra dentro do próprio banco de dados que só devolve linhas do seu cliente] — fechadura em cada porta, além do porteiro na entrada.
- **Prefixo no storage** [cada cliente tem sua pasta separada para arquivos] — cada morador com seu próprio box na garagem.
- **Impersonation** [a equipe de suporte entrar na conta de um cliente] — o síndico entrar num apartamento: só com motivo, registrado, e sem mexer em nada.

## Fontes

- AWS Well-Architected — SaaS Lens (tenant isolation, pool/bridge/silo)
- Microsoft Learn — Architect multitenant solutions on Azure / Multi-tenant SaaS database tenancy patterns
- PostgreSQL Docs — Row Security Policies (`ENABLE`/`FORCE ROW LEVEL SECURITY`, `current_setting`)
- Supabase Docs — Row Level Security
- OWASP API Security Top 10 2023 — API1 Broken Object Level Authorization
- Auth0 Docs — Multi-tenant application best practices (Organizations)
- Estudo-base 06 — seção Multi-tenancy; `references/ai-vibe-coding.md` itens 9 e 16

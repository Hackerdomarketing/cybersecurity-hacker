# Multi-tenancy

> Consultado por: auditor-produto. Fonte: estudo-base 06 + AWS Well-Architected SaaS Lens, Microsoft Azure Multitenant SaaS patterns, PostgreSQL Docs (Row Security Policies), Supabase Docs (RLS, Realtime Authorization, Postgres Changes), OWASP API Security Top 10 2023 (API1 BOLA), Auth0 multi-tenant patterns.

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
- Supabase: tabelas no schema `public` sem RLS; uso de `service_role` no cliente (ver `ai-vibe-coding.md`, item 9). Checks específicos (views, `SECURITY DEFINER`, Realtime, migrations) na seção "Supabase: checks específicos" abaixo.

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
| **Supabase:** tabela nova no schema `public` (ou outro schema exposto) criada **sem** `ENABLE ROW LEVEL SECURITY` na mesma migration | CRÍTICO (qualquer um com a chave `anon` lê/escreve) |
| **Supabase:** view em schema exposto sobre tabela com RLS **sem** `with (security_invoker = true)` (Postgres 15+) — a view roda como dono e ignora a RLS | CRÍTICO (vaza todas as linhas de todos os tenants) |
| **Supabase:** função `SECURITY DEFINER` em schema exposto à Data API (`public`) e/ou **sem `set search_path = ''`** | ALTO (CRÍTICO se não checa `auth.uid()`/tenant dentro e devolve ou altera dados) |
| **Supabase Realtime:** canais Broadcast/Presence sem RLS em `realtime.messages`, cliente sem `private: true` ou "Allow public access" ligado — qualquer um entra no tópico de outro tenant | ALTO (CRÍTICO se trafega dado sensível) |
| **Supabase Realtime Postgres Changes:** esperar que a RLS filtre eventos `DELETE` (não filtra) ou expor tabela sensível na publicação sem necessidade | MÉDIO |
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

## Supabase: checks específicos (conferidos na documentação oficial em 2026-12-12)

O Supabase expõe o schema `public` por uma API automática (Data API/PostgREST): o que não tem RLS fica aberto a quem tiver a chave pública `anon`. Quatro armadilhas que aparecem muito em apps feitos com IA:

1. **Toda tabela nova em schema exposto precisa de RLS na MESMA migration.** A doc oficial: "uma tabela em schema exposto sem RLS é legível e gravável por qualquer role com grant. Habilite RLS em toda tabela de schema exposto" (fonte oficial conferida em 2026-12-12: https://supabase.com/docs/guides/database/postgres/row-level-security). Habilitar RLS sem policy bloqueia tudo (seguro por padrão); o erro é esquecer o `enable`. O Supabase também documenta, como **exemplo que você mesmo cria**, um *event trigger* (`rls_auto_enable()`) que liga RLS automaticamente em tabelas novas de `public` (https://supabase.com/docs/guides/database/postgres/event-triggers) — bom como rede de segurança, mas **não** substitui o `enable` explícito na migration (o repositório precisa funcionar em qualquer ambiente).
2. **Views ignoram a RLS por padrão** ("views bypass RLS by default because they are usually created with the `postgres` user"). No Postgres 15+, crie com `with (security_invoker = true)`; em versões antigas, revogue acesso de `anon`/`authenticated` ou coloque a view em schema não exposto (mesma fonte).
3. **Funções `SECURITY DEFINER`** rodam com os privilégios de quem as criou (em geral `postgres`, que tem `bypassrls`). A doc manda pôr `set search_path = ''` em toda função assim e qualificar os nomes (`public.tabela`); sem isso, quem chama pode apontar um nome não qualificado para um objeto seu e executá-lo com os privilégios do dono. Funções em schema exposto ficam chamáveis por RPC pela Data API: coloque-as num schema **não exposto** (ex.: `private`) quando forem só auxiliares de policy, e dentro de funções expostas valide `auth.uid()` e o tenant (mesma fonte).
4. **Realtime tem autorização própria.** Para Broadcast/Presence privados: (a) crie policies RLS em `realtime.messages` (use `realtime.topic()` para amarrar o tópico ao tenant, ex.: `tenant:<id>`); (b) no cliente abra o canal com `config: { private: true }`; (c) desligue "Allow public access" em Realtime Settings, senão canais públicos continuam aceitos. A RLS **já está habilitada** em `realtime.messages`: não faça `ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY` na migration (falha por posse da tabela) (fonte oficial conferida em 2026-12-12: https://supabase.com/docs/guides/realtime/authorization). Em **Postgres Changes**, `INSERT`/`UPDATE` só vão a quem pode ler a linha, mas **`DELETE` é exceção: o Realtime não aplica RLS** — não coloque dado sensível no payload de delete e prefira `replica identity` padrão (https://supabase.com/docs/guides/realtime/postgres-changes).

```bash
# Greps sobre as migrations (rodar na raiz do repositório)
# (a) arquivos que criam tabela em public mas nunca habilitam RLS
for f in $(grep -rliE 'create table( if not exists)? +(public\.)?[a-z_"]+' supabase/migrations 2>/dev/null); do
  grep -qiE 'enable row level security' "$f" || echo "SEM RLS NA MIGRATION: $f"
done
# comparar por tabela (uma migration pode criar duas tabelas e habilitar só uma):
grep -rhoiE 'create table( if not exists)? +(public\.)?[a-z_"]+' supabase/migrations | awk '{print tolower($NF)}' | sed 's/public\.//;s/"//g' | sort -u > "$TMPDIR/tabelas.txt"
grep -rhoiE 'alter table +(only +)?(public\.)?[a-z_"]+ +enable row level security' supabase/migrations | awk '{print tolower($3=="only"?$4:$3)}' | sed 's/public\.//;s/"//g' | sort -u > "$TMPDIR/com_rls.txt"
comm -23 "$TMPDIR/tabelas.txt" "$TMPDIR/com_rls.txt"                                        # tabelas sem RLS
# (b) views sem security_invoker
grep -rniE 'create( or replace)? view' supabase/migrations | grep -viE 'security_invoker' 
# (c) SECURITY DEFINER sem search_path fixo (olhar o corpo: o set vem antes do $$)
grep -rniE 'security definer' supabase/migrations
grep -rLiE "set search_path *(=|to) *''" $(grep -rliE 'security definer' supabase/migrations) 2>/dev/null
# (d) policies frouxas e Realtime
grep -rniE 'using *\( *true *\)|with check *\( *true *\)' supabase/migrations
grep -rniE "\.channel\(" src app 2>/dev/null | grep -v 'private: *true'            # canais sem private:true
grep -rniE 'service_role|SUPABASE_SERVICE' src app pages 2>/dev/null | grep -iE 'NEXT_PUBLIC|VITE_|use client'
```
(Esses greps são triagem — o resultado precisa de leitura humana: tabelas sem RLS podem ser intencionais, como tabela pública de produtos, e devem estar documentadas.)

```sql
-- view que respeita a RLS de quem consulta (Postgres 15+)
create view public.minhas_matriculas with (security_invoker = true) as
  select m.* from public.matriculas m;

-- função auxiliar de policy: schema NÃO exposto, search_path vazio, nomes qualificados
create function private.pertence_ao_tenant(t uuid) returns boolean
language sql security definer set search_path = '' stable as $$
  select exists (select 1 from public.membros where tenant_id = t and user_id = (select auth.uid()))
$$;

-- Realtime privado por tenant (tópico 'tenant:<uuid>')
create policy "membro le o canal do tenant" on realtime.messages for select to authenticated
using ( private.pertence_ao_tenant( split_part((select realtime.topic()), ':', 2)::uuid ) );
```
```ts
supabase.channel(`tenant:${tenantId}`, { config: { private: true } })   // sem private:true o canal não passa pela policy
```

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
- **View sem `security_invoker`** [uma "janela" que mostra os dados da tabela protegida]. Sem esse ajuste ela olha com a chave do dono do prédio, não com a sua: mostra o apartamento de todo mundo.
- **Função `SECURITY DEFINER`** [uma função que roda com os poderes de quem a criou]. É o porteiro que abre qualquer porta se alguém pedir direito; se o pedido não for conferido (ou se o caminho de nomes não for fixo), qualquer um engana o porteiro.
- **Realtime privado** [o canal de "ao vivo" do seu app, como o chat da turma]. Sem canal privado e regra no banco, qualquer pessoa que souber o nome do canal entra e escuta.

## Fontes

- AWS Well-Architected — SaaS Lens (tenant isolation, pool/bridge/silo)
- Microsoft Learn — Architect multitenant solutions on Azure / Multi-tenant SaaS database tenancy patterns
- PostgreSQL Docs — Row Security Policies (`ENABLE`/`FORCE ROW LEVEL SECURITY`, `current_setting`)
- Supabase Docs — Row Level Security (views `security_invoker`, `SECURITY DEFINER` + `search_path`, "enable RLS on every table in an exposed schema"): https://supabase.com/docs/guides/database/postgres/row-level-security
- Supabase Docs — Realtime Authorization (`realtime.messages`, `private: true`, `realtime.topic()`, "Allow public access"): https://supabase.com/docs/guides/realtime/authorization; Postgres Changes (DELETE sem RLS): https://supabase.com/docs/guides/realtime/postgres-changes; Event triggers (`rls_auto_enable`): https://supabase.com/docs/guides/database/postgres/event-triggers
- OWASP API Security Top 10 2023 — API1 Broken Object Level Authorization
- Auth0 Docs — Multi-tenant application best practices (Organizations)
- Estudo-base 06 — seção Multi-tenancy; `references/ai-vibe-coding.md` itens 9 e 16

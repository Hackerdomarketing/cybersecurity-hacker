# Migrations zero-downtime (expand-contract, locks, índices)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio Migrations) + PostgreSQL docs (ALTER TABLE lock levels, CREATE INDEX CONCURRENTLY, NOT VALID, lock_timeout), Sadalage & Ambler *Refactoring Databases*, gh-ost / pt-online-schema-change, docs Prisma/Alembic/Flyway/Liquibase/Rails/Django.

## Princípio operacional

**Migration que toma lock exclusivo de tabela grande em produção = sistema parado.** Durante um deploy, versões antiga e nova do código convivem por minutos; por isso **toda mudança de schema deve ser compatível com as duas versões** (pelo menos numa direção). O padrão é **expand-contract**: primeiro *expande* (adiciona o novo sem tirar o velho), migra os dados aos poucos, troca a leitura, e só no fim *contrai* (remove o velho) — cada fase num deploy separado.

## Expand-contract em 5 fases (renomear `email_address` → `email`)

1. **Expand** — `ADD COLUMN email` nullable, sem default pesado.
2. **Dual-write + backfill** — código escreve nas duas; backfill copia em lotes (1k–10k linhas, com pausa), idempotente.
3. **Trocar leitura** — lê `email` (fallback para a antiga); validar: `SELECT count(*) WHERE email IS NULL AND email_address IS NOT NULL` = 0.
4. **Parar dual-write** — escreve só em `email`.
5. **Contract** — `DROP COLUMN email_address` após janela de rollback (7–14 dias).

## O que procurar no código

```bash
ls -d migrations/ prisma/migrations/ alembic/versions/ db/migrate/ supabase/migrations/ */migrations/ 2>/dev/null
# Índice bloqueante (Postgres)
grep -rnE 'CREATE (UNIQUE )?INDEX' migrations/ prisma/migrations/ supabase/migrations/ db/ 2>/dev/null | grep -v CONCURRENTLY
grep -rnE 'add_index' db/migrate/ 2>/dev/null | grep -v 'algorithm: :concurrently'
# NOT NULL / FK / tipo / rename / drop
grep -rnE 'NOT NULL|SET NOT NULL|ALTER COLUMN .* TYPE|RENAME COLUMN|DROP COLUMN|DROP TABLE|ADD (CONSTRAINT .* )?FOREIGN KEY' migrations/ prisma/migrations/ supabase/migrations/ 2>/dev/null
grep -rnE 'rename_column|remove_column|op\.alter_column|op\.drop_column|RenameField|RemoveField' . 2>/dev/null
# UPDATE em massa sem lote
grep -rnE '^\s*UPDATE [a-z_]+ SET' migrations/ prisma/migrations/ supabase/migrations/ 2>/dev/null | grep -viE 'WHERE .*(id|ctid) (IN|BETWEEN|<)'
# Timeout de lock
grep -rnE 'lock_timeout|statement_timeout' migrations/ prisma/ supabase/ 2>/dev/null
# Migration rodando no boot da app (multi-instância disputa)
grep -rnE 'migrate (deploy|dev)|db push|sequelize db:migrate|alembic upgrade|manage\.py migrate|rails db:migrate' package.json Dockerfile* Procfile docker-compose*.yml entrypoint*.sh start*.sh 2>/dev/null
grep -rnE 'synchronize:\s*true|sync\(\{\s*(alter|force):\s*true|migrationsRun:\s*true|runMigrations\(' src/ 2>/dev/null
# Migration editada depois de aplicada (se houver git)
git log --diff-filter=M --name-only -- '*migrations*' 2>/dev/null | head
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| M1 | `ADD COLUMN ... NOT NULL` em tabela grande em produção (sem default falha em tabela com linhas; com default volátil ou em MySQL/PG < 11 reescreve a tabela sob lock) | **CRÍTICO** em produção |
| M2 | `CREATE INDEX` sem `CONCURRENTLY` (Postgres) em tabela de produção | **ALTO** — bloqueia escritas |
| M3 | `DROP COLUMN`/`DROP TABLE` no mesmo deploy em que o código deixa de usar (sem expand-contract) | **ALTO** — quebra a versão antiga ainda rodando |
| M4 | Rename de coluna/tabela direto | **ALTO** — mesmo motivo |
| M5 | `UPDATE` na tabela inteira em uma única query (sem lotes) | **ALTO** — transação longa, lock, bloat |
| M6 | Migrations rodando no boot da app com várias instâncias / `synchronize: true` / `db push` em prod | **ALTO** — corrida entre instâncias e schema alterado sem revisão |
| M7 | `SET NOT NULL` ou FK adicionados direto (sem `NOT VALID` + `VALIDATE`) | **ALTO** em tabela grande |
| M8 | `ALTER COLUMN TYPE` em tabela grande | **ALTO** — reescrita sob lock |
| M9 | Sem `lock_timeout`/`statement_timeout` na sessão da migration | **MÉDIO** — fila de locks derruba o banco |
| M10 | Sem plano de rollback testado (só "roda o down") | **MÉDIO** |
| M11 | Migration já aplicada foi editada | **MÉDIO** — ambientes divergem |
| M12 | SQL solto aplicado à mão em prod, sem ferramenta versionada / CI | **MÉDIO** |
| M13 | Migration não testada em staging com volume realista | **BAIXO** |

## Padrão correto (Postgres)

```sql
SET lock_timeout = '3s'; SET statement_timeout = '15min';
-- índice sem bloquear escrita (fora de transação: no Prisma/Rails/Django marcar a migration como não-transacional)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_pedidos_cliente ON pedidos (cliente_id);
-- NOT NULL em 3 etapas
ALTER TABLE pedidos ADD CONSTRAINT pedidos_email_nn CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE pedidos VALIDATE CONSTRAINT pedidos_email_nn;     -- lock leve
ALTER TABLE pedidos ALTER COLUMN email SET NOT NULL;          -- rápido (PG 12+ usa o CHECK validado)
-- FK em 2 etapas
ALTER TABLE itens ADD CONSTRAINT itens_pedido_fk FOREIGN KEY (pedido_id) REFERENCES pedidos(id) NOT VALID;
ALTER TABLE itens VALIDATE CONSTRAINT itens_pedido_fk;
```
Backfill em lotes num script idempotente: `UPDATE ... WHERE id IN (SELECT id ... WHERE email IS NULL LIMIT 5000)` em loop com pausa, monitorando replication lag. Migration roda **uma vez**, como passo do pipeline de deploy (job de release), não no `start` de cada instância. MySQL: `ALGORITHM=INPLACE, LOCK=NONE` quando suportado; senão `gh-ost`/`pt-online-schema-change`.

## Antipadrões

- Renomear coluna e subir o código novo no mesmo deploy
- `ADD COLUMN ... NOT NULL DEFAULT 'x'` em tabela de milhões de linhas em MySQL/PG antigo
- Backfill com um único `UPDATE` na tabela toda
- `DROP TABLE` no mesmo deploy que remove a referência no código
- Dev rodando migration manualmente em prod pelo terminal
- Editar migration já mergeada "para corrigir"

## Como explicar ao usuário leigo

- **Migration** [alteração na estrutura do banco de dados: criar coluna, mudar nome, criar índice]. É uma reforma na casa com a família morando dentro.
- **Lock** [o banco "tranca" a tabela enquanto mexe nela; ninguém compra, ninguém se cadastra]. É interditar a cozinha do restaurante no horário do almoço.
- **Expand-contract** [primeiro constrói o novo ao lado do velho, muda todo mundo para o novo, e só depois demole o velho]. É fazer a ponte nova ao lado da antiga e só derrubar a antiga quando ninguém mais passa por ela.
- **Índice CONCURRENTLY** [criar o "sumário" da tabela sem trancá-la]. Organizar a estante da loja com ela aberta, sem fechar as portas.

## Fontes

- Estudo-base 04 — Domínio Migrations Zero-Downtime (5 fases, checks, antipadrões, triangulação expand-contract e CONCURRENTLY)
- PostgreSQL docs — ALTER TABLE (lock levels, NOT VALID/VALIDATE), CREATE INDEX CONCURRENTLY, lock_timeout/statement_timeout
- Pramod Sadalage & Scott Ambler, *Refactoring Databases* (2006); Martin Fowler — ParallelChange
- GitHub gh-ost; Percona pt-online-schema-change; GitLab Database Migration Style Guide
- Docs: Prisma Migrate (`migrate deploy` vs `db push`), Alembic, Flyway, Liquibase, Rails/Django migrations, TypeORM `synchronize`

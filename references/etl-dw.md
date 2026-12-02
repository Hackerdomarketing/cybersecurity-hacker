# ETL / ELT e Data Warehouse (pipelines, lineage, PII no DW)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio ETL e DW) + dbt Best Practices, Snowflake (Masking/Row Access Policies, Access History), BigQuery (Policy Tags, column-level security, audit logs), DAMA-DMBOK 2, LGPD (arts. 6, 16 e 18) e GDPR (arts. 5 e 17). Violação de minimização como questão legal é do `auditor-conformidade`; aqui o foco é o vazamento técnico.

## Princípio operacional

**Data Warehouse é uma cópia do dado operacional otimizada para análise — e PII ali é problema dobrado: audiência maior (analistas, BI, ML), retenção longa (anos) e replicação para ferramentas externas (Looker, Metabase, planilhas, reverse ETL).** Regra: **PII só entra no DW com finalidade analítica clara, mascarada/hasheada por padrão e liberada só para papel específico e auditado.** O paradigma atual é ELT (carrega cru e transforma dentro do DW com dbt) — o que torna a camada *raw* o lugar mais perigoso: é ali que a PII bruta mora.

## O que procurar no código

```bash
ls -d dbt/ models/ airflow/ dags/ dagster/ prefect/ meltano* airbyte/ 2>/dev/null; ls dbt_project.yml 2>/dev/null
grep -rnE '"(@airbyte|dlt|@dagster)|^(apache-airflow|dbt-|dagster|prefect|dlt|pandas|pyspark|fivetran)' package.json requirements.txt pyproject.toml 2>/dev/null
# Cópia bruta "tudo de prod"
grep -rnE 'SELECT \*|select \*' models/ dags/ etl/ pipelines/ 2>/dev/null | head
grep -rnE "(include_all|sync_all_tables|tables:\s*\[\s*['\"]\*)" . 2>/dev/null
# PII nos modelos sem tratamento
grep -rnE '\b(cpf|email|telefone|phone|endereco|address|rg|birth|nascimento|card)\b' models/ dags/ 2>/dev/null | grep -viE 'sha2|sha256|md5|hash|mask|tokeniz|redact'
# Masking / policy tags / RLS presentes?
grep -rnE 'masking policy|MASKING POLICY|policy_tags|row access policy|ROW ACCESS POLICY' . 2>/dev/null
# Testes e contratos de schema
grep -rnE 'tests:|data_tests:|not_null|unique|accepted_values|relationships|contract:\s*\{?\s*enforced' models/ 2>/dev/null | head -3
grep -rnE 'great_expectations|pandera|pydantic|jsonschema|soda' . 2>/dev/null | head -3
# Retenção
grep -rnE 'retention|expiration_days|partition_expiration|DATA_RETENTION_TIME|TTL' models/ dbt_project.yml terraform/ 2>/dev/null
# Credenciais de conexão no código / DAG
grep -rnE '(password|passwd|secret|token)\s*[=:]\s*["'"'"'][^"'"'"'{]+' dags/ etl/ profiles.yml 2>/dev/null
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| E1 | PII copiada bruta para o DW sem masking/hash/tokenização | **ALTO** (LGPD: minimização) |
| E2 | Sem auditoria de quem acessa/consulta o DW (Access History / audit logs desligados) | **ALTO** |
| E3 | Sem retention policy no DW (PII acumula indefinidamente) | **ALTO** |
| E4 | Dashboard de BI com link público/compartilhamento aberto contendo dado sensível | **CRÍTICO** |
| E5 | Analista com `SELECT` em tudo (sem papéis, sem column/row-level security) | **ALTO** |
| E6 | Reverse ETL (Hightouch/Census/scripts) enviando PII para CRM sem auditoria | **ALTO** |
| E7 | Credencial do banco de produção hardcoded na DAG/`profiles.yml` commitado | **ALTO** (CRÍTICO se credencial de escrita) |
| E8 | Pipeline sem schema validation / dbt sem tests (corrompe métrica em silêncio) | **MÉDIO** |
| E9 | Lineage não documentado (não se sabe de onde veio nem para onde vai a coluna) | **MÉDIO** |
| E10 | Direito ao esquecimento não propagado ao DW, snapshots e backups | **MÉDIO** (VALIDAÇÃO HUMANA com `auditor-conformidade`) |
| E11 | ETL lendo do banco primário de produção com usuário de escrita (em vez de réplica read-only) | **MÉDIO** |
| E12 | Sem source freshness / alerta de pipeline parado | **BAIXO** |
| E13 | Sem particionamento nem limite de custo de query | **BAIXO** |
| E14 | Modelos dbt sem camadas (staging → intermediate → marts) | **BAIXO** |

## Padrão correto

```sql
-- dbt staging: PII sai da camada raw já tratada
select
  id as cliente_id,
  sha2(lower(trim(email)) || '{{ var("pii_salt") }}', 256) as email_hash,   -- permite join/dedup sem expor
  left(cep, 5) as cep_prefixo,                                               -- generaliza
  created_at
from {{ source('app', 'clientes') }}
```
```sql
-- Snowflake: mascaramento dinâmico por papel (só o DPO vê o valor real)
create masking policy mascara_email as (v string) returns string ->
  case when current_role() in ('DPO') then v else '***' end;
alter table clientes modify column email set masking policy mascara_email;
```
```yaml
# dbt: testes + contrato de schema
models:
  - name: stg_clientes
    config: { contract: { enforced: true } }
    columns:
      - name: cliente_id
        data_type: bigint
        data_tests: [not_null, unique]
```
Mais: ETL lendo de réplica read-only com usuário de leitura; `partition_expiration_days`/retenção por tabela; BI com SSO e grupos (nunca credencial compartilhada); acesso de exportação (CSV/S3) auditado.

## Antipadrões

- "Espelhar 100% do prod no DW pra facilitar" — PII vai para audiência ampla sem justificativa
- "O DW é interno, LGPD não se aplica" — aplica
- Planilha/Metabase público com lista de clientes
- dbt com um `.sql` gigante, sem testes — erro de métrica descoberto semanas depois
- Backup do DW na mesma conta cloud da produção (ver `backup.md`)
- Prometer exclusão de dados ao cliente sem apagar no DW e nos snapshots

## Como explicar ao usuário leigo

- **ETL / Data Warehouse** [sistema que copia os dados do seu app para outro lugar onde se fazem relatórios e painéis]. É tirar xerox de todas as fichas dos clientes para a sala de reunião.
- **PII** [dado que identifica uma pessoa: nome, CPF, email, telefone]. Se a xerox vai com CPF e telefone, todo mundo da sala passa a ter os dados de todos os clientes.
- **Masking / hash** [esconder ou embaralhar o dado de forma que ainda dá para contar e cruzar, mas não para ler]. É a ficha chegar com "Cliente #4821" em vez do nome — dá para somar as compras sem saber quem é.
- **Lineage** [o mapa de onde cada dado veio e para onde foi]. É a nota fiscal da informação: sem ela, ninguém sabe que relatório quebra quando algo muda.
- **Retenção** [por quanto tempo guardar]. Guardar para sempre é acumular risco: um vazamento leva anos de clientes de uma vez.

## Fontes

- Estudo-base 04 — Domínio ETL e Data Warehouse (padrões de PII, checks, antipadrões; triangulação PII no DW e dbt em camadas)
- dbt Best Practices (staging/intermediate/marts, tests, contracts, source freshness, snapshots)
- Snowflake docs — Masking Policies, Row Access Policies, Access History; BigQuery docs — Policy Tags, column-level security, Audit Logs
- DAMA-DMBOK 2 (Data Security, Metadata, Data Quality); Zhamak Dehghani, *Data Mesh*
- LGPD (Lei 13.709/2018) arts. 6, 16, 18; GDPR arts. 5 e 17; NIST SP 800-57 (gestão de chaves)

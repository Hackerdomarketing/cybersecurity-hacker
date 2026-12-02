# Search (Full-Text + Vector) — autorização no índice e vazamento de dado

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio Search) + Elasticsearch/OpenSearch Security, Algolia (Secured API Keys), Meilisearch (tenant tokens, API keys), pgvector README, OWASP API Security Top 10 2023 (API1 BOLA, API3 BOPLA, API4). Isolamento por usuário: `ai-vibe-coding.md` itens 9 e 16 (mesmo princípio aplicado ao índice).

## Princípio operacional

**O índice de busca é uma cópia derivada do banco — e as regras de acesso do banco NÃO vêm junto.** O RLS do Postgres não protege o Elasticsearch, o Algolia nem a tabela de embeddings do RAG. **Autorização tem que ser aplicada dentro da query do motor de busca** (filtro obrigatório por tenant/usuário, chave restrita), não filtrando no app depois — senão ranking, contagem e paginação vazam ou quebram. Banco é a fonte da verdade; o índice é projeção que precisa ser reconstruível.

## O que procurar no código

```bash
grep -nE '"(@elastic/elasticsearch|@opensearch-project/opensearch|algoliasearch|meilisearch|typesense|@pinecone-database/pinecone|@qdrant/js-client-rest|weaviate|chromadb)' package.json
grep -nE '^(elasticsearch|opensearch-py|algoliasearch|meilisearch|pinecone|qdrant-client|pgvector|chromadb)' requirements.txt pyproject.toml 2>/dev/null
# Chave administrativa no front (CRÍTICO)
grep -rnE '(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_[A-Z_]*(ADMIN|MASTER|WRITE|SECRET)[A-Z_]*KEY' . 2>/dev/null
grep -rnE 'algoliasearch\([^)]*(admin|ADMIN)|new MeiliSearch\(\{[^}]*masterKey|apiKey:\s*process\.env\.MEILI_MASTER' src/
# Filtro de tenant/dono na query?
grep -rnE '\.search\(|index\.search|client\.search|similarity_search|\.query\(\{' src/ | grep -viE 'filter|tenant|user_?id|owner|org_?id'
grep -rnE 'generateSecuredApiKey|tenant.?token|generateTenantToken|document_level_security|"query":\s*\{\s*"bool"' src/ 2>/dev/null   # bom sinal
# Cluster exposto / sem auth
grep -rnE 'xpack\.security\.enabled:\s*false|plugins\.security\.disabled:\s*true|network\.host:\s*0\.0\.0\.0' . 2>/dev/null
grep -rnE '9200:9200|7700:7700|6333:6333' docker-compose*.yml 2>/dev/null
# Highlight renderizado como HTML (XSS — ver codigo-owasp.md)
grep -rnE '_highlightResult|_formatted|highlight\.|snippet' src/ | grep -E 'dangerouslySetInnerHTML|innerHTML|v-html'
# PII indexada
grep -rnE "(attributesToIndex|searchableAttributes|properties)[^]]*(cpf|email|phone|telefone|endereco)" src/ 2>/dev/null
# Retorno do documento inteiro
grep -rnE '_source|attributesToRetrieve:\s*\[\s*["'"'"']\*' src/
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| S1 | Motor de busca exposto na internet sem auth (Elastic/OpenSearch/Meili/Qdrant com porta pública) | **CRÍTICO** |
| S2 | Sem multi-tenancy enforcement: busca retorna documentos de outros clientes/usuários (inclui RAG que recupera chunks de outro tenant) | **CRÍTICO** |
| S3 | Chave admin/master/write do Algolia/Meili/Elastic no código do front | **CRÍTICO** |
| S4 | ACL filtrada só no app depois da query (contagem/facetas/paginação vazam existência de docs) | **ALTO** |
| S5 | Índice com PII sem encryption at rest / PII indexada sem necessidade | **ALTO** |
| S6 | Sem rate limiting no endpoint de busca (DoS por query pesada, scraping da base) | **ALTO** |
| S7 | `_source` inteiro / `attributesToRetrieve: ['*']` devolvendo campos internos (`internal_notes`, custo, email) | **ALTO** |
| S8 | Highlight/snippet renderizado como HTML sem escape → XSS via busca | **MÉDIO** (sobe para ALTO se o conteúdo indexado vem de usuários) |
| S9 | Delete/soft-delete no banco não propagado para o índice (dado apagado continua buscável — relevante para LGPD) | **MÉDIO** |
| S10 | Sem query timeout | **MÉDIO** |
| S11 | Sem script de reindex completo testado | **MÉDIO** |
| S12 | Embedding sem versão do modelo gravada (troca de modelo mistura vetores incompatíveis) | **BAIXO** |
| S13 | Analyzer errado para pt-BR (stemming/stopwords) | **BAIXO** (qualidade, não segurança) |
| S14 | Sem log de "quem buscou o quê" em base sensível | **BAIXO** |

## Padrão correto

```ts
// Algolia: chave de busca restrita gerada no servidor por usuário (filtro embutido e não removível)
const chave = client.generateSecuredApiKey(process.env.ALGOLIA_SEARCH_KEY!, {
  filters: `org_id:${session.orgId}`, validUntil: Math.floor(Date.now() / 1000) + 3600,
})
// Meilisearch: tenant token com filtro por tenant; master key só no servidor
// Elasticsearch: filtro obrigatório no bool.filter, montado no servidor — nunca vindo do cliente
{ query: { bool: { must: [{ match: { texto: termo } }], filter: [{ term: { org_id: session.orgId } }] } },
  _source: ['id', 'titulo', 'resumo'], timeout: '3s' }
```
```sql
-- pgvector / RAG: o filtro de dono entra na MESMA query da similaridade (e RLS na tabela)
SELECT id, conteudo FROM documentos WHERE org_id = $1 ORDER BY embedding <=> $2 LIMIT 5;
```
Indexação via outbox + worker (ver `filas-jobs.md`); deletar no índice no mesmo fluxo do delete no banco.

## Antipadrões

- Filtrar permissão no app depois de buscar ("o usuário só vê 5 dos 100 resultados")
- Colocar a chave admin no front "porque a busca é no navegador"
- Indexar a tabela inteira (`SELECT *`) incluindo CPF, email, notas internas
- RAG que busca em todos os documentos da empresa e confia que o prompt "não vai mostrar o que não deve"
- Indexar de forma síncrona na escrita sem fallback (busca fora do ar derruba o cadastro)
- Trocar o modelo de embedding sem reindexar tudo

## Como explicar ao usuário leigo

- **Índice de busca** [cópia organizada dos seus dados feita só para buscar rápido, como o Google do seu sistema]. É o catálogo da biblioteca: se o catálogo lista os livros da sala restrita, qualquer um descobre que eles existem e o que dizem.
- **Multi-tenancy na busca** [cada cliente só encontra os próprios dados]. Sem isso, a cliente A digita "contrato" e vê os contratos da cliente B.
- **Chave admin no front** [senha-mestra do sistema de busca colocada dentro do site, onde qualquer visitante pode ver]. É deixar a chave-mestra do prédio pendurada na porta de entrada.
- **RAG** [quando a IA consulta seus documentos antes de responder]. Se a busca não filtra por dono, a IA "lê" documento de outro cliente e conta na resposta.

## Fontes

- Estudo-base 04 — Domínio Search (padrões de ACL, indexação, checks, antipadrões; triangulação "ACL no engine, não pós-query")
- Elasticsearch / OpenSearch Security (autenticação, document- e field-level security, exposição de rede)
- Algolia — Secured API Keys e API keys ACL; Meilisearch — API keys e tenant tokens
- pgvector README (operadores de distância, HNSW/IVFFlat); docs Pinecone/Qdrant (filtros de metadata)
- OWASP API Security Top 10 2023 — API1 BOLA, API3 BOPLA, API4 Unrestricted Resource Consumption
- `references/codigo-owasp.md` (XSS em highlight); `references/ai-vibe-coding.md` itens 9 e 16

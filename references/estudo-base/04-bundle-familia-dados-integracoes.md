# Estudo-base 04: Família Dados e Integrações

**Última verificação: 2026-12-12 (correções pontuais; o restante reflete pesquisa de 2026-05)**

**Domínios cobertos:** Storage de objetos, Filas e jobs, Webhooks, Migrations zero-downtime, Search (FTS + vector), ETL e Data Warehouse
**Fontes consultadas:** AWS S3 Security Best Practices, GCS Security docs, Stripe Webhooks/Idempotency docs, Wikipedia (idempotência, exactly-once — fonte de apoio, tier Bronze), Liquibase/Alembic/Flyway docs, pgvector README, Pinecone/Qdrant docs, OpenSearch/Elastic security guides, dbt Best Practices Guide, Data Mesh (Zhamak Dehghani), DAMA-DMBOK 2, OWASP API Security Top 10 (2023)
**Tier predominante:** Ouro (docs oficiais de vendor + RFCs) + Prata (livros canônicos, Stripe blog, AWS Well-Architected, engineering blogs de referência) + Bronze (Wikipedia e agregadores)

---

## Domínio: STORAGE DE OBJETOS (S3 / R2 / GCS — separado do banco)

### Princípio operacional

**Storage de objetos NÃO é file system, NÃO é CDN e NÃO é banco.** Modelo: bucket + key + metadata. Sem hierarquia real (prefixos são convenção). Sem ACID. Eventualmente consistente em listagens (S3 ficou strongly consistent em 2020). A regra de ouro é: **toda escrita de cliente passa por presigned URL — o servidor nunca recebe o byte. Toda leitura sensível passa por signed URL com expiração curta.** Bucket público é sempre intencional, nunca default.

### Distinção fundamental (conhecimento tácito)

- **Bucket policy** (resource-based, no bucket) ≠ **IAM policy** (identity-based, no usuário/role) — quando há conflito, S3 avalia união e qualquer `Deny` vence.
- **ACL** (legado, S3) — desabilitar via `Object Ownership: Bucket owner enforced` (default em buckets novos desde abr/2023).
- **Presigned URL** = URL temporária com assinatura SigV4 que carrega permissão do signatário. **Quem assina é responsável** — não use credencial root pra assinar; use role com policy mínima.
- **SSE-S3 ≠ SSE-KMS ≠ SSE-C ≠ Client-side encryption.** SSE-S3 é grátis e gerenciada. SSE-KMS audita uso de chave e permite key policy. SSE-C o cliente fornece a chave a cada request. CSE o cliente cifra antes de subir.
- **Object Lock** (WORM) — único antídoto real contra ransomware/insider que apaga backups. Modos: Governance (admin pode quebrar) e Compliance (nem root pode quebrar até retain_until).
- **Versioning + MFA Delete** — sem versionamento, delete é permanente. Sem MFA Delete, credencial vazada apaga todas as versões.

### Checks operacionais

- [ ] **Block Public Access** ativado em nível de conta E de bucket (S3) / Uniform bucket-level access (GCS) — exceção só com justificativa documentada
- [ ] **Default encryption** habilitada no bucket (SSE-KMS preferida sobre SSE-S3 para dados sensíveis; CMEK no GCS)
- [ ] **TLS-only enforcement** via bucket policy `aws:SecureTransport: true` (S3) / VPC Service Controls (GCS)
- [ ] **Object Ownership: Bucket owner enforced** — ACLs desabilitadas (S3 buckets novos)
- [ ] **Versioning** habilitado em buckets que guardam dados de produção ou backups
- [ ] **MFA Delete** habilitado em buckets de backup críticos
- [ ] **Object Lock (WORM)** em buckets de backup imutável e logs de auditoria
- [ ] **Lifecycle rules** configuradas: transition para Glacier/Coldline após N dias + expiration de versões antigas + abort de multipart uploads incompletos
- [ ] **Access logging** (server access logs S3 / Data Access logs GCS) escrito em bucket separado em outra conta/projeto
- [ ] **CloudTrail data events / GCS Audit Logs** ativos para buckets sensíveis
- [ ] **Presigned URLs** com expiração curta (≤ 15 min para download, ≤ 1h para upload) — nunca passar credencial pro cliente
- [ ] **Presigned POST** (S3 e GCS) com `content-length-range` e `Content-Type` na policy — limita tamanho e tipo no servidor de storage, não na app. **Cloudflare R2 NÃO suporta POST policy**: os presigned URLs do R2 cobrem apenas GET, HEAD, PUT e DELETE e "`POST` (multipart form uploads via HTML forms) is not currently supported" (conferido em 2026-12-12: https://developers.cloudflare.com/r2/api/s3/presigned-urls/). No R2 use presigned PUT e valide tamanho/tipo depois do upload (Worker de validação, evento de bucket + quarentena), pois o limite de tamanho não é imposto na assinatura
- [ ] **Bucket cross-account / cross-project** revisado — Access Analyzer ativado (S3) / Policy Analyzer (GCS)
- [ ] **CORS policy** mínima (origin específica, não `*`) e exposta só nos métodos necessários
- [ ] **Cross-region replication (CRR)** para buckets críticos com versioning + delete marker replication desabilitado para evitar replicar exclusões
- [ ] **Storage class certa pelo padrão de acesso:** Standard (acesso frequente), IA (mensal), Glacier Instant (anual), Glacier Deep (compliance multi-ano)
- [ ] **Tags de classificação de dados** (sensitivity=pii, owner=team) — base para custo e DLP
- [ ] **DLP/Macie** rodando scan de PII em buckets — detecção contínua
- [ ] **Object key sem dados sensíveis** (não use `user@email.com/file.pdf` como key; use UUID)
- [ ] **Separação física por tenant** em multi-tenancy alto risco (bucket-per-tenant) ou prefix-per-tenant com IAM session policy
- [ ] **Replicação para conta/projeto isolado** para backup imutável (defesa em profundidade contra credencial comprometida)
- [ ] **Re-criação destrutiva testada** — rebuild do bucket a partir de backup foi exercitado nos últimos 90 dias

### Antipadrões críticos

- Bucket público "porque o frontend precisa" — sempre dá pra resolver com signed URL ou CDN com Origin Access Control
- Servir upload de cliente pelo backend (byte passa pela app) — desperdiça CPU/banda e cria timeout em arquivos grandes; usar presigned POST (S3/GCS) ou presigned PUT (S3/GCS/R2) direto pro storage
- Presigned URL com expiração de 7 dias "pra simplificar" — vira credencial perpétua se vazar
- Guardar imagens/PDFs no banco (BLOB) "porque é mais fácil" — explode IOPS e backup
- Backups na mesma conta cloud que produção — comprometimento da conta = perda total (anti-padrão clássico de ransomware)
- Object Lock em modo Governance achando que é WORM — admin ainda pode quebrar; só Compliance é WORM real
- Lifecycle que expira sem prefix filter — pode apagar bucket inteiro
- Habilitar versionamento sem lifecycle de versões antigas — custo explode silenciosamente

---

## Domínio: FILAS E JOBS (workers, cron, retries, idempotência, DLQ)

### Princípio operacional

**Sistemas distribuídos confiáveis assumem que tudo falha e re-tenta. Logo, todo consumidor de mensagem PRECISA ser idempotente.** A regra do meio de campo: *"exactly-once delivery is impossible in distributed systems; exactly-once processing is achievable via idempotent consumers"*. SQS, RabbitMQ, Kafka, Pub/Sub — todos são at-least-once por padrão. O "exactly-once" do Kafka é processamento idempotente dentro do cluster Kafka, não end-to-end pra sistemas externos.

### Distinção fundamental (conhecimento tácito)

- **At-most-once** (fire-and-forget) ≠ **at-least-once** (default da maioria) ≠ **effectively-once** (idempotência no consumidor + dedup).
- **Idempotência** (Stripe; semântica de métodos HTTP idempotentes em RFC 9110 §9.2.2 — o RFC 9110 de 2022 substituiu o RFC 7231, que está obsoleto): aplicar a operação N vezes tem o mesmo efeito que aplicar 1 vez. Implementação canônica: **Idempotency-Key** header + tabela `idempotency_keys(key, request_hash, response, status, expires_at)` com TTL de 24h-7d.
- **Dedup ID ≠ Idempotency Key.** Dedup ID do SQS FIFO é window de 5 min e dedupa no broker (mesmo body chega 2x → broker descarta). Idempotency Key é semântica de negócio (cobrar mesmo cartão 2x deve resultar em 1 cobrança, não 2, mesmo com bodies diferentes).
- **DLQ (Dead Letter Queue)** = quarentena para mensagens que falharam N vezes (maxReceiveCount). Não é "lixeira" — é input pra investigação humana. Alerta obrigatório quando DLQ > 0.
- **Visibility timeout / ack deadline** mal calibrado = mensagem reprocessada antes do consumidor terminar → duplicação. Regra: timeout ≥ P99(processamento) + margem 2x.
- **Cron distribuído** sem lock distribuído = job rodando em N pods simultaneamente. Soluções: leader election (Redis SETNX + TTL, Zookeeper, Postgres advisory lock).
- **Outbox pattern** = escrever evento em tabela `outbox` na MESMA transação do business write, e ter relay assíncrono pra publicar no broker. Resolve dual-write problem (escrever no DB e no broker em transações separadas pode resultar em inconsistência).

### Checks operacionais

- [ ] **Consumidor idempotente** por design — toda operação aceita Idempotency-Key e é segura para replay
- [ ] **Tabela de idempotência** (`idempotency_keys`) com TTL (24h a 7 dias) e unique index na key
- [ ] **Visibility timeout / ack deadline** calibrado para P99(processamento) × 2 — revisitado quando perf muda
- [ ] **maxReceiveCount / max delivery attempts** configurado (típico: 3-5) com DLQ associada
- [ ] **DLQ existe** para toda fila de produção — sem DLQ = mensagem fica em loop infinito ou é perdida
- [ ] **Alerta automático** quando `DLQ.message_count > 0` por > X minutos
- [ ] **Runbook de DLQ** documentado (como inspecionar, como reprocessar, como descartar)
- [ ] **Retry com exponential backoff + jitter** (não retry imediato — causa thundering herd)
- [ ] **Outbox pattern** implementado quando há dual-write DB+broker em fluxo crítico
- [ ] **Distributed lock** para crons que não podem rodar em paralelo (Redis SET NX EX, Postgres advisory lock)
- [ ] **Single writer per partition** quando ordem importa (SQS FIFO MessageGroupId, Kafka partition key)
- [ ] **Poison pill protection** — mensagem malformada não derruba o worker; vai pra DLQ
- [ ] **Backpressure** — worker não puxa mais mensagens quando recursos saturados (prefetch limit no RabbitMQ, max_messages no SQS)
- [ ] **Graceful shutdown** — SIGTERM espera ack das mensagens em voo (até timeout) antes de encerrar
- [ ] **Schema versionado** das mensagens (Avro/Protobuf com schema registry, ou JSON Schema versionado)
- [ ] **TTL/expiry** nas mensagens de eventos não-críticos para evitar acumulo eterno
- [ ] **Encriptação em trânsito** (TLS) e em repouso (SSE) na fila
- [ ] **IAM mínimo** — produtor só publica, consumidor só consome/delete; nunca os dois com `*`
- [ ] **Métricas observadas:** ApproximateAgeOfOldestMessage, ApproximateNumberOfMessagesVisible, DLQ count, processing latency P50/P95/P99
- [ ] **Throttling/quota** por tenant em filas multi-tenant (evita noisy neighbor)
- [ ] **Replay tool** — capacidade de reprocessar mensagens da DLQ ou um intervalo de tempo (event sourcing helper)

### Antipadrões críticos

- Consumidor não-idempotente "porque o broker garante exactly-once" — broker NUNCA garante isso end-to-end
- Sem DLQ — mensagem ruim trava o pipeline ou é silenciosamente descartada após N retries
- Visibility timeout muito curto — mensagem é re-entregue antes do worker terminar e cobra 2x o cliente
- Retry imediato sem backoff — derruba o downstream que já está sofrendo
- Cron rodando direto em pod Kubernetes sem leader election — em deploy com 3 pods, roda 3x
- Dual-write sem outbox (escreve no DB, depois publica no Kafka) — se app crasha entre os 2, evento perdido
- Idempotency Key gerada server-side — perde a graça; cliente precisa gerar e re-enviar a mesma em retry
- Tratar DLQ como "área morta" — vira cemitério com 50k mensagens sem investigação

---

## Domínio: WEBHOOKS (HMAC, retry, dedup, replay prevention, timeout)

### Princípio operacional

**Webhook é HTTP push de evento para URL do cliente. Você é o emissor → trate o endpoint do cliente como hostil (lento, intermitente, malicioso). O cliente é o receptor → trate o request como hostil (pode ser forjado, pode ser replay).** A referência canônica de design é o Stripe Webhooks: assinatura HMAC-SHA256 no header `Stripe-Signature` com timestamp, retries exponenciais por até 3 dias em modo live (conferido em 2026-12-12: https://docs.stripe.com/webhooks#automatic-retries), payload com `id` único pra dedup.

### Distinção fundamental (conhecimento tácito)

- **Webhook ≠ Polling ≠ WebSocket.** Webhook é HTTP unidirecional de servidor → servidor. Não use webhook se receptor não tem endpoint público estável.
- **Assinatura HMAC** com secret compartilhado é o padrão — NÃO usar HTTPS sozinho como prova de origem (TLS prova canal, não emissor).
- **Timestamp dentro do payload assinado** é obrigatório para prevenir replay attack. Stripe assina `timestamp.payload` e as bibliotecas oficiais rejeitam por padrão se a diferença > 5 min (tolerância configurável; nunca use tolerância 0, que desliga a checagem de recência) (conferido em 2026-12-12: https://docs.stripe.com/webhooks).
- **mTLS** é alternativa enterprise — autentica ambos os lados via certificado; mais robusto que HMAC mas mais complexo.
- **Webhook signing rotation** — secrets devem ter rotação periódica com janela de overlap (dois secrets ativos simultaneamente durante a rotação).
- **Receptor deve responder 2xx rapidamente, antes de qualquer lógica pesada** (a Stripe orienta isso mas não publica um número de segundos na página de webhooks; os valores 5-30s citados em outras implementações não foram conferidos em fonte oficial — defina o seu timeout e documente). Lógica pesada vai para fila assíncrona — o handler só valida assinatura, dedupa e enfileira.
- **Idempotência no receptor** é obrigatória — emissor SEMPRE re-tenta em caso de timeout/5xx; mesmo evento pode chegar N vezes.

### Checks operacionais (lado EMISSOR)

- [ ] **HMAC-SHA256 ou SHA-512** com secret de 32+ bytes aleatórios (não usar MD5/SHA-1)
- [ ] **Payload assinado inclui timestamp** (`t=<unix>,v1=<sig>` estilo Stripe) — defesa contra replay
- [ ] **Per-endpoint secret** (não secret global) — cliente pode rotacionar sem afetar outros
- [ ] **Endpoint de gestão de secrets** (UI + API) para rotação com janela de overlap
- [ ] **Retry policy** com exponential backoff (ex: 1m, 5m, 30m, 2h, 5h, ...) por até 24-72h
- [ ] **Cap de tentativas/janela** explícito (Stripe: até 3 dias com atraso exponencial em live; o número exato de tentativas não é publicado — um "~17 tentativas" circula em blogs sem fonte oficial e foi removido) — depois marca evento como `failed` e notifica dono
- [ ] **Circuit breaker** por endpoint — se cliente está com 100% de falha por X min, pausa entregas e notifica
- [ ] **Timeout do receptor** explícito (5-30s) — após, considera falha e re-tenta
- [ ] **Event ID único e estável** no payload (mesmo evento re-entregue tem mesmo ID — base da dedup do receptor)
- [ ] **Painel de eventos** com status (delivered, failed, pending) e capacidade de re-enviar manualmente
- [ ] **Logs estruturados** de cada tentativa (timestamp, endpoint, response_code, duration)
- [ ] **IP allowlist publicada** (cliente pode whitelist seu range de IPs)
- [ ] **User-Agent identificável** (`Stripe/1.0` style) para o cliente saber o que é
- [ ] **Versionamento de payload** (`api_version` no evento) — não quebrar receptores antigos
- [ ] **Não enviar dados sensíveis no payload** — enviar `customer_id` e exigir que receptor busque via API; ou cifrar payload

### Checks operacionais (lado RECEPTOR)

- [ ] **Validação HMAC em constant-time** (`hmac.compare_digest` em Python, `crypto.timingSafeEqual` em Node) — defesa contra timing attack
- [ ] **Validação de timestamp** (rejeitar se `|now - timestamp| > 5 min`) — defesa contra replay
- [ ] **Dedup por event_id** com tabela `processed_events(event_id PK, processed_at)` com TTL de 7-30 dias
- [ ] **Resposta 2xx imediata** após validação+dedup+enqueue — processamento pesado vai para fila assíncrona (a Stripe exige retornar 2xx antes de lógica complexa)
- [ ] **Endpoint isolado** (subdomínio dedicado, rate limit próprio) — não compartilha pool com API normal
- [ ] **Secret armazenado em secret manager** (Vault, AWS Secrets Manager) — nunca em código/env de imagem
- [ ] **Logs de cada webhook recebido** (event_id, timestamp, signature_valid, processed) para auditoria
- [ ] **Alerta se webhook chega com `signature_valid=false`** repetidamente — possível ataque
- [ ] **Idempotência de side-effects** — processar o mesmo evento 2x não cobra cliente 2x, não envia email 2x

### Antipadrões críticos

- Sem HMAC, confiando só em HTTPS — endpoint público fica vulnerável a forjar evento
- Validar HMAC com `==` (comparação não-constante) — vulnerável a timing attack
- Processar webhook síncrono pesado dentro do handler — timeout, re-entrega, duplicação
- Sem dedup por event_id — mesmo evento processado N vezes (cobrança duplicada clássica)
- Sem timestamp no payload assinado — vulnerável a replay (atacante captura webhook e re-envia depois)
- Retry imediato sem backoff — derruba endpoint do cliente que está com problema
- Secret hardcoded no código / commitado no git — vazamento permanente
- Endpoint sem rate limit — atacante envia 1M de POSTs forjados e satura DB de dedup
- Cliente sem painel de logs — não consegue debugar "por que meu webhook não chegou"

---

## Domínio: MIGRATIONS ZERO-DOWNTIME (expand-contract, dual-write)

### Princípio operacional

**Migration que toma lock exclusivo de tabela grande em produção = downtime garantido.** A regra: **toda mudança de schema que toca dados em produção deve ser backwards-compatible em pelo menos uma direção** — para permitir deploy progressivo (rolling deploy ou canary) onde versões antigas e novas do código convivem. O padrão de referência é **expand-contract** (também chamado *parallel change*: expandir a interface com a versão nova ao lado da antiga, migrar os clientes, contrair removendo a antiga — descrito por Danilo Sato, com crédito a Joshua Kerievsky, em martinfowler.com/bliki/ParallelChange.html; conferido em 2026-12-12). **Não é o mesmo que *Branch by Abstraction*:** este é um padrão distinto, que introduz uma camada de abstração (seam) entre clientes e fornecedor para trocar a implementação aos poucos; o ParallelChange pode ser usado como passo dentro dele, mas não são sinônimos. Para esquemas de banco, *Refactoring Databases* (Ambler e Sadalage, 2006) descreve a mesma ideia como "transition period" (atribuição ao livro não reconferida em 2026-12-12).

### Padrão expand-contract em 5 fases (rename de coluna)

Cenário: renomear coluna `email_address` → `email`.

1. **Expand** — adicionar `email` (nova coluna), nullable, sem default pesado. Migration rápida (DDL trivial em PG ≥ 11 não bloqueia).
2. **Migrate (dual-write)** — código novo escreve em AMBAS (`email_address` e `email`). Backfill assíncrono copia `email_address` → `email` em batches (1k linhas, com sleep), com retry idempotente.
3. **Contract leitura** — código passa a ler de `email` (com fallback pra `email_address` se null). Validar 100% migrado via query (`SELECT count(*) FROM t WHERE email IS NULL AND email_address IS NOT NULL`).
4. **Stop dual-write** — código novo escreve só em `email`. Antiga `email_address` fica órfã.
5. **Contract** — DROP `email_address` após N dias (janela de rollback). Migration final.

Cada fase é um deploy separado. Nunca pular fases.

### Distinção fundamental (conhecimento tácito)

- **DDL bloqueante vs não-bloqueante varia por banco.** PostgreSQL: `ADD COLUMN` sem default é rápido (metadata-only desde PG 11); `ADD COLUMN ... DEFAULT` em tabela grande era lock até PG 11; `ALTER TYPE` ainda bloqueia. MySQL: `ALTER TABLE` com `ALGORITHM=INPLACE, LOCK=NONE` quando suportado; senão usar `pt-online-schema-change` ou `gh-ost`.
- **Long-running migration durante deploy** = deploy timeout. Separar DDL pesado (rodar fora da janela de deploy, com tool dedicada) do deploy do código.
- **CREATE INDEX CONCURRENTLY (PG)** — não bloqueia escrita, mas demora. NUNCA usar `CREATE INDEX` (não-concurrent) em tabela de produção grande.
- **`NOT NULL` em coluna existente** = scan da tabela inteira com lock. Padrão correto: adicionar `CHECK (col IS NOT NULL) NOT VALID` → `VALIDATE CONSTRAINT` (sem lock pesado) → depois `SET NOT NULL` (rápido).
- **Foreign Key adicionada** = scan + lock. Usar `NOT VALID` + `VALIDATE` em duas etapas.
- **Default value em ADD COLUMN** — PG ≥ 11 é metadata-only se default é constante; MySQL ainda pode reescrever.
- **Liquibase, Flyway, Alembic, Sqitch** — todas suportam migration versionada com rollback. Alembic (Python/SQLAlchemy) tem `op.batch_alter_table` para SQLite. Flyway tem `repeatable migrations` para views. Liquibase tem `preConditions` para idempotência.
- **Rollback de migration** raramente é DROP/RECOVER — é nova migration na direção contrária. "Forward-only migrations" é a postura defendida pelo Stripe e GitHub.

### Checks operacionais

- [ ] **Migration tool versionada** em uso (Flyway, Liquibase, Alembic, Sqitch, Prisma Migrate, etc.) — não SQL solto no Git
- [ ] **Migrations imutáveis após merge** — nunca editar uma migration já aplicada em produção; gerar nova
- [ ] **Cada migration testada em staging** com dataset realista (volume similar ao prod)
- [ ] **DDL pesado separado do deploy** (rodado fora do pipeline normal ou em janela isolada)
- [ ] **Expand-contract** aplicado em renames, mudanças de tipo, splits/merges de coluna
- [ ] **CREATE INDEX CONCURRENTLY** (PG) — NUNCA `CREATE INDEX` plain em tabela grande
- [ ] **`NOT NULL` em 2 etapas:** `CHECK ... NOT VALID` → `VALIDATE CONSTRAINT` → `SET NOT NULL`
- [ ] **Foreign Key em 2 etapas:** `ADD ... NOT VALID` → `VALIDATE`
- [ ] **lock_timeout / statement_timeout** baixos na sessão de migration (1-5s) — fail fast em vez de hang travando o banco
- [ ] **Backfill em batches** com limite de tamanho (1-10k linhas) e sleep entre batches — não saturar IO
- [ ] **Backfill idempotente** — script pode ser interrompido e re-rodado sem corromper
- [ ] **Monitoramento de replication lag** durante backfill (réplica não pode ficar > X seg atrás)
- [ ] **Feature flag separa código da migration** — pode dar rollback do código sem rollback do schema
- [ ] **Plano de rollback** documentado por migration (não "rodar `DOWN`"; descrever passo a passo)
- [ ] **Dual-write validado** via query de divergência antes de mudar leitura
- [ ] **DROP final** com janela de cooldown (≥ 7-14 dias após contract) para permitir rollback
- [ ] **Migration aplicada via CI/CD**, não manual em prod (auditabilidade)
- [ ] **`pg_repack` / `pt-online-schema-change` / `gh-ost`** para rewrite de tabela grande sem lock
- [ ] **Tablespace / vacuum** observado após migrations pesadas (PG bloat)
- [ ] **Schema review obrigatório** em PR (1+ reviewer com olhar de DBA)

### Antipadrões críticos

- `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT 'x'` em tabela com milhões de linhas — lock exclusivo prolongado em MySQL e PG antigo
- `CREATE INDEX` (não-concurrent) em produção — lock de escrita
- Migration que renomeia coluna e deploy simultâneo do código novo — janela de minutos onde versão antiga ainda referencia coluna velha
- Backfill em uma única query `UPDATE` na tabela toda — long transaction, bloat, lock
- `DROP TABLE` no mesmo deploy que remove referência no código — sem janela de rollback
- Sem `statement_timeout` na sessão de migration — query "rápida" que vira deadlock derruba banco
- Migration rodada manualmente por dev no prod — sem auditoria, sem reproducibilidade
- Editar migration já mergeada — quebra ambientes que já aplicaram

---

## Domínio: SEARCH (Full-Text + Vector) — ACL no search é problema separado

### Princípio operacional

**Search engine é cache derivado do banco. Source of truth permanece no DB.** Index não é fonte de verdade — é projeção otimizada para consulta. Toda mudança no DB precisa propagar pro índice (sync ou via CDC). E o ponto cego mais perigoso: **autorização precisa ser aplicada no momento da query no search engine** — não basta filtrar no app depois, porque ranking e paginação ficam errados. **ACL no search é responsabilidade explícita do schema do índice, não consequência automática do DB.**

### Distinção fundamental (conhecimento tácito)

- **Full-text search** (Elasticsearch, OpenSearch, Meilisearch, Algolia, Typesense, Postgres `tsvector`) — invertido por token, ranking por BM25/TF-IDF. Bom para "encontre documentos que mencionam X".
- **Vector search** (pgvector, Pinecone, Qdrant, Weaviate, Milvus, Chroma) — similaridade por distância (cosine, L2, inner product) em embeddings. Bom para "encontre documentos semanticamente parecidos com X".
- **Hybrid search** = full-text + vector com re-ranking (RRF — Reciprocal Rank Fusion, ou modelo cross-encoder). Estado da arte em RAG.
- **HNSW vs IVFFlat (pgvector):** HNSW (Hierarchical Navigable Small World) — melhor recall, mais memória, build mais lento. IVFFlat — menos memória, build rápido, precisa `lists` calibrado (`sqrt(N)` é regra de bolso). Suportado em pgvector ≥ 0.5.
- **Embedding model versionado** — trocar modelo invalida todos os vetores existentes. Versionar coluna (`embedding_v2`) ou índice paralelo.
- **ACL no search:** três padrões — (a) **filter at query time** com campo `permitted_user_ids` no doc (problema: explode em docs com muitos viewers); (b) **filter pós-query** no app (problema: ranking e paginação errados); (c) **índices separados por tenant** (multi-tenancy hard) com permissões no engine. Nuance de licença: no **Elasticsearch**, document-level e field-level security "não estão disponíveis em todos os níveis de assinatura" (recurso pago; conferido em 2026-12-12: https://www.elastic.co/guide/en/elasticsearch/reference/8.19/es-dls.html — o nível exato não foi confirmado em página oficial de assinaturas, fóruns citam Platinum/Enterprise); no **OpenSearch**, o plugin Security (Apache 2.0, incluído na distribuição) traz DLS e FLS sem custo de licença (conferido em 2026-12-12: https://github.com/opensearch-project/security e https://docs.opensearch.org/2.17/security/access-control/document-level-security).
- **Indexação:** quem indexa? Padrões: (a) **synchronous on-write** (app escreve DB + index na mesma req — risco de divergência); (b) **outbox + worker** (escreve DB + outbox, worker assíncrono indexa — padrão mais robusto); (c) **CDC** (Debezium lê WAL/binlog, publica no Kafka, consumer indexa — escala mas complexo).
- **Reindex full** é evento crônico — schema muda, modelo muda, índice corrompe. Manter capacidade de reconstruir índice do zero com SLA conhecido.

### Checks operacionais

- [ ] **Source of truth é o DB**, search é projeção — nunca permitir que dado nasça só no search
- [ ] **Estratégia de indexação documentada** (sync / outbox+worker / CDC) — não "cada feature escolhe"
- [ ] **Outbox table + worker** para indexação assíncrona (recomendado default) — robusto contra falha do search
- [ ] **Reindex full automatizado** — script roda em ≤ X horas/dias para volume atual; testado nos últimos 90 dias
- [ ] **Versionamento de schema do índice** — campo `_schema_version` no doc, capacidade de reindex incremental
- [ ] **Versionamento do modelo de embedding** — guardar `embedding_model_version` junto com o vetor
- [ ] **ACL aplicada no engine, não pós-query** — campo `permitted_principals` no doc + query filter obrigatório
- [ ] **Auditoria de query** — log de "quem buscou o quê" para detecção de exfiltração via search
- [ ] **Soft-delete propagado** — delete no DB remove do índice (ou marca `deleted=true` + filter padrão)
- [ ] **Rate limit por usuário** no search endpoint — evita DoS por queries pesadas
- [ ] **Query timeout** explícito (≤ 5s) — fail fast em queries patológicas
- [ ] **Análise/tokenização** revisada por idioma (analyzer pt-BR ≠ en-US; stemming, stopwords)
- [ ] **Highlighting/snippets** não vazam campos não autorizados (cuidado com `_source` inteiro retornado)
- [ ] **Vector dimensions** consistente entre embeddings (mistura de modelos = busca quebrada)
- [ ] **Índice HNSW (pgvector)** para datasets que ficam em memória; **IVFFlat** quando RAM é escassa
- [ ] **`ef_search` (HNSW) calibrado** — trade-off entre latência e recall, medido com benchmark real
- [ ] **Encriptação at rest** habilitada no cluster do engine
- [ ] **Acesso ao engine via VPC privada** — nunca expor cluster Elasticsearch/Pinecone diretamente na internet
- [ ] **Auth no cluster** — não rodar sem auth (clusters Elasticsearch sem auth foram vazados publicamente milhares de vezes)
- [ ] **Snapshot/backup do índice** — recuperação testada
- [ ] **Métricas:** query latency P50/P95/P99, indexing lag (tempo entre escrita no DB e disponível em search), rejection rate
- [ ] **Cardinalidade de campos** controlada — evitar mapping explosion (Elasticsearch mata o cluster com 10k+ fields)
- [ ] **Tenant isolation** decidido conscientemente — shared index com filter (barato) vs index-per-tenant (caro mas isolado)

### Antipadrões críticos

- Filtrar ACL no app depois da query — ranking e paginação ficam errados; e quando user tem acesso a 5 docs e search retorna 100, paginação some
- Indexar síncrono na escrita sem fallback — search down = escrita no DB falha em cascata
- Cluster Elasticsearch/OpenSearch exposto na internet sem auth — vazamento histórico massivo (Shodan)
- Mudar modelo de embedding sem reindex — vetores incompatíveis convivendo, busca quebra
- Não ter script de reindex full — quando corromper, downtime longo
- Stopwords/analyzer errado pro idioma — busca "não funciona" sem ninguém saber por quê
- Vector + full-text retornando rankings inflados sem fusion — usuário vê resultados estranhos
- Highlighting que vaza campo `internal_notes` no snippet — vazamento via UX

---

## Domínio: ETL E DATA WAREHOUSE (analytics, BI, governança, PII, lineage, dbt)

### Princípio operacional

**Data Warehouse é cópia denormalizada do dado operacional, otimizada para query analítica. PII no DW é problema dobrado: (a) audiência maior (analistas, BI tools, ML pipelines); (b) retenção longa (anos); (c) replicação para tools externas (Looker, Tableau, Sigma).** A regra: **PII só entra no DW se há finalidade analítica clara, com minimização (hash/mask) por default e desbloqueio sob role específica auditada.** O paradigma moderno é **ELT** (Extract-Load-Transform) — load raw no DW, transformar com dbt — em oposição ao ETL clássico (transformar antes de carregar).

### Distinção fundamental (conhecimento tácito)

- **OLTP ≠ OLAP.** OLTP (Postgres, MySQL) = row-oriented, ACID, baixa latência por row. OLAP (BigQuery, Snowflake, Redshift, ClickHouse, Databricks) = column-oriented, escan de bilhões de rows, custo por query.
- **ETL vs ELT.** ETL clássico (Informatica, SSIS) = transforma antes de carregar (ano 2000s). ELT moderno (Fivetran/Airbyte + dbt + Snowflake/BigQuery) = carrega raw e transforma in-warehouse via SQL. **ELT venceu** porque DWs ficaram baratos e escala horizontalmente.
- **dbt (data build tool)** = SQL com Jinja templating + tests + docs + lineage automático. Modelos `staging` (1:1 com source) → `intermediate` → `marts` (modelos de negócio).
- **Data lineage** = grafo de dependência entre tabelas/colunas (de onde veio, pra onde vai). Auto-gerado por dbt, OpenLineage, Marquez, Atlan, Monte Carlo.
- **Data Mesh** (Zhamak Dehghani, ThoughtWorks 2019) = paradigma onde dados são produtos de domínio, com ownership descentralizado e federated governance. Reage ao monolito do DW central.
- **DAMA-DMBOK** (Data Management Body of Knowledge) = framework de referência para governança de dados — 11 áreas (Data Governance, Architecture, Modeling, Storage, Security, Integration, Documents, Reference Data, MDM, DW/BI, Metadata, Quality).
- **PII no DW:** padrões — (a) **não carregar** (filtrar na extração); (b) **hash determinístico** (`sha256(email + salt)`) — permite join sem expor; (c) **tokenização** (substituir por token reversível via cofre); (d) **column-level encryption** (Snowflake `ENCRYPT()`, BigQuery `AEAD`); (e) **dynamic data masking** (mask por role no momento da query — Snowflake Masking Policy, BigQuery Policy Tags).
- **Row-level vs column-level vs envelope encryption.** Row-level = uma chave por linha (granular, caro). Column-level = uma chave por coluna (padrão para PII). Envelope = DEK (data encryption key) criptografada por KEK (key encryption key) — escala e permite rotação de KEK sem re-criptografar dados.

### Checks operacionais

- [ ] **Inventário de PII** no DW — catálogo (Amundsen, DataHub, Atlan, Collibra) com tags `pii`, `phi`, `pci` por coluna
- [ ] **Política de minimização** — extração filtra colunas PII por default; carregar PII exige justificativa
- [ ] **Hash/mask/tokenização** aplicada em staging para PII que não precisa ser plaintext (emails para deduplicação, CPF para join)
- [ ] **Column-level encryption** ou **dynamic masking** em colunas plaintext sensíveis (Snowflake Masking Policy / BigQuery Policy Tags)
- [ ] **Row-level security** quando aplicável (analistas só veem dados do próprio país/cliente)
- [ ] **Role-based access** com least privilege — analista jr ≠ analista sr ≠ DPO; mascaramento por role
- [ ] **Query audit log** habilitado e retido (Snowflake Access History, BigQuery Audit Logs) — quem queryou PII, quando
- [ ] **Lineage automatizado** (dbt docs, OpenLineage, Marquez) — saber onde uma coluna vem e vai
- [ ] **Data contracts** entre produtor e consumidor — schema, SLA, semântica documentados (não "olha o JSON e adivinha")
- [ ] **dbt tests** rodando em CI (`not_null`, `unique`, `accepted_values`, `relationships`, custom tests) por modelo
- [ ] **dbt source freshness** monitorada — alerta se source não atualizou em N horas
- [ ] **Modelos dbt em camadas** (staging → intermediate → marts) com naming convention
- [ ] **Slowly Changing Dimensions (SCD Type 2)** para histórico de dados que mudam (dbt `snapshots`)
- [ ] **Particionamento** por data (BigQuery PARTITION BY, Snowflake clustering keys) — controle de custo de scan
- [ ] **Cost monitoring** por modelo/query — alerta para queries que custam > $X
- [ ] **Retention policy** documentada e enforced — apagar dados antigos (LGPD/GDPR: PII só pelo tempo necessário)
- [ ] **Direito ao esquecimento (LGPD/GDPR)** operacionalizado — processo testado para deletar PII de usuário no DW E em backups/snapshots
- [ ] **Backup do DW** em conta/região separada — recovery testado
- [ ] **Egress controlado** — quem pode exportar tabela pra CSV/S3? Audit + DLP
- [ ] **BI tools (Looker, Tableau, Sigma)** com SSO + grupos sincronizados — não credencial compartilhada
- [ ] **Reverse ETL (Hightouch, Census)** com mesmo nível de auditoria de outras integrações (PII saindo do DW pra Salesforce/HubSpot)
- [ ] **Data quality SLA** por tabela crítica (freshness, completeness, uniqueness) — alerta quando viola
- [ ] **Documentação por modelo** (dbt `description:` em yml) — coluna sem doc não passa em review
- [ ] **DPIA (Data Protection Impact Assessment)** feito para pipelines que processam PII em larga escala
- [ ] **Anonimização irreversível** (k-anonymity, differential privacy) em datasets compartilhados com terceiros / publicados

### Antipadrões críticos

- Espelhar 100% do prod no DW "pra facilitar" — PII vaza para audiência ampla sem justificativa (violação LGPD/GDPR clássica)
- Analista com permissão `SELECT *` em todas as tabelas — princípio do menor privilégio violado
- Sem lineage — quando dado muda, não se sabe o que quebra downstream
- dbt sem tests — silent regression em métrica de negócio até alguém perceber 2 semanas depois
- Sem retention — DW vira "tudo desde 2018" e custo escala linearmente
- PII em plaintext sem mask — qualquer query de exploração expõe dados
- Reverse ETL sem auditoria — PII sai pro Salesforce sem ninguém saber
- BI dashboard público (link share aberto) com dados sensíveis — vazamento clássico (Tableau Public, Looker Studio público)
- "Vamos esquecer a LGPD/GDPR no DW, é interno" — auditoria pega e multa
- Backup do DW na mesma conta cloud que produção — ransomware leva os dois
- dbt models sem camadas (1 .sql gigante) — manutenção impossível, sem reuso
- Não testar `right to be forgotten` end-to-end (incluindo backups e snapshots) — promessa de privacidade vira mentira

---

## Fontes consultadas

- **AWS S3 — Security Best Practices** (docs.aws.amazon.com — Block Public Access, Object Ownership, SSE-KMS, Object Lock, Access Analyzer, Macie integration)
- **Google Cloud Storage — Security overview** (cloud.google.com/storage/docs/security — Uniform bucket-level access, CMEK, VPC Service Controls, Audit Logs)
- **Cloudflare R2 docs** — compatibilidade S3 API + presigned URLs (sem suporte a presigned POST)
- **Stripe Webhooks docs** (stripe.com/docs/webhooks) — referência canônica de webhook design (HMAC-SHA256, timestamp, retries, event_id)
- **Stripe Idempotency docs** (stripe.com/docs/api/idempotent_requests) + **Stripe Engineering Blog** sobre idempotency keys
- **Wikipedia — Idempotence** + **Wikipedia — Exactly-once delivery** (apenas apoio conceitual, tier Bronze; a impossibilidade de entrega exatamente-uma-vez deve ser lida em fontes primárias como os docs do Kafka e Kleppmann)
- **AWS SQS docs** — visibility timeout, DLQ, FIFO MessageGroupId/DeduplicationId
- **RabbitMQ docs** — prefetch, manual ack, DLX
- **Kafka docs** — at-least-once vs exactly-once semantics (transactional producer + idempotent producer)
- **Liquibase docs** + **Flyway docs** + **Alembic docs** (SQLAlchemy) + **Sqitch docs** — migration versionada e rollback
- **PostgreSQL docs** — CREATE INDEX CONCURRENTLY, ALTER TABLE locking levels, ADD CONSTRAINT NOT VALID, lock_timeout, statement_timeout
- **gh-ost (GitHub Online Schema Change)** + **pt-online-schema-change (Percona)** — online schema change para MySQL
- **Scott Ambler & Pramod Sadalage — *Refactoring Databases: Evolutionary Database Design*** (2006) — período de transição (equivalente ao expand-contract em bancos); **Martin Fowler/Danilo Sato — ParallelChange** (martinfowler.com/bliki/ParallelChange.html) — definição de expand-contract
- **GitHub Engineering Blog** sobre forward-only migrations
- **pgvector README** (github.com/pgvector/pgvector) — HNSW vs IVFFlat, distance functions
- **Pinecone docs** + **Qdrant docs** + **Weaviate docs** — vector DB managed
- **Elasticsearch / OpenSearch Security Guide** — document-level security, field-level security, network security
- **Algolia / Meilisearch docs** — multi-tenancy, ACL
- **dbt Best Practices Guide** (docs.getdbt.com/best-practices) — staging/intermediate/marts, tests, snapshots
- **Zhamak Dehghani — *Data Mesh: Delivering Data-Driven Value at Scale*** (O'Reilly, 2022) — Data Mesh princípios
- **DAMA International — DMBOK 2 (Data Management Body of Knowledge, 2nd ed.)** — framework de governança
- **OWASP API Security Top 10 (2023)** — API1 BOLA, API3 BOPLA, API4 Unrestricted Resource Consumption (relevante para search e webhooks)
- **Snowflake docs** — Masking Policies, Row Access Policies, Access History
- **BigQuery docs** — Policy Tags, column-level security, AEAD encryption
- **NIST SP 800-57** — key management (envelope encryption)
- **LGPD (Lei 13.709/2018)** e **GDPR (Regulamento UE 2016/679)** — princípios de minimização, finalidade, right to be forgotten

## Triangulação (claims com 3+ fontes Ouro/Prata)

| Claim | Fontes | Nível de certeza |
|---|---|---|
| Exactly-once delivery é impossível em sistemas distribuídos; exactly-once *processing* via idempotência é viável | Kafka docs (transactional producer), Stripe engineering blog, Martin Kleppmann *Designing Data-Intensive Applications* (Wikipedia só como apoio) | Verdade Provável Forte (Prata: docs de vendor + livro canônico; Wikipedia é Bronze) |
| Webhook receptor deve validar HMAC em constant-time | Stripe docs (conferido), Twilio docs, GitHub webhooks docs, OWASP Webhook Security Cheat Sheet | Verdade Absoluta (Ouro) |
| Expand-contract (parallel change) é o padrão canônico para schema change zero-downtime; é distinto de Branch by Abstraction | Martin Fowler (ParallelChange post, conferido), Sadalage/Ambler livro, GitHub blog, Stripe blog | Verdade Provável Forte (Prata: livro canônico + blogs de engenharia; sem norma formal) |
| Presigned URL é o mecanismo correto para upload/download direto entre cliente e S3 | AWS S3 docs, GCS Signed URLs docs, Cloudflare R2 docs | Verdade Absoluta (Ouro) |
| Object Lock em modo Compliance é o único WORM verdadeiro (anti-ransomware) | AWS S3 Object Lock docs, AWS Security Blog, GCS Bucket Lock docs | Verdade Absoluta (Ouro) |
| DLQ é obrigatória em produção; sem DLQ a falha vira loop infinito ou perda silenciosa | AWS SQS best practices, RabbitMQ docs, Google Cloud Pub/Sub docs | Verdade Absoluta (Ouro) |
| dbt staging/intermediate/marts é a arquitetura de modelos recomendada | dbt Best Practices oficial, dbt Labs blog, GitLab Data Team handbook | Verdade Provável Forte (Ouro apenas para o guia oficial; blog e handbook são Prata) |
| PII no DW exige minimização + masking + audit; LGPD/GDPR aplicam | LGPD art. 6 (princípios) e art. 18 (direitos), GDPR art. 5 e 17, DAMA-DMBOK cap. Data Security | Verdade Absoluta (Ouro) |
| CREATE INDEX CONCURRENTLY é obrigatório em PG em tabela de produção grande | PostgreSQL docs oficial, GitLab Database Migration Style Guide, Percona blog | Verdade Absoluta (Ouro) |
| ACL no search precisa ser aplicada no engine, não pós-query no app | Elasticsearch Security docs, Algolia Secured API Keys docs, OWASP API Security 2023 (API1 BOLA) | Verdade Provável Forte (Ouro/Prata) |
| Envelope encryption (DEK + KEK) é o padrão para criptografia em escala | NIST SP 800-57, AWS KMS docs, Google Cloud KMS docs | Verdade Absoluta (Ouro) |
| Backup imutável fora da conta de produção é defesa anti-ransomware essencial | AWS Security Blog, CISA ransomware guidance, NIST CSF Recover | Verdade Absoluta (Ouro) |

## Ausências e alertas

- **"SQS FIFO garante exactly-once" — Verdade Popular sem Validação Primária.** Docs AWS deixam claro: deduplication window de 5 min, dedupa duplicações em produção pelo broker, mas semântica end-to-end ainda exige idempotência no consumidor. Repetida por blogs como se fosse silver bullet.
- **"Kafka exactly-once resolve tudo" — Verdade Provável Fraca.** Kafka EOS funciona dentro do cluster Kafka (transactional producer + consumer com `read_committed` + processamento em Kafka Streams). Não se estende automaticamente a sinks externos (DB, API, S3) — esses precisam de idempotência.
- **"S3 é eventually consistent" — desatualizado desde 2020.** S3 ficou strongly consistent para PUT/GET/DELETE em dezembro 2020. Ainda aparece em material velho.
- **Schema do índice de vector DB raramente documentado** — muitas implementações (especialmente Pinecone) deixam metadata schema implícito; alertar para versionar.
- **Stripe webhook retry: oficialmente "até três dias com atraso exponencial" em modo live (e 3 tentativas em poucas horas em sandbox).** O número exato de tentativas não é publicado; o "~17" visto em blogs é sem fonte e não deve ser usado. Usar 3 dias como cap operacional.

## Status

- [x] Nível 1 (diagnóstico de lacuna): família multi-domínio com 6 áreas distintas, risco de profundidade superficial — mitigado com checks específicos por domínio
- [x] Nível 2 (hierarquia epistêmica): docs oficiais de vendor (Ouro) priorizadas; livros canônicos (Refactoring Databases, DDIA, DMBOK) como Prata
- [x] Nível 3 (triangulação): 12 claims críticos triangulados com 3+ fontes
- [x] Nível 6 (síntese operacional): 3 produtos entregues — checks operacionais, antipadrões, triangulação
- [ ] Nível 4 (escavação sistêmica em material de cada vendor): deferido para `references/` da skill em Stage B
- [ ] Nível 5 (busca por ausência exaustiva): parcial — 5 ausências/desatualizações mapeadas, outras podem emergir em revisão
- [ ] Nível 7 (monitoramento contínuo): a definir em Stage B (Stripe API version, pgvector releases, dbt major versions, LGPD/GDPR jurisprudência)

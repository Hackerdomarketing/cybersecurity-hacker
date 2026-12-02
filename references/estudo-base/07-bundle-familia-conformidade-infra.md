# Estudo-base 07: Família Conformidade & Infra (parte não-LGPD)

**Domínios cobertos:** IaC (Terraform/Pulumi), DevEx (docs internas, runbooks, OpenAPI), ML/IA infra (model serving, vector DB, RAG)
**Nota:** LGPD vai ter Bundle 08 dedicado (pós-transcrição do vídeo). Compliance audit/retenção/deleção genérico fica neste Bundle.
**Fontes consultadas:** HashiCorp Terraform docs, Pulumi docs, OpenTofu, NIST SP 800-53 (audit/retenção), OWASP ML Top 10, OWASP LLM Top 10, NIST AI RMF, Pinecone/Weaviate/Qdrant security docs

---

## Domínio: IaC (Infrastructure as Code)

### Princípio operacional

**Sem IaC, segurança em cloud é teatro.** Manual changes via console = drift, audit zero, impossibilidade de DR real. IaC obrigatório em 2026.

### Distinção (decisão arquitetural)

| Ferramenta | Linguagem | Modelo | Quando usar |
|---|---|---|---|
| **Terraform** | HCL | Declarativo | Padrão da indústria, multi-cloud, ecossistema rico |
| **OpenTofu** | HCL | Declarativo | Fork open-source do Terraform (licença BSL) |
| **Pulumi** | TS/Python/Go/C# | Declarativo + imperativo | Times com forte preferência por linguagem real |
| **CloudFormation** | JSON/YAML | Declarativo | Só AWS, suporte oficial AWS |
| **CDK** | TS/Python/Java | Imperativo → CFN | Quem usa só AWS e prefere linguagem |
| **Ansible** | YAML | Imperativo (configuration mgmt) | Servidores pets (não cloud-native) |

### Checks operacionais

- [ ] **Todos os recursos cloud em IaC** — `terraform import` para legacy, eliminar drift
- [ ] **Estado remoto** (S3+DynamoDB lock, Terraform Cloud, Pulumi Service) — nunca local
- [ ] **State file encryptado at rest** + **acesso restrito** (state contém secrets)
- [ ] **State NUNCA no git** (`.gitignore` strict)
- [ ] **Drift detection** rodando regularmente (`terraform plan` semanal em CI)
- [ ] **PR-based workflow** — mudança em prod só via PR aprovado
- [ ] **Plan posted como comentário no PR** (Atlantis, Terraform Cloud, Spacelift)
- [ ] **Policy as Code** validando plans (OPA/Sentinel/Checkov) — bloquear S3 público, etc
- [ ] **Estado por ambiente** isolado (dev/staging/prod em backends separados)
- [ ] **Workspaces ou diretórios** por ambiente — não usar variáveis pra alternar
- [ ] **Versão do provider/módulo pinada** (`required_providers` com `~>`)
- [ ] **Módulos versionados** em git tag (não branch)
- [ ] **Módulos auditáveis** — não usar módulo desconhecido de terceiro sem review
- [ ] **Secrets** vindo de variáveis ou vault, nunca hardcoded
- [ ] **`sensitive = true`** marcado em outputs com dados secretos
- [ ] **CI/CD com least privilege** para rodar `apply` (não usar root AWS account)
- [ ] **terraform fmt** + **terraform validate** + **tflint** em pre-commit
- [ ] **terratest ou kitchen-terraform** para módulos críticos
- [ ] **Custos estimados** mostrados no PR (Infracost)
- [ ] **Deletion protection** em recursos críticos (RDS, S3 buckets com `prevent_destroy = true`)

### Antipadrões críticos

❌ Mistura de manual + IaC = drift permanente, audit impossível
❌ State local sem backup → perda do state = perda do controle
❌ `terraform apply` direto em prod sem PR
❌ Módulo pego do GitHub sem audit (pode ter `provisioner "local-exec"` malicioso)
❌ Output com password sem `sensitive = true` (vaza em log do CI)

---

## Domínio: DevEx (Developer Experience)

### Princípio operacional

**Onboarding ruim mata produtividade e cria atalhos inseguros.** Time confuso instala secret no laptop, copia arquivo de prod, etc. Boa DevEx é também boa segurança.

### Pilares

1. **Setup time:** novo dev produtivo em < 1 dia
2. **Feedback loop:** lint/test/build em segundos, não minutos
3. **Docs:** searchable, mantida, com runbooks reais
4. **Tooling:** padronizado, automatizado (não "configura na sua máquina")

### Checks operacionais

- [ ] **README com setup** funcional (testar com dev novo — não com quem escreveu)
- [ ] **devcontainer.json** (VS Code) ou Nix configurado — sem "funciona na minha máquina"
- [ ] **Makefile ou justfile** com comandos padronizados (`make dev`, `make test`, `make deploy`)
- [ ] **Hot reload** funcionando (Vite, Next dev, Air pra Go, etc) — segundos, não minutos
- [ ] **Linter + formatter** auto-rodando (pre-commit hook: prettier, black, gofmt)
- [ ] **Pre-commit hooks** que NÃO bloqueiam por bobagem (não rodar test inteiro)
- [ ] **CI feedback < 10min** — paralelizar tests, usar cache
- [ ] **PR template** com checklist obrigatório (testou? doc? migration?)
- [ ] **Conventional commits** ou similar (gera changelog)
- [ ] **Semantic versioning** para libs/SDKs internas
- [ ] **OpenAPI/AsyncAPI specs** geradas e versionadas para todas as APIs
- [ ] **API mock server** disponível (Prism, MockServer) para frontend dev offline
- [ ] **Docs internas** centralizadas (Notion, Outline, Docusaurus, MkDocs)
- [ ] **Search funcional** nas docs (Algolia DocSearch, Mintlify)
- [ ] **Architecture Decision Records (ADRs)** mantidos
- [ ] **Runbook por serviço** (como deploy, como rollback, como debug em prod)
- [ ] **Postmortems públicos internos** (canal #incidents-archive)
- [ ] **Developer portal** (Backstage) se >50 engenheiros — catálogo de serviços
- [ ] **Status do build/deploy visível** em canal pinned
- [ ] **Onboarding doc** versionada por role (backend dev, frontend, SRE)
- [ ] **Production access** controlado (just-in-time, não SSH key permanente em laptop)
- [ ] **Test data realista mas anonimizada** disponível (não produção real)
- [ ] **Acesso a métricas/logs/traces** para todos os devs (visibilidade gera ownership)

### Antipadrões críticos

❌ README desatualizado — dev novo perde 3 dias resolvendo erros que não existem mais
❌ "Pega o .env do Slack" — secret circula em chat
❌ "Pede pro João que ele te dá acesso" — bus factor 1
❌ Deploy manual via SSH — sem audit, sem rollback consistente
❌ Pre-commit roda tudo (60s) — devs ignoram com --no-verify

---

## Domínio: ML / IA INFRA

### Distinção (categorias diferentes)

| Categoria | Foco | Risco principal |
|---|---|---|
| **Classical ML** (sklearn, XGBoost) | Modelos treinados, batch ou online | Drift, viés, data leakage no treino |
| **Deep Learning** (PyTorch, TF) | Modelos custosos, GPU | Custo, dependências pesadas |
| **LLM Serving** (vLLM, TGI, Ollama) | Inferência de LLMs (open + API) | Prompt injection, cost runaway |
| **RAG** (Retrieval Augmented Gen) | LLM + vector search + docs | Vazamento de docs entre tenants |
| **Vector DB** (Pinecone, Qdrant, Weaviate, pgvector) | Embedding storage + ANN search | ACL, multi-tenancy |
| **Agents** (Claude, GPT, MCP) | LLM com tool use | Tool injection, data exfiltration |

### Checks operacionais

**Geral (todos os tipos):**
- [ ] **Model registry** (MLflow, Weights & Biases, Vertex AI) — versão de modelo rastreada
- [ ] **Data lineage** (qual dataset treinou qual modelo)
- [ ] **Model card** documentado (intended use, limitations, biases)
- [ ] **Inference latency monitorada** (p50, p99) — separado de outras APIs
- [ ] **Cost per inference** tracked (especialmente LLM API)
- [ ] **Fallback model** definido (se principal cair ou estourar quota)

**Para LLM/RAG especificamente (OWASP LLM Top 10):**
- [ ] **LLM01 — Prompt Injection:** input do user passa por sanitização e/ou role marker explícito
- [ ] **System prompt** NUNCA exposto ao usuário (ele pode tentar extrair)
- [ ] **LLM02 — Insecure Output Handling:** output do LLM tratado como user input (escape HTML, validar JSON)
- [ ] **LLM03 — Training Data Poisoning:** se fine-tuning, dataset auditado
- [ ] **LLM04 — Denial of Service:** rate limit + max_tokens + cost budget per user
- [ ] **LLM05 — Supply Chain:** model hash verificado (HF download poisoning)
- [ ] **LLM06 — Sensitive Info Disclosure:** PII detection antes de enviar pro LLM
- [ ] **LLM07 — Insecure Plugin Design:** tools que o LLM pode chamar têm authz independente
- [ ] **LLM08 — Excessive Agency:** ações destrutivas confirmadas humano-no-loop
- [ ] **LLM09 — Overreliance:** UI deixa claro "AI generated, verify" para outputs críticos
- [ ] **LLM10 — Model Theft:** API com auth + rate limit + watermark se proprietário
- [ ] **Vector DB com ACL por tenant** (Pinecone namespace, Qdrant collection, Weaviate multi-tenancy)
- [ ] **Embeddings re-geradas** se modelo de embedding mudar (drift de espaço vetorial)
- [ ] **PII em vectors** — embeddings podem ser invertidas parcialmente, tratar como dado sensível
- [ ] **Conversation history** com retenção definida (LGPD)
- [ ] **RAG retrieval logado** (qual chunk informou qual resposta) — auditoria
- [ ] **Hallucination metrics** (faithfulness via RAGAS, fact-checking)
- [ ] **Guardrails** (NeMo Guardrails, Llama Guard) em produção
- [ ] **Cost cap diário** por user/tenant (LLM API cara — runaway é fácil)
- [ ] **Prompt cache** ativado quando disponível (Anthropic ephemeral cache, OpenAI prompt cache)

### Antipadrões críticos

❌ Modelo deploy direto do notebook em prod (sem registry, sem teste)
❌ Sistema prompt com instruções de segurança no início (LLM ignora — coloca no fim)
❌ Vector DB sem tenant_id no filter → cross-tenant document leak via similarity search
❌ LLM com acesso de DB read+write sem confirmação humana em DELETE
❌ "Confiar no LLM" para validar input do usuário — LLM mente
❌ Histórico de conversa sem retenção definida (vira passivo LGPD)

---

## Domínio: Conformidade & Audit (genérico — não-LGPD)

### Princípio operacional

**Audit trail é construído antes do incidente, não depois.** Quando precisa, é tarde.

### Checks operacionais (genéricos — LGPD vai ser detalhado em Bundle 08)

- [ ] **Audit log centralizado** — ações sensíveis em tabela append-only
- [ ] **Log integrity** (hash chain, write-once storage)
- [ ] **Retention policy por tipo de dado** documentada (logs, backups, PII, financeiro)
- [ ] **Data classification scheme** (Public, Internal, Confidential, Restricted) — sabe o que é cada coisa
- [ ] **Data inventory (data map)** mantido — onde está cada tipo de dado
- [ ] **Sub-processor list pública** e atualizada
- [ ] **DPA assinado com cada vendor** que toca PII
- [ ] **SOC 2 Type II** se atende enterprise (auditor externo anual)
- [ ] **ISO 27001** se opera internacionalmente
- [ ] **PCI-DSS** se aceita cartão (SAQ apropriado)
- [ ] **HIPAA** se opera no setor de saúde nos EUA
- [ ] **Security questionnaires** respondidos via Vanta/Drata/SecureFrame (não no Word)
- [ ] **Penetration test anual** por vendor externo (não só skill automática)
- [ ] **Bug bounty program** ou disclosure policy (security.txt)
- [ ] **Compliance dashboard** mostrando status dos controles

### Antipadrões críticos

❌ Audit log editável (sem write-once) — perde valor probatório
❌ "Vamos pegar SOC 2 quando precisar" — leva 6-12 meses, perde deals
❌ DPA verbal ou ausente com vendor crítico (Stripe, AWS, Mixpanel, etc)
❌ security.txt ausente — pesquisadores não sabem onde reportar, viram disclosure pública

---

## Fontes consultadas

- **HashiCorp Terraform Best Practices** (developer.hashicorp.com)
- **Pulumi Architecture & Concepts** docs
- **OpenTofu docs** (opentofu.org)
- **Checkov** + **tfsec** + **OPA** rules
- **AWS Well-Architected** + **CIS Benchmarks**
- **Backstage docs** (backstage.io)
- **Stripe Engineering Blog** (DevEx posts)
- **Spotify Engineering Blog** (Backstage origins, ADRs)
- **GitHub Engineering** (golden path)
- **OWASP LLM Top 10 (2023)** — owasp.org/www-project-top-10-for-large-language-model-applications
- **OWASP ML Security Top 10**
- **NIST AI Risk Management Framework (AI RMF 1.0)**
- **NIST SP 800-53 Rev 5** — controles de audit/retenção
- **Pinecone, Qdrant, Weaviate** security docs
- **Anthropic Prompt Engineering** (docs.anthropic.com) — prompt caching
- **SOC 2 Trust Services Criteria** (AICPA)

## Triangulação (claims com 3+ fontes)

| Claim | Fontes | Nível |
|---|---|---|
| State remoto + lock é obrigatório em Terraform multi-dev | HashiCorp, Pulumi, Spacelift | Ouro |
| Prompt injection é vulnerabilidade #1 em LLM apps | OWASP LLM Top 10, Anthropic safety research, Simon Willison blog | Ouro |
| Vector DB multi-tenant exige filtro server-side (não trust client) | Pinecone, Weaviate, Qdrant docs — todos | Ouro |
| ADR (Architecture Decision Record) é prática validada | Michael Nygard origem, ThoughtWorks Tech Radar, GitHub Engineering | Ouro |
| Pre-commit hooks devem ser rápidos (<5s) ou devs ignoram | Stripe Engineering blog, GitHub blog, devexp.io | Prata-Ouro |
| security.txt é convenção esperada (RFC 9116) | RFC oficial IETF, GitHub uses, Google uses | Ouro |

## Status

- [x] Níveis 1, 2, 3, 6 de verificação
- [ ] Bundle 08 (LGPD profundo) será criado após transcrição do vídeo

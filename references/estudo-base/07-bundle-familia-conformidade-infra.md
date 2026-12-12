# Estudo-base 07: Família Conformidade & Infra (parte não-LGPD)

**Última verificação: 2026-12-12 (correções pontuais; o restante reflete pesquisa de 2026-05)**

**Domínios cobertos:** IaC (Terraform/Pulumi), DevEx (docs internas, runbooks, OpenAPI), ML/IA infra (model serving, vector DB, RAG)
**Nota:** LGPD está em `references/lgpd.md` (não existe "Bundle 08"). Compliance audit/retenção/deleção genérico fica neste bundle.
**Fontes consultadas:** HashiCorp Terraform docs, Pulumi docs, OpenTofu, NIST SP 800-53 (audit/retenção), OWASP ML Top 10, OWASP Top 10 for LLM Applications (edição 2025), NIST AI RMF, Pinecone/Weaviate/Qdrant security docs

---

## Domínio: IaC (Infrastructure as Code)

### Princípio operacional

**Sem IaC, segurança em cloud é teatro.** Manual changes via console = drift, audit zero, impossibilidade de DR real. IaC obrigatório em 2026.

### Distinção (decisão arquitetural)

| Ferramenta | Linguagem | Modelo | Quando usar |
|---|---|---|---|
| **Terraform** | HCL | Declarativo | Padrão da indústria, multi-cloud, ecossistema rico |
| **OpenTofu** | HCL | Declarativo | Fork open-source do Terraform, licença **MPL-2.0** (Linux Foundation). O **Terraform** é que mudou de MPL 2.0 para **BSL 1.1** (Business Source License) em 2023-08-10 (conferido em 2026-12-12: https://github.com/opentofu/opentofu e https://www.hashicorp.com/en/blog/hashicorp-adopts-business-source-license) |
| **Pulumi** | TS/Python/Go/C# | Declarativo + imperativo | Times com forte preferência por linguagem real |
| **CloudFormation** | JSON/YAML | Declarativo | Só AWS, suporte oficial AWS |
| **CDK** | TS/Python/Java | Imperativo → CFN | Quem usa só AWS e prefere linguagem |
| **Ansible** | YAML | Imperativo (configuration mgmt) | Servidores pets (não cloud-native) |

### Checks operacionais

- [ ] **Todos os recursos cloud em IaC** — `terraform import` para legacy, eliminar drift
- [ ] **Estado remoto com lock** (S3 com `use_lockfile = true`, Terraform Cloud/HCP, Pulumi Service) — nunca local. O lock via DynamoDB (`dynamodb_table`) está **deprecated** no backend S3 e será removido numa versão futura; os dois mecanismos podem coexistir durante a migração (conferido em 2026-12-12: https://developer.hashicorp.com/terraform/language/backend/s3). Versões antigas ainda exigem DynamoDB — confira a versão do seu Terraform/OpenTofu
- [ ] **State file encryptado at rest** + **acesso restrito** (state contém secrets)
- [ ] **State NUNCA no git** (`.gitignore` strict)
- [ ] **Drift detection** rodando regularmente (`terraform plan` semanal em CI)
- [ ] **PR-based workflow** — mudança em prod só via PR aprovado
- [ ] **Plan posted como comentário no PR** (Atlantis, Terraform Cloud, Spacelift)
- [ ] **Policy as Code** validando plans (OPA/Conftest, Sentinel, Checkov) e scan estático de IaC (**Trivy**, que absorveu o tfsec; o README do tfsec diz "Tfsec is now part of Trivy" e encoraja a migração — conferido em 2026-12-12: https://github.com/aquasecurity/tfsec) — bloquear S3 público, etc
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

**Para LLM/RAG especificamente (OWASP Top 10 for LLM Applications, edição 2025 — conferido em 2026-12-12: https://genai.owasp.org/llm-top-10/):**

Numeração 2025: LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM03 Supply Chain · LLM04 Data and Model Poisoning · LLM05 Improper Output Handling · LLM06 Excessive Agency · LLM07 System Prompt Leakage (novo) · LLM08 Vector and Embedding Weaknesses (novo) · LLM09 Misinformation · LLM10 Unbounded Consumption. A lista de 2023 (LLM02 Insecure Output Handling, LLM04 Model DoS, LLM06 Sensitive Info, LLM07 Insecure Plugin Design, LLM09 Overreliance, LLM10 Model Theft etc.) foi renumerada e reorganizada; "Overreliance" virou Misinformation e "Model Theft" passou a ser tratado dentro de Unbounded Consumption (a página LLM10:2025 cita DoS, perdas econômicas e model theft). Ao citar números, informe a edição.

- [ ] **LLM01 — Prompt Injection (direta e indireta):** trate qualquer texto vindo de usuário, documento recuperado, e-mail, página web ou saída de ferramenta como **não confiável**. Mitigações estruturais: privilégio mínimo para o modelo, separação de dados e instruções, filtros de entrada/saída *fora* do modelo, aprovação humana para ações de impacto. Delimitadores e "role markers" ajudam, mas **não são uma fronteira de segurança**
- [ ] **LLM02 — Sensitive Information Disclosure:** PII/segredos não entram no contexto sem necessidade; detecção/mascaramento de PII antes de enviar ao LLM e nas respostas
- [ ] **LLM03 — Supply Chain:** hash/assinatura de modelos e datasets verificados (HF download poisoning), dependências de agentes/plugins/MCP revisadas
- [ ] **LLM04 — Data and Model Poisoning:** se fine-tuning ou RAG com dados de terceiros, dataset auditado e fonte rastreável
- [ ] **LLM05 — Improper Output Handling:** saída do LLM tratada como entrada de usuário não confiável (escape HTML, validar JSON/esquema, nunca executar direto em shell/SQL)
- [ ] **LLM06 — Excessive Agency:** ferramentas com autorização **independente do modelo** (a ferramenta checa quem é o usuário e o que ele pode, não o prompt); ações destrutivas ou financeiras com confirmação humana (human-in-the-loop); permissões mínimas por ferramenta (o item "Insecure Plugin Design" de 2023 não tem entrada própria em 2025; o tema de autorização de ferramentas fica sob este item — mapeamento de nomenclatura feito por inferência, não confirmado em tabela oficial de migração)
- [ ] **LLM07 — System Prompt Leakage:** **o system prompt não é segredo nem controle de segurança.** A OWASP afirma: "the system prompt should not be considered a secret, nor should it be used as a security control"; credenciais e connection strings não devem estar no prompt; guardrails ficam *fora* do LLM e "privilege separation, authorization bounds checks, and similar must not be delegated to the LLM" (conferido em 2026-12-12: https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/). Assuma que o prompt vaza e coloque nele só instruções de comportamento, nunca segredos ou regras de autorização
- [ ] **LLM08 — Vector and Embedding Weaknesses:** controle de acesso fino e particionamento lógico por tenant/permissão no vector store ("permission-aware vector and embedding stores"), logs imutáveis de recuperação, embeddings tratados como dado sensível pois podem ser invertidos (conferido em 2026-12-12: https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/)
- [ ] **LLM09 — Misinformation (antigo Overreliance):** UI deixa claro "gerado por IA, verifique" em saídas críticas; fundamentação (RAG com citação) e verificação humana
- [ ] **LLM10 — Unbounded Consumption (antigo Model DoS + Model Theft):** rate limit por usuário/tenant, `max_tokens`, teto de custo diário (denial of wallet), limite de chamadas de ferramenta por tarefa, autenticação na API do modelo; watermark só se proprietário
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
❌ Tratar o system prompt como controle de segurança ou segredo — seja no início ou no fim do prompt, instruções podem ser contornadas por prompt injection e o texto pode vazar (OWASP LLM07:2025). Segurança vem de controles fora do modelo: autorização nas ferramentas, filtros, privilégio mínimo, aprovação humana. (A orientação anterior "coloque a instrução de segurança no fim do prompt" foi removida: posição do texto não é uma fronteira de segurança.)
❌ Vector DB sem tenant_id no filter → cross-tenant document leak via similarity search
❌ LLM com acesso de DB read+write sem confirmação humana em DELETE
❌ "Confiar no LLM" para validar input do usuário — LLM mente
❌ Histórico de conversa sem retenção definida (vira passivo LGPD)

---

## Domínio: Conformidade & Audit (genérico — não-LGPD)

### Princípio operacional

**Audit trail é construído antes do incidente, não depois.** Quando precisa, é tarde.

### Checks operacionais (genéricos — LGPD está em `references/lgpd.md`)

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
- **Checkov** + **Trivy** (sucessor do tfsec, que segue disponível mas sem foco de desenvolvimento) + **OPA** rules
- **AWS Well-Architected** + **CIS Benchmarks**
- **Backstage docs** (backstage.io)
- **Stripe Engineering Blog** (DevEx posts)
- **Spotify Engineering Blog** (Backstage origins, ADRs)
- **GitHub Engineering** (golden path)
- **OWASP Top 10 for LLM Applications 2025** — genai.owasp.org/llm-top-10/ (a edição 2023, em owasp.org/www-project-top-10-for-large-language-model-applications, está superada)
- **OWASP ML Security Top 10**
- **NIST AI Risk Management Framework (AI RMF 1.0)**
- **NIST SP 800-53 Rev 5** — controles de audit/retenção
- **Pinecone, Qdrant, Weaviate** security docs
- **Anthropic Prompt Engineering** (docs.anthropic.com) — prompt caching
- **SOC 2 Trust Services Criteria** (AICPA)

## Triangulação (claims com 3+ fontes)

| Claim | Fontes | Nível |
|---|---|---|
| State remoto + lock é obrigatório em Terraform multi-dev | HashiCorp (docs do backend S3, conferido), Pulumi, Spacelift | Ouro (HashiCorp) / Prata (Pulumi, Spacelift) |
| Prompt injection é o risco #1 em LLM apps (LLM01 na edição 2023 e na 2025); o system prompt não é fronteira de segurança | OWASP Top 10 for LLM Applications 2025 (conferido), Anthropic safety research e blog de Simon Willison (não reconferidos) | Ouro (OWASP) + Bronze (blogs) |
| Vector DB multi-tenant exige filtro server-side (não trust client) | Pinecone, Weaviate, Qdrant docs — todos | Ouro |
| ADR (Architecture Decision Record) é prática validada | Michael Nygard origem, ThoughtWorks Tech Radar, GitHub Engineering | Prata (post original + radar/blog de engenharia; sem norma formal) |
| Pre-commit hooks devem ser rápidos ou devs ignoram ("<5s" é regra de bolso) | Stripe Engineering blog, GitHub blog (não reconferidos). A fonte "devexp.io" não foi localizada e foi removida | Bronze (prática de mercado; sem fonte primária conferida) |
| security.txt é convenção esperada (RFC 9116) | RFC oficial IETF, GitHub uses, Google uses | Ouro |

## Status

- [x] Níveis 1, 2, 3, 6 de verificação
- [x] LGPD profunda: ver `references/lgpd.md` (não há "Bundle 08")
- [x] Correções pontuais de 2026-12-12 (licença OpenTofu, lock S3, tfsec/Trivy, OWASP LLM Top 10 2025, system prompt, fontes) conferidas em fonte primária

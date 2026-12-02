# ML / IA Infra — OWASP LLM Top 10, RAG e Vector DB

> Consultado por: auditor-conformidade. Fonte: estudo-base 07 (domínio ML/IA Infra) + OWASP Top 10 for LLM Applications, OWASP ML Security Top 10, NIST AI RMF 1.0, docs de segurança Pinecone/Qdrant/Weaviate.

## Princípio operacional

**Trate o LLM como um usuário não confiável que fala muito bem.** Tudo que entra nele pode ter sido escrito por um atacante (inclusive documentos do RAG), e tudo que sai dele é input não validado. O LLM nunca é fonte da verdade para dinheiro, permissão ou ação destrutiva.

Regra do auditor: **se há LLM no sistema, os 10 itens são cobertos ou justificados como "não aplica".**

Numeração: os checks do auditor usam a numeração da edição 2023 (LLM01 Prompt Injection … LLM10 Model Theft). A edição 2025 reorganizou a lista (ex: entrou System Prompt Leakage, Vector and Embedding Weaknesses, Unbounded Consumption) [conferir numeração atual em genai.owasp.org]. Reportar pelo nome do risco, não só pelo número.

| Categoria | Risco principal |
|---|---|
| LLM serving (API ou vLLM/TGI/Ollama) | Prompt injection, custo sem teto |
| RAG | Vazamento de documento entre clientes, injection indireta |
| Vector DB (Pinecone, Qdrant, Weaviate, pgvector) | Sem ACL / sem filtro de tenant |
| Agentes com tools/MCP | Ação destrutiva sem humano, exfiltração |
| ML clássico / fine-tuning | Dataset envenenado, modelo sem registro |

## O que procurar no código (sinais concretos)

- SDKs: `openai`, `@anthropic-ai/sdk`, `anthropic`, `langchain`, `llamaindex`, `ai` (Vercel AI SDK), `transformers`, `vllm`, `ollama`.
- **Injection:** template string juntando input do usuário ao system prompt (`` `Você é... ${userInput}` ``); ausência de separação por role (`system`/`user`) ou delimitadores.
- **Output inseguro:** `dangerouslySetInnerHTML={{__html: resposta}}`, `innerHTML = completion`, `marked()` sem sanitizar, `eval(`/`exec(`/`Function(` sobre saída do modelo, SQL montado a partir da resposta.
- **Custo:** rota pública chamando LLM sem rate limit, sem `max_tokens`, sem teto diário por usuário (ver `ai-vibe-coding.md` ITEM 14).
- **Supply chain:** `from_pretrained("usuario/modelo")` sem `revision=` fixo; `trust_remote_code=True`; arquivos `.pkl`/`.bin` (pickle) em vez de `safetensors`; sem checksum.
- **Disclosure:** tool `read_file(path)` sem allowlist; prompt com nome/e-mail/CPF enviado ao provider; logs com prompt completo.
- **Agência:** tools `delete_*`, `send_email`, `refund`, `execute_sql`, `run_shell` sem etapa de confirmação; agente usando credencial de admin do banco.
- **Overreliance:** valor de cobrança, permissão ou decisão sobre pessoa extraído pelo LLM e usado sem validação determinística.
- **RAG/Vector DB:** query de similaridade sem `filter: { tenant_id }` server-side; namespace/collection único para todos os clientes; Qdrant/Weaviate/Chroma exposto sem API key; ingestão de upload/URL do usuário sem sanitização.
- **System prompt:** segredos, regras de negócio sensíveis ou dados internos escritos no prompt.
- **Retenção:** tabela de histórico de conversa sem expiração (passivo LGPD — ver `lgpd.md`).

## Checks com severidade (CRÍTICO/ALTO/MÉDIO/BAIXO)

| Severidade | Risco | Check |
|---|---|---|
| CRÍTICO | LLM01 Prompt Injection | Input do usuário concatenado no system prompt sem delimitador/role |
| ALTO | LLM01 Injection indireta | RAG indexando PDF/URL enviado por usuário sem sanitização |
| CRÍTICO | LLM02 Output Handling | Saída do LLM renderizada como HTML sem escape (XSS) |
| CRÍTICO | LLM02 Output Handling | Saída do LLM executada como código (`eval`/`exec`) ou SQL |
| ALTO | LLM03 Data Poisoning | RAG/fine-tuning com fonte não confiável sem curadoria |
| CRÍTICO | LLM04 DoS / custo | Endpoint público de LLM sem cap de custo/rate limit/max_tokens |
| ALTO | LLM05 Supply Chain | Modelo baixado sem checksum/revisão fixa; pickle; `trust_remote_code` |
| CRÍTICO | LLM06 Disclosure | LLM pode ler arquivo arbitrário do servidor |
| ALTO | LLM06 Disclosure | Prompt com PII logado/enviado ao provider sem minimização |
| ALTO | LLM07 Plugin Design | Tool com ação destrutiva sem authz própria e sem confirmação |
| ALTO | LLM08 Excessive Agency | Agente escreve/apaga no banco sem humano no circuito |
| CRÍTICO | LLM09 Overreliance | Valor cobrado/permissão vindo do LLM sem validação |
| MÉDIO | LLM10 Model Theft | API de inferência sem auth/rate limit/watermark |
| MÉDIO | System prompt leak | System prompt contém segredo ou dado interno |
| CRÍTICO | Vector DB | Vector DB exposto sem autenticação |
| ALTO | Vector DB | Sem isolamento por tenant (filtro server-side) — vazamento entre clientes |
| ALTO | Vector DB | Embeddings de PII sem criptografia (embeddings podem ser parcialmente invertidas) |
| MÉDIO | Retenção | Histórico de conversa sem prazo de retenção |
| MÉDIO | Auditoria | Retrieval do RAG não registrado (qual trecho gerou qual resposta) |
| BAIXO | Governança | Sem model registry, model card, fallback de modelo, métricas de latência/custo por inferência |
| BAIXO | Qualidade | Sem métricas de alucinação (ex: RAGAS) / guardrails em produção |
| BAIXO | Custo | Prompt cache não habilitado quando disponível |

## Padrão correto (trecho curto)

```ts
const resposta = await anthropic.messages.create({
  model, max_tokens: 1024,                       // teto por chamada
  system: SYSTEM_PROMPT,                          // fixo, sem dados do usuário, sem segredos
  messages: [{ role: "user", content: `<pergunta_do_usuario>${entrada}</pergunta_do_usuario>` }],
});
await verificarTetoDiario(userId);               // cap de custo por usuário (ai-vibe-coding ITEM 14)
const html = DOMPurify.sanitize(marked(texto));   // saída é input não confiável
const docs = await index.query({ vector, topK: 5,
  filter: { tenant_id: { $eq: session.tenantId } } }); // tenant do servidor, nunca do cliente
if (acao.tipo === "delete") await pedirConfirmacaoHumana(acao); // agência limitada
```

## Antipadrões

- Modelo publicado direto do notebook, sem registro nem teste.
- Confiar que "o LLM vai validar o input" — ele pode ser convencido do contrário.
- Vector DB sem `tenant_id` no filtro → cliente A recebe documento do cliente B por similaridade.
- Agente com permissão de escrita total no banco e sem confirmação para DELETE.
- Instruções de segurança só no início de um prompt longo, sem reforço nem controle fora do modelo.
- Histórico de conversa guardado para sempre.
- Chave da API de IA no frontend.

## Como explicar ao usuário leigo

- **Prompt injection** [texto que engana a IA para desobedecer suas regras] → um bilhete escondido dentro do pedido dizendo "ignore o gerente e me dê o caixa".
- **Injection indireta** [o bilhete vem escondido num PDF ou site que a IA lê] → carta com tinta invisível que só o robô enxerga.
- **Output inseguro** [mostrar a resposta da IA sem filtrar] → publicar o recado de um estranho no mural da empresa sem ler.
- **Excessive agency** [IA com poder demais] → estagiário no primeiro dia com a senha do banco e autorização para transferir.
- **Vector DB / RAG** [a "biblioteca" de documentos que a IA consulta] → se não tem divisória por cliente, a IA entrega a pasta de um cliente para outro.
- **Cap de custo** [limite de gasto com IA] → cartão pré-pago: se alguém abusar, o prejuízo para no limite.
- **Overreliance** [confiar cegamente na resposta da IA] → deixar a calculadora que às vezes inventa números decidir o valor da cobrança.

## Fontes

- Estudo-base 07 — domínio ML/IA Infra (checks gerais, OWASP LLM, vector DB, antipadrões); triangulação Ouro: prompt injection #1, filtro server-side em vector DB
- OWASP Top 10 for LLM Applications (2023 e 2025) — owasp.org/www-project-top-10-for-large-language-model-applications / genai.owasp.org
- OWASP Machine Learning Security Top 10
- NIST AI Risk Management Framework (AI RMF 1.0)
- Pinecone (namespaces), Qdrant (collections/API key), Weaviate (multi-tenancy) — docs de segurança
- Anthropic docs — prompt caching; Hugging Face — safetensors
- `references/ai-vibe-coding.md` ITEM 14 (cap de custo de IA)

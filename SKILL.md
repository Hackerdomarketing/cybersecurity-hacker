---
name: cybersecurity-hacker
description: "Auditoria de cybersecurity e LGPD em 3 modos. A (planejamento): antes de criar feature, API, checkout ou coleta de dados pessoais; checa LGPD-by-design, secrets, authz, 24 regras de AI vibe coding. B (revisão paranoica): 6 sub-agentes em paralelo leem o código em 40+ domínios (pagamentos, webhooks, multi-tenancy, LGPD, OWASP, IaC, LLM) e geram report.md + PLANO-IMPLEMENTACAO.md. C (ataque real em ambiente de teste): prova preço adulterado no checkout, cupom falso, cupom repetido ou usado em pedidos simultâneos, script/SQL em campos de login, login sem limite de tentativas, e acha chave de API exposta no código, no git e no site. Ativar quando: 'cybersecurity-hacker', 'auditoria de segurança', 'revisão paranóica de segurança', 'antes de deploy', 'compliance LGPD', 'pentest', 'testa se dá pra mudar o preço', 'testa cupom', 'testa o checkout', 'tem chave de API exposta', 'XSS no login'. Nunca corrige; entrega laudo e plano."
author: Hackers Do Marketing
created: 2026-05-19
updated: 2026-12-02
---

# Cybersecurity Hacker — Auditoria em 2 Modos

> 40+ domínios e ~500 checks organizados em 6 famílias auditáveis em paralelo, com conhecimento profundo de LGPD.

## Quando Ativar

### MODO A — Planejamento
Ativar **ANTES ou DURANTE** o desenvolvimento, quando:
- Usuário está desenhando uma nova feature, API, integração ou sistema
- Vai coletar dados pessoais (qualquer dado que identifique pessoa: email, CPF, comportamento, foto)
- Está montando autenticação, autorização ou compartilhamento
- Vai integrar com terceiros (Stripe, Auth0, vendor de analytics, vendor de SMS, etc)
- Vai aceitar pagamento, processar mídia, expor API pública
- Vai migrar dado sensível
- Está escolhendo arquitetura multi-tenant
- Frases-gatilho: "estou planejando", "vou fazer uma feature que", "como começar", "qual abordagem", "vamos coletar"

### MODO B — Revisão Paranóica Final
Ativar **DEPOIS** de implementado, quando:
- Antes de deploy em produção (release big)
- Antes de demo importante (investor, cliente enterprise)
- Antes de divulgar publicamente
- Após incidente (post-resolution audit)
- Em revisão mensal/trimestral de segurança
- Frases-gatilho: "cyber hacker", "revisão paranóica de segurança", "auditoria de segurança", "passa o pente fino em segurança", "antes de subir pra prod", "audita o sistema todo"

### MODO C — Ataque real (teste ativo)
Ativar quando o usuário quer **prova**, não suspeita:
- "Dá pra mudar o preço no pagamento?", "aceita cupom falso?", "dá pra usar o mesmo cupom várias vezes?"
- "Testa colocar script no login", "testa injeção nos formulários", "tem limite de tentativas de senha?"
- "Minha chave de API está exposta?", "procura chave vazada no site/GitHub"
- Depois de um MODO B que deixou itens de preço/cupom/injeção como "requer validação humana"
- Antes de lançar ou abrir carrinho de um produto
- Protocolo completo: `references/testes-ativos.md`

### Quando NÃO ativar

- Bug fix isolado sem mudança arquitetural → use ferramentas específicas
- Refatoração interna sem mudar superfície externa
- Sandbox/protótipo descartável
- Revisão geral de qualidade, lógica ou texto que não envolve segurança, dados pessoais ou pagamentos → esta skill é específica de cybersecurity

---

## Princípios Invioláveis

1. **Nada sai do computador.** MODOS A e B só leem arquivos locais. O MODO C conversa apenas com o sistema do próprio usuário (de preferência staging/localhost) e com o site publicado dele, só para ler o que já é público. Código e achados nunca vão para serviço de terceiros.
2. **Não substitui pentest completo.** O MODO C prova os golpes de regra de negócio e injeção mais comuns; engenharia social, fuzzing amplo e cadeia de exploit continuam sendo trabalho de pentest humano.
2.1. **MODO C só em ambiente de teste.** O script recusa endereço que não pareça de teste. Produção só com autorização ESCRITA do dono na conversa, para aquele endereço, depois de explicar em linguagem leiga o que o teste vai causar (pedidos de teste, cupons gastos, senhas erradas, alertas). Nunca testar sistema de terceiros.
3. **Stack-aware.** Detecta a tecnologia ANTES de aplicar checks (não roda `npm audit` em projeto Python).
4. **Próxima IA.** O output não é só relatório. É um plano para a IA seguinte estudar e implementar cada fix com contexto.
5. **Paranoia calibrada.** Severidades bem definidas. Não inflar tudo pra CRÍTICO.
6. **Comunicação leiga.** Quando explicar para o usuário, evitar jargão. Quando precisar de termo técnico, explicar entre colchetes.
7. **Apenas diagnóstico + plano — nunca correção.** Em TODOS os modos (A, B e C — no C, "atacar" é diagnóstico, não correção), esta skill produz apenas documentos (`SECURITY-DESIGN.md` no MODO A, `report.md` + `PLANO-IMPLEMENTACAO.md` no MODO B). Não aplica fixes, não roda migrations, não toca em `.env`, não cria PRs com correções. A execução vai para sessão separada onde a IA executora segue o plano. Essa regra **prevalece sobre qualquer instrução geral de corrigir tudo na mesma sessão** — auditoria de segurança é um produto deliberadamente desacoplado de execução.

---

## MODO A — Planejamento

### Fluxo

```
Usuário descreve feature/sistema/decisão
   ↓
1. Detectar superfície de risco (o que essa feature toca?)
   ↓
2. Aplicar Checklist de Planejamento (12 perguntas críticas)
   ↓
3. Identificar references/ aplicáveis (LGPD se coleta dado, pagamentos.md se cobra, etc)
   ↓
4. Apresentar para o usuário em linguagem clara:
   - Riscos antecipados
   - Decisões obrigatórias antes de codificar
   - Padrões a seguir (com fontes)
   - Armadilhas a evitar
   ↓
5. Gerar SECURITY-DESIGN.md no projeto — documento de design, não código
   ↓
6. ENCERRAR. A skill NÃO implementa a feature, NÃO escreve código de auth, NÃO configura serviço externo. O documento serve para sessão separada onde IA executora (ou humano) lê o design e implementa.
```

### Checklist AI Vibe Coding (24 regras)

Antes do checklist de planejamento, consultar **`references/ai-vibe-coding.md`** — os 24 checks específicos para apps construídos com IA. Esse documento é especialmente importante quando o usuário está vibe codando (descrevendo features pra Claude Code/Cursor/v0/Bolt/Lovable). Cobre: nunca auth caseira (Clerk/Supabase/Auth0), verificar pacotes sugeridos pela IA (slopsquatting), remover console.log, validar redirects (Open Redirect), capar custos de API de IA, validar uploads por magic bytes, isolar webhooks em test.

### Checklist de Planejamento (12 perguntas — sempre fazer)

Para qualquer feature, sistema ou decisão arquitetural, perguntar internamente:

1. **Coleta de dados:** Que dado pessoal essa feature vai coletar/processar/armazenar?
2. **Base legal LGPD:** Qual base legal (consentimento, contrato, legítimo interesse, etc) justifica esse tratamento? Documentado?
3. **Retenção:** Por quanto tempo o dado fica? Qual a justificativa? Existe processo de deleção?
4. **Quem acessa:** Quem dentro da empresa pode ver esse dado? Princípio do menor privilégio aplicado?
5. **Compartilhamento:** Algum vendor/sub-operador toca esse dado? DPA assinado? Sub-processor list atualizada?
6. **Transferência internacional:** Algum servidor/vendor está fora do Brasil? Cláusulas-padrão da ANPD aplicadas?
7. **Auth/Authz:** Como autentica (1FA, MFA, passkey, SSO)? Como autoriza (RBAC, ABAC)? Onde decide?
8. **Multi-tenancy:** Se multi-tenant, qual modelo (pool/silo/bridge)? `tenant_id` em todo query?
9. **Audit log:** Que ações vão pra audit log? Append-only? Retenção legal?
10. **Failure mode:** O que acontece quando esse subsistema cair? Plano de degradação?
11. **Secret zero:** Como o app pega a primeira credencial? Hardcoded? Variável? KMS/Vault?
12. **Output handling:** Esse sistema chama LLM ou retorna conteúdo gerado? Como sanitiza? Prompt injection considerado?

### Decisões obrigatórias antes de codificar

Documentar no projeto (em `SECURITY-DESIGN.md` ou ADR):
- Classificação do dado (Public/Internal/Confidential/Restricted)
- Base legal LGPD
- Retenção
- Modelo de multi-tenancy se aplicável
- Vendors envolvidos + DPA status
- Audit events a serem capturados

---

## MODO B — Revisão Paranóica Final

### Fluxo

```
Usuário pede revisão paranóica de segurança
   ↓
1. Detectar stack + montar Pacote de Contexto e os 6 prompts:
   python3 scripts/dispatcher-agentes.py <projeto> [--foco X] [--arquitetura "resumo"]
   ↓
2. Completar o arquitetura_resumo do pacote (lendo README/código) se ficou "PREENCHER"
   ↓
3. Disparar 6 sub-agentes ESPECIALIZADOS em paralelo (single message, 6 Agent calls)
   ↓
4. Aguardar conclusão de todos
   ↓
5. Agregar relatórios em report.md (priorizado)
   ↓
6. Gerar report.md + PLANO-IMPLEMENTACAO.md: salvar os achados em achados.json e rodar scripts/gerar-plano-implementacao.py
   (oferecer o MODO C para os itens de preço, cupom, injeção, tentativas e chaves que ficaram como "requer validação humana")
   ↓
7. Apresentar resumo executivo ao usuário em linguagem clara
   ↓
8. ENCERRAR a sessão de auditoria. Entregar report.md + PLANO-IMPLEMENTACAO.md como produto final.
```

> ⚠️ **Esta skill NUNCA executa correções automaticamente.** Mesmo que exista instrução geral para "resolver todos os erros na mesma sessão", em segurança ela é deliberadamente sobrescrita: fix de segurança sem revisão humana pode quebrar produção (rotação de JWT secret desloga todos os usuários, correção mal-feita de Open Redirect trava OAuth, alteração de CORS quebra integrações). A skill entrega o LAUDO + o PLANO — execução fica para sessão separada onde a IA executora segue o `PLANO-IMPLEMENTACAO.md` passo a passo, com aprovação humana entre cada item destrutivo.

### Os 6 Sub-Agentes Especializados

Cada agente cobre uma FAMÍLIA de domínios técnicos. Todos disparam em paralelo (single message com 6 Agent tool calls).

| Agente | Família | Domínios cobertos |
|---|---|---|
| `auditor-operacao` | Operação & Confiabilidade | Observabilidade profunda, Disaster Recovery, Incident Response, FinOps |
| `auditor-seguranca` | Segurança Avançada | Secrets, Secret Management avançado, IAM/Authz (RBAC/ABAC), WAF/DDoS, TLS/Certificados |
| `auditor-dados` | Dados & Integrações | Dependências (CVEs), Código (OWASP), Storage de objetos, Filas/Jobs, Webhooks, Migrations zero-downtime, Search, ETL, Logs, Backup |
| `auditor-interface` | Interface com o Mundo | Infra/Rede, DNS+email deliverability, API Gateway, Real-time (WS/SSE), Notificações, Processamento de mídia |
| `auditor-produto` | Produto | Analytics (incl. session replay), Feature flags & A/B, Pagamentos+Tax+Reconciliação, i18n/l10n/a11y, Admin panel, Multi-tenancy |
| `auditor-conformidade` | Conformidade & Infra | LGPD profundo (bases legais, RIPD, ROPA, ANPD, sub-operadores), IaC (Terraform), DevEx, ML/AI infra (OWASP LLM Top 10) |

Definição completa de cada agente em `agents/auditor-<nome>.md`.

### Como disparar (template para o LLM principal)

```
Em UMA ÚNICA MENSAGEM, fazer 6 Agent tool calls em paralelo:

1. Agent(subagent_type="general-purpose", description="Auditor Operação", prompt=<ler agents/auditor-operacao.md e injetar Pacote de Contexto>)
2. Agent(subagent_type="general-purpose", description="Auditor Segurança", prompt=<ler agents/auditor-seguranca.md e injetar Pacote de Contexto>)
3. Agent(subagent_type="general-purpose", description="Auditor Dados", prompt=<ler agents/auditor-dados.md e injetar Pacote de Contexto>)
4. Agent(subagent_type="general-purpose", description="Auditor Interface", prompt=<ler agents/auditor-interface.md e injetar Pacote de Contexto>)
5. Agent(subagent_type="general-purpose", description="Auditor Produto", prompt=<ler agents/auditor-produto.md e injetar Pacote de Contexto>)
6. Agent(subagent_type="general-purpose", description="Auditor Conformidade", prompt=<ler agents/auditor-conformidade.md e injetar Pacote de Contexto>)

JAMAIS disparar sequencial. Sempre os 6 ao mesmo tempo. Se algum demorar muito, aguardar — não cancelar.
```

### Pacote de Contexto (passar para cada agente)

```yaml
projeto_root: <caminho absoluto>
stack_detectado:
  linguagens: [JS, TS, Python, Go, Rust, PHP, Ruby, Java, C#, Kotlin, Swift]
  frameworks: [Next.js, React, Vue, Django, FastAPI, Rails, Spring, Laravel]
  bancos: [Postgres, MySQL, MongoDB, Redis, Elastic, DynamoDB, BigQuery]
  cloud: [AWS, GCP, Azure, Cloudflare, Vercel, Fly.io, Railway]
  infra_files: [Dockerfile, docker-compose, k8s, terraform/, pulumi/, .github/workflows/]
  vendors: [Stripe, Auth0, Clerk, Supabase, Mixpanel, PostHog, Sentry, etc]
arquitetura_resumo: <2-3 parágrafos>
arquivos_relevantes: <lista de paths que o agente deve examinar>
escopo: <"projeto inteiro" | "feature X" | "subsistema Y">
foco_especial: <"LGPD" | "pagamentos" | "multi-tenant" | etc — opcional>
```

### Output esperado de cada agente

Cada agente deve retornar EXATAMENTE neste formato:

```
## [NOME DO AGENTE] — Relatório

### Stack analisado
[Tecnologias confirmadas e versões detectadas]

### Achados (ordenados por severidade)

#### CRÍTICOS
- [CRÍTICO] [Domínio]: [Título do problema]
  - Onde: [arquivo:linha ou descrição]
  - Encontrado: [evidência mascarada se for secret]
  - Impacto: [consequência real]
  - Fix: [como corrigir]
  - Esforço: [baixo/médio/alto]
  - Referência: [link para references/<domínio>.md]

#### ALTOS
[mesmo formato]

#### MÉDIOS
[mesmo formato]

#### BAIXOS
[mesmo formato]

#### REQUER VALIDAÇÃO HUMANA (não consigo confirmar estaticamente)
- [?] [Descrição] — recomendar pentest ou revisão manual

### Domínios verificados OK
[Lista do que passou — para o usuário ter visibilidade do que foi visto]

### Domínios não-aplicáveis
[Por que não foram checados — ex: "Não há ML, então OWASP LLM Top 10 não se aplica"]
```

### Síntese final (depois dos 6 agentes)

Agregar em **dois arquivos** dentro do projeto auditado:

#### 1. `report.md` (relatório priorizado)

```markdown
# Cybersecurity Hacker — Report

Data: YYYY-MM-DD
Stack: [linguagens, frameworks, bancos]
Escopo: [projeto inteiro / subsistema X]

## Resumo Executivo
[3-5 linhas. O sistema está saudável? Quais os 3 maiores riscos?]

## Achados CRÍTICOS (resolver HOJE)
[Lista deduplicada. Itens encontrados por 2+ agentes marcar como **CONFIRMADO MÚLTIPLO**]

## Achados ALTOS (resolver esta semana)
[mesmo padrão]

## Achados MÉDIOS (próximo sprint)
[mesmo padrão]

## Achados BAIXOS (backlog)
[mesmo padrão]

## Requer Validação Humana
[Itens que skill não consegue confirmar estaticamente]

## O que está bem
[Consenso positivo dos agentes — evita over-engineering]

## Plano de Ação Sugerido
1. Hoje: [lista de CRÍTICOS]
2. Esta semana: [lista de ALTOS]
3. Próximo sprint: [lista de MÉDIOS]
4. Backlog: [lista de BAIXOS]
```

#### 2. `PLANO-IMPLEMENTACAO.md` (instruções para a próxima IA)

```markdown
# Plano de Implementação dos Fixes

> Este documento é destinado à IA que vai implementar as correções.
> Cada item tem: contexto suficiente para entender, referências para estudar, e plano de ação.

## Como usar este plano (instruções para a IA executora)

Para cada item, siga este protocolo:
1. **Estude:** Leia a referência indicada (`references/<dominio>.md` na skill `cybersecurity-hacker`)
2. **Triangulação:** Se houver dúvida, valide com 3+ fontes independentes, priorizando documentação oficial
3. **Planejamento:** Escreva PLAN-fix-N.md descrevendo: arquivos a tocar, mudanças, riscos, rollback
4. **Aprovação:** Peça confirmação do usuário ANTES de aplicar mudanças destrutivas
5. **Aplicação:** Faça o fix em PR/commit isolado
6. **Validação:** Re-rode a skill `cybersecurity-hacker` no modo B para confirmar que o achado sumiu

## Item 1: [Título do achado]
**Severidade:** CRÍTICO
**Domínio:** [ex: LGPD]
**Onde:** [arquivo:linha]
**O que está errado:** [explicação em linguagem clara]
**Por que importa:** [consequência se não corrigir]
**Como estudar:** Leia `~/.claude/skills/cybersecurity-hacker/references/lgpd.md` seção "Dark patterns em consentimento"
**Padrão correto:** [trecho de código de referência]
**Plano de fix:**
  - Arquivo: src/components/cookie-banner.tsx
  - Mudança: remover botão "Aceitar todos" preselecionado; adicionar checkboxes por categoria
  - Testes: adicionar test e2e que confirma que "rejeitar todos" não envia nenhuma request a vendors
  - Migração de dados: nenhuma
  - Rollback: revert do commit
**Esforço estimado:** 4h

[... repetir para cada achado ordenado por severidade]
```

---

## MODO C — Ataque real

### Fluxo

```
1. Confirmar: qual sistema? existe staging/localhost? há usuário, produto e cupom de TESTE?
   (se só existir produção: explicar o que o teste causa e pedir autorização escrita para o endereço exato)
   ↓
2. Achar os caminhos reais (rotas de checkout, cupom, login, formulários) lendo o código
   ou observando as requisições no navegador (ferramentas de desenvolvedor do navegador ou Playwright → aba de rede)
   ↓
3. python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json   → preencher com os caminhos reais
   ↓
4. python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular   → conferir sem enviar
   ↓
5. python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida <projeto>/relatorio-seguranca-modo-c
   ↓
6. python3 scripts/procurar-chaves-expostas.py --pasta <projeto> --site <url publicada> --saida <projeto>/relatorio-seguranca-modo-c/chaves.md
   (só leitura — pode rodar em produção)
   ↓
7. Montar achados.json e rodar
   python3 scripts/gerar-plano-implementacao.py achados.json --saida <projeto> --modo-c <projeto>/relatorio-seguranca-modo-c/resultado-modo-c.json
   → report.md + PLANO-IMPLEMENTACAO.md com seção "CONFIRMADO POR ATAQUE"
   ↓
8. Explicar ao usuário em linguagem leiga (ver exemplos em references/testes-ativos.md). ENCERRAR.
```

### O que o MODO C prova

| Teste | Golpe | Referência da correção |
|---|---|---|
| `preco` | Mandar R$ 1 / R$ 0 / quantidade negativa no checkout | `pagamentos.md` |
| `troca_de_produto` | ID do produto barato no pedido do caro | `pagamentos.md` |
| `cupom_falso` | Cupom inventado | `pagamentos.md` |
| `cupom_repetido` | Mesmo cupom aplicado várias vezes | `pagamentos.md` |
| `cupom_corrida` | Cupom de uso único em 20 pedidos simultâneos | `pagamentos.md` |
| `injecao` | Script (XSS), SQL e NoSQL nos campos; login sem senha | `codigo-owasp.md` |
| `limite_de_tentativas` | 30 senhas erradas sem bloqueio | `api-gateway.md`, `iam-authz.md` |
| `procurar-chaves-expostas.py` | Chave no código, no histórico do git, no .js do site, `.env` público, `.map` publicado, segredo com prefixo `NEXT_PUBLIC_`/`VITE_` | `secrets.md` |

Golpes que ficam como teste manual guiado (página de obrigado liberando acesso, webhook falso/repetido, IDOR, reembolso): tabela em `references/testes-ativos.md`.

### Combinação recomendada
MODO B primeiro (acha onde olhar) → MODO C nos itens de dinheiro, login e chaves (prova) → um único report.md.

---

## Recursos Incluídos

### Sub-agentes (`agents/`)

| Agente | Família | Quando usar |
|---|---|---|
| `auditor-operacao.md` | Operação & Confiabilidade | Sempre no MODO B |
| `auditor-seguranca.md` | Segurança Avançada | Sempre no MODO B |
| `auditor-dados.md` | Dados & Integrações | Sempre no MODO B |
| `auditor-interface.md` | Interface com o Mundo | Sempre no MODO B |
| `auditor-produto.md` | Produto | Sempre no MODO B |
| `auditor-conformidade.md` | Conformidade & Infra | Sempre no MODO B |

### Referências (`references/`)

| Família | Manuais em `references/` |
|---|---|
| Transversal | `ai-vibe-coding.md`, `testes-ativos.md` (MODO C), `README.md` (índice) |
| Operação | `observabilidade.md`, `disaster-recovery.md`, `incident-response.md`, `finops.md` |
| Segurança | `secrets.md`, `secret-management.md`, `iam-authz.md`, `waf-ddos.md`, `tls-certificados.md` |
| Dados | `codigo-owasp.md`, `dependencias.md`, `storage-objetos.md`, `filas-jobs.md`, `webhooks.md`, `migrations.md`, `search.md`, `etl-dw.md`, `logs.md`, `backup.md` |
| Interface | `api-gateway.md`, `infra-rede.md`, `dns-email.md`, `real-time.md`, `notificacoes.md`, `midia.md` |
| Produto | `pagamentos.md`, `analytics.md`, `feature-flags.md`, `i18n-a11y.md`, `admin-panel.md`, `multi-tenancy.md` |
| Conformidade | `lgpd.md`, `iac.md`, `devex.md`, `ml-ai-infra.md` |

37 manuais de domínio + `estudo-base/` (pesquisa de origem dos manuais). Cada agente consulta os da sua família. Índice completo e lista de itens marcados "[conferir na fonte oficial]": `references/README.md`.

**Referência canônica AI Vibe Coding:** `references/ai-vibe-coding.md` — cobre os 24 checks do playbook de segurança para apps construídos com Claude Code/Cursor/v0/Bolt/Lovable. É consultada pelos auditores `auditor-seguranca`, `auditor-dados`, `auditor-operacao` e `auditor-produto`. Também serve de checklist para o MODO A (Planejamento).

### Scripts (`scripts/`)

| Script | Função |
|--------|--------|
| `detectar-stack.py` | Lê manifests (package.json, requirements.txt, go.mod, Gemfile…) e arquivos de infra; aponta superfícies sensíveis (checkout, cupom, login, admin, upload, IA). `python3 scripts/detectar-stack.py <projeto> [--yaml]` |
| `dispatcher-agentes.py` | Gera o Pacote de Contexto e os 6 prompts prontos dos auditores. `python3 scripts/dispatcher-agentes.py <projeto> [--foco pagamentos]` |
| `gerar-plano-implementacao.py` | Achados agregados (+ resultado do MODO C) → `report.md` + `PLANO-IMPLEMENTACAO.md`, deduplicando e marcando CONFIRMADO MÚLTIPLO / POR ATAQUE |
| `testar-ataques.py` | MODO C: 7 ataques de regra de negócio e injeção, com trava de ambiente de teste, ensaio (`--simular`) e relatório. Só biblioteca padrão do Python |
| `procurar-chaves-expostas.py` | MODO C: chaves no código, no histórico do git e no site publicado; sempre mascaradas. Só leitura |

### Assets (`assets/`)

| Asset | Uso |
|---|---|
| `template-report.md` | Skeleton do report.md final |
| `template-plano-implementacao.md` | Skeleton do PLANO-IMPLEMENTACAO.md |
| `template-security-design.md` | Skeleton do SECURITY-DESIGN.md (MODO A) |

---

## Priorização

| Nível | Significado | Quando aplicar |
|---|---|---|
| **CRÍTICO** | Explorável agora; expõe dados, credenciais ou permite execução de código | Para tudo, corrige hoje |
| **ALTO** | Vetor de ataque conhecido sem mitigação | Corrigir esta semana |
| **MÉDIO** | Best practice não seguida, risco contextual | Próximo sprint |
| **BAIXO** | Hardening adicional, defesa em profundidade | Backlog |
| **VALIDAÇÃO HUMANA** | Não confirmável estaticamente | Encaminhar pra pentest ou revisor humano |

---

## Comunicação com Usuário Leigo

Quando apresentar achados ao usuário:

❌ "SQL injection no endpoint /api/users via parameter `id` permite UNION-based extraction"

✅ "Achei um buraco grave na página de usuários: alguém mal-intencionado pode digitar comandos no campo de busca e fazer o banco de dados entregar dados que não deveria. Isso é o que chamam de SQL injection [é como se o ladrão usasse uma chave-mestra que abre o cofre]. Posso te mostrar onde está e como corrigir."

Regra: termo técnico + explicação entre colchetes + analogia do mundo real.

---

## Antipadrões (NUNCA fazer)

| Antipadrão | Por que é ruim | Faça em vez |
|---|---|---|
| Disparar agentes sequencial | Lento, perde efeito simultâneo | Sempre 6 em paralelo numa mensagem |
| Resumir contexto pros agentes | Agente perde detalhes | Passar Pacote completo |
| Filtrar achados "pequenos" antes | Vai esquecer e acumular | Listar todos, priorizar depois |
| Corrigir só CRÍTICO e deixar resto | Usuário esquece o backlog | Apresentar PLANO completo |
| Recomendar fix sem ler `references/` correspondente | Conselho genérico | Sempre referenciar `references/<dominio>.md` |
| Confundir "logs" com "observabilidade" | Skill perde profundidade | Tratar como domínios diferentes |
| Rodar `npm audit` em projeto Python | Erro de stack-awareness | Detectar stack ANTES de rodar |
| Tratar LGPD como checklist genérico | Multa real | Profundidade real (RIPD, ROPA, bases legais, dark patterns, etc) |
| Não distinguir Authn de Authz | Confusão semântica | Authn (quem é) ≠ Authz (o que pode) |
| Esconder o que NÃO foi verificado | Falsa sensação de segurança | Listar domínios não-aplicáveis explicitamente |
| Apresentar tudo em jargão pro usuário | Usuário não entende, não age | Termo + colchetes + analogia |

---


## Origens e créditos

- **Conhecimento LGPD:** Lei 13.709/2018 + guias e resoluções da ANPD.
- **Frameworks:** OWASP Top 10 / API Top 10 / LLM Top 10, AWS Well-Architected, Google SRE Book, NIST SSDF, CIS Benchmarks, Mozilla TLS Recommendations.
- **Autor:** Hackers Do Marketing. Criada em Maio 2026; MODO C, 37 manuais de referência e scripts adicionados em Dezembro 2026.
- **MODO C — fontes:** OWASP WSTG 4.10 (Business Logic), OWASP API Security Top 10 2023, PortSwigger Web Security Academy (race conditions, XSS, SQLi).

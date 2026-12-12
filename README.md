<a name="english"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-cadeado-explodindo.jpg" alt="Cybersecurity Hacker banner: a hooded figure with glowing red eyes stands in front of a giant padlock exploding into red shards, under the title in massive red metal letters" width="100%"></p>

# Cybersecurity Hacker

**A Claude Code skill that audits your app's security and LGPD compliance, and proves the checkout holes by attacking your test environment.**

[Leia em português (Brasil)](#pt-br)

Your checkout can look fine in the code and still let a buyer pay $1 for a $497 course: the server trusts a price that came from the browser. A single-use coupon works 7 times because 20 orders arrived in the same instant. A secret key deleted from the code is still sitting in the git history. Reading the code only lets you *suspect* this kind of hole. **Mode C** sends the real requests to your test server and shows you which ones get through.

<p align="center"><img src="docs/imagens/ilustracao-golpe-do-preco-en.jpg" alt="Illustration: a monitor in a dark room shows a course checkout with the price $497 crossed out and $1 in its place, under a red VULNERABLE stamp, while a gloved hand rests on the keyboard" width="720"></p>
<p align="center"><em>Illustration of the price-tampering attack. The real test output is right below.</em></p>

```text
$ python3 scripts/testar-ataques.py --ficha ficha-de-teste.json

VULNERAVEL    CRÍTICO  preco
VULNERAVEL    CRÍTICO  troca_de_produto
VULNERAVEL    CRÍTICO  cupom_falso
VULNERAVEL    CRÍTICO  cupom_repetido
VULNERAVEL    CRÍTICO  cupom_reuso
VULNERAVEL    CRÍTICO  cupom_corrida
VULNERAVEL    CRÍTICO  injecao
VULNERAVEL    ALTO     limite_de_tentativas
VULNERAVEL    CRÍTICO  pagina_de_obrigado
VULNERAVEL    CRÍTICO  webhook_falso
VULNERAVEL    CRÍTICO  webhook_repetido
VULNERAVEL    CRÍTICO  idor

Relatório: …/auditorias-de-seguranca/meu-app/modo-c/resultado-modo-c.md
```

*Real run against the training shop that ships with the skill (`testes/loja-de-treino.py`), vulnerable on purpose. Against its hardened twin all 12 tests return `PROTEGIDO`; with the shop switched off they return `NAO_TESTADO` (never "protected"); a production address returns `⛔ BLOQUEADO`.*

## Install

You need [Claude Code](https://claude.com/claude-code), Python 3 (the scripts use only the standard library, so there is nothing to `pip install`) and git.

```bash
git clone https://github.com/Hackerdomarketing/cybersecurity-hacker.git ~/.claude/skills/cybersecurity-hacker
```

To confirm it worked, open a new Claude Code session and type `/cybersecurity-hacker`. The skill appears in the list. You can also check the files directly:

```bash
ls ~/.claude/skills/cybersecurity-hacker/SKILL.md
python3 ~/.claude/skills/cybersecurity-hacker/scripts/testar-ataques.py --modelo | head -3
```

The second command prints the start of a test sheet (`{ "_leia_me": ...`).

> The skill's instructions, manuals and reports are written in Brazilian Portuguese. You can talk to Claude in any language.

## First use

<p align="center"><img src="docs/imagens/ilustracao-tres-modos.jpg" alt="Illustration of the three modes: A, a blueprint with a padlock under a red lamp; B, six analysts reviewing code side by side in a dark war room; C, a checkout page locked in red crosshairs and hit by a laser" width="720"></p>
<p align="center"><em>Illustration: A plans before coding · B reviews the code with 6 auditors · C attacks your test environment.</em></p>

Open Claude Code inside your project folder and ask in plain words:

| You say | Mode | What you get |
|---|---|---|
| *"I'm about to build a checkout with coupons and collect CPF. Plan the security."* | **A — Planning** | `SECURITY-DESIGN.md`: the risks, the decisions to make before writing code, and the LGPD legal basis |
| *"Run a paranoid security review before I deploy."* | **B — Review** | 6 auditors read the code in parallel, an independent checker re-reads every finding to knock out false alarms, and you get `report.md`, sorted by severity, plus `PLANO-IMPLEMENTACAO.md`, a step-by-step plan for whoever does the fixes |
| *"Can someone change the price at checkout? Test it on my staging."* | **C — Real attack** | Proof: which of the 12 attacks got through, with masked evidence, in the audit folder (outside your project) |
| *"Is any API key of mine exposed?"* | **C — Keys** | List of keys found in the code, in the git history and in the published site, always masked (`sk_live_****p7dc`) |

The skill **never fixes anything**. It delivers the diagnosis and the plan, and the fixes happen in a separate session with your approval. One wrong security fix can log every user out or break the payment integration.

## What Mode C proves

| Test | The attack | Fails when… |
|---|---|---|
| `preco` | Sends price 1 / 0.01 / 0 / -1 and quantity -1 / 0 / 0.5 | The server accepts it and the total drops |
| `troca_de_produto` | Sends a cheap product's ID in the order for the expensive one | The expensive product comes out at the cheap price |
| `cupom_falso` | Applies made-up coupons | A discount is applied |
| `cupom_repetido` | Applies the same valid coupon N times to one cart | The total drops again on each repeat |
| `cupom_reuso` | Uses a single-use coupon on orders placed one after another | More orders are accepted than the limit |
| `cupom_corrida` | Fires 20 orders in the same instant with a single-use coupon | More orders are accepted than the limit |
| `injecao` | Script (XSS), SQL (error-based and blind) and NoSQL in fields, URL parameters and headers | The script comes back unescaped in a page, a new database error leaks, or login works without the password |
| `limite_de_tentativas` | 30 wrong passwords in a row, then the same claiming another IP | Nothing blocks, or the block lifts when the attacker sends a fake `X-Forwarded-For` |
| `pagina_de_obrigado` | Opens the thank-you page of an unpaid order with `?status=approved` | Access is granted |
| `webhook_falso` | Sends a forged "payment approved" notice with a made-up signature | The order turns paid |
| `webhook_repetido` | Re-sends a real notice captured in the gateway sandbox | The effect counts twice (access, credit, commission) |
| `idor` | Opens your own record, then another test user's | The other user's data shows up |
| `procurar-chaves-expostas.py` | Reads code, `.env` files sent to git, git history, the site's `.js` files (including the ones loaded later), `.map` files, and forgotten files like `/.env`, `/.git/HEAD`, `backup.sql` | A secret key is reachable |

Before each attack the script sends a **control request** (a normal one). If the server is down, the test login expired or the path is wrong, the result is `NAO_TESTADO`, never `PROTEGIDO`.

Verdicts: `VULNERAVEL` (proven), `SUSPEITO` (accepted something it should refuse; confirm in the dashboard), `PROTEGIDO` (attack tried and blocked), `NAO_TESTADO` (nothing proven), `INCONCLUSIVO`. Exit code 1 when anything is vulnerable, 3 when a test could not run, 0 only when everything ran and held, so it can run in a staging CI.

### Running Mode C yourself

Claude does these steps for you. To run them by hand:

```bash
cd ~/.claude/skills/cybersecurity-hacker

# 1. Generate a test sheet and fill it with your real routes, fields and test coupon
python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json

# 2. Dry run: prints every request without sending anything
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular

# 3. Attack your test environment
export COOKIE_DE_TESTE='session=...'   # the test login stays out of the sheet
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida ~/auditorias-de-seguranca/my-app/modo-c

# 4. Look for exposed keys (read-only, safe on production)
python3 scripts/procurar-chaves-expostas.py --pasta ~/my-app --site https://my-site.com
```

<details>
<summary>Filling in the test sheet: common pitfalls</summary>

- **Price unit:** if your API works in cents (Stripe, Mercado Pago), `preco_real` is `49700`, not `497`.
- **`campo_total_resposta`** is the path to the total in the JSON response (`pedido.total`, `data.amount`). Without it, the price and coupon tests can only reach `SUSPEITO`.
- **Race test:** put `{{N}}` in the body (`"pedido_ref": "corrida-{{N}}"`) so each of the 20 requests is a new order.
- **`webhook_repetido`** needs a real notice copied from the gateway sandbox (exact body and signature header) and a `verificacao` address that shows the effect.
- **`idor`** needs two test users: yours and another one, with the other user's e-mail as `marca_de_outro`.
- **Hosted checkouts** (Hotmart, Kiwify, Stripe Checkout): the price lives on the platform. Test your route that *creates* the checkout session and the webhook that *grants access*.
- **Login with CSRF token:** include a real session's cookie/header in `cabecalhos`.

Full protocol: [`references/testes-ativos.md`](references/testes-ativos.md).
</details>

## Safety rules built in

- **Test environments only.** Without confirmation the script only attacks your own computer and your internal network. A published test environment needs you to confirm in the conversation that this exact address is *your* test environment (`--confirmo-teste <host>`): a name with "staging" proves nothing. It also refuses paths pointing to another site and does not follow redirects to another site.
- **Production needs written permission.** Claude only passes `--autorizo-producao <exact-host>` after you authorize that address in the conversation and after it has explained in plain words what the test will cause: test orders, spent coupons and blocked test users.
- **Only your own system.** It never attacks third-party sites or the payment platforms themselves, only your integration with them.
- **Secrets are always masked**, in the terminal and in the reports.
- **The scripts send nothing anywhere else.** Modes A and B read local files; Mode C talks only to your test server and reads only the public files of your published site. Honest note: the code the agents read goes through the AI model provider of your Claude Code session, as in any conversation.

## What's inside

```text
cybersecurity-hacker/
├── SKILL.md                      # The three modes, when each one activates, the workflow
├── auditores/                    # The 6 Mode B auditors
│   ├── auditor-operacao.md       #   observability, disaster recovery, incident response, cloud cost
│   ├── auditor-seguranca.md      #   secrets, permissions (RBAC/IDOR), WAF, TLS
│   ├── auditor-dados.md          #   OWASP code, dependencies, webhooks, queues, migrations, backups
│   ├── auditor-interface.md      #   API gateway, rate limit, DNS/e-mail, uploads, real-time
│   ├── auditor-produto.md        #   payments, coupons, analytics, admin panel, multi-tenancy
│   ├── auditor-conformidade.md   #   LGPD, infrastructure as code, CI/CD, containers, AI/LLM security
│   ├── verificador-de-achados.md #   independent second check of every finding
│   └── regras-comuns-dos-auditores.md # shared rules and the JSON answer format
├── references/                   # 38 domain manuals: what to look for, severity, correct pattern
│   ├── README.md                 #   index by family
│   ├── pagamentos.md             #   price tampering, coupons, race condition, Brazilian platforms
│   ├── lgpd.md                   #   legal bases, data-subject rights, cookies, ANPD, infoproduct checklist
│   ├── secrets.md                #   key patterns and where they leak
│   ├── testes-ativos.md          #   Mode C protocol
│   └── estudo-base/              #   original research the manuals were built from
├── scripts/
│   ├── testar-ataques.py         # Mode C: the 12 attacks, with control request and test-environment lock
│   ├── procurar-chaves-expostas.py  # Mode C: exposed keys in code, git history and site
│   ├── detectar-stack.py         # Detects languages, frameworks, vendors and sensitive areas
│   ├── dispatcher-agentes.py     # Builds the context package and the 6 auditor prompts
│   ├── juntar-respostas-dos-auditores.py # Validates answers, merges duplicates, runs the second check
│   ├── comum_achados.py          # Shared rules (severity, reading agent JSON, "same defect")
│   └── gerar-plano-implementacao.py # Findings + Mode C result → report.md + plan
├── testes/                       # Training shop with every attack planted + automatic tests
├── assets/                       # Templates for the report, the plan and SECURITY-DESIGN.md
└── docs/imagens/                 # Images used by this README
```

## What it generates

| Where | What |
|---|---|
| Your project | `SECURITY-DESIGN.md` (Mode A) |
| `~/auditorias-de-seguranca/<project>/<date>/` | `report.md` and `PLANO-IMPLEMENTACAO.md` (Mode B, plus "CONFIRMADO POR ATAQUE" when Mode C ran), the context package, the auditor prompts and answers, the second check, and `modo-c/` with the attack results and `chaves.md` |

The audit folder stays **outside your project** on purpose: it lists open holes and must not end up in a repository. Nothing is ever written in the skill folder.

## Limits

- **Not a full penetration test.** Mode C covers the most common checkout, coupon, injection and brute-force attacks. Social engineering, broad fuzzing and exploit chains still need a human pentester.
- **Stored XSS** (a comment that shows up for other users) is not proven by the automatic test. The manual step is in `references/testes-ativos.md`.
- **Some manual items are marked "[conferir na fonte oficial]"**: ANPD resolution numbers and deadlines, and the exact webhook signature format of some platforms. The list is in `references/README.md`.
- **LGPD guidance is technical, not legal advice.**
- **Mode B** dispatches 6 parallel subagents plus the checkers of the second check, a Claude Code feature.
- **Still manual in Mode C:** stored XSS, a refund that does not revoke access, and hosted checkouts (steps in `references/testes-ativos.md`).

## Author

**Hackers Do Marketing**

---

<a name="pt-br"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-cadeado-explodindo.jpg" alt="Banner do Cybersecurity Hacker: uma figura de capuz com olhos vermelhos brilhando, diante de um cadeado gigante explodindo em estilhaços vermelhos, sob o título em letras enormes de metal vermelho" width="100%"></p>

# Cybersecurity Hacker

**Skill para Claude Code que audita a segurança e a LGPD do seu sistema e prova os buracos do checkout atacando o seu ambiente de teste.**

[Read in English](#english)

O código do seu checkout pode parecer certo e ainda deixar alguém pagar R$ 1 num curso de R$ 497, porque o servidor confia no preço que veio do navegador. O cupom de uso único funciona 7 vezes porque 20 pedidos chegaram no mesmo instante. A chave secreta apagada do código continua guardada no histórico do git. Lendo o código, dá só para *suspeitar* desses buracos. O **Modo C** manda as requisições de verdade para o seu servidor de teste e mostra quais passam.

<p align="center"><img src="docs/imagens/ilustracao-golpe-do-preco.jpg" alt="Ilustração: um monitor numa sala escura mostra o preço R$ 497 riscado e R$ 1 no lugar, sob um carimbo vermelho VULNERÁVEL, enquanto uma mão de luva repousa no teclado" width="720"></p>
<p align="center"><em>Ilustração do golpe do preço. A saída real do teste está logo abaixo.</em></p>

```text
$ python3 scripts/testar-ataques.py --ficha ficha-de-teste.json

VULNERAVEL    CRÍTICO  preco
VULNERAVEL    CRÍTICO  troca_de_produto
VULNERAVEL    CRÍTICO  cupom_falso
VULNERAVEL    CRÍTICO  cupom_repetido
VULNERAVEL    CRÍTICO  cupom_reuso
VULNERAVEL    CRÍTICO  cupom_corrida
VULNERAVEL    CRÍTICO  injecao
VULNERAVEL    ALTO     limite_de_tentativas
VULNERAVEL    CRÍTICO  pagina_de_obrigado
VULNERAVEL    CRÍTICO  webhook_falso
VULNERAVEL    CRÍTICO  webhook_repetido
VULNERAVEL    CRÍTICO  idor

Relatório: …/auditorias-de-seguranca/meu-app/modo-c/resultado-modo-c.md
```

*Execução real contra a loja de treino que vem com a skill (`testes/loja-de-treino.py`), vulnerável de propósito. Contra o gêmeo consertado, os 12 testes dão `PROTEGIDO`; com a loja desligada dão `NAO_TESTADO` (nunca "protegido"); e um endereço de produção dá `⛔ BLOQUEADO`.*

## Instalação

Você precisa do [Claude Code](https://claude.com/claude-code), do Python 3 (os scripts usam só a biblioteca padrão, então não há nada para instalar com `pip`) e do git.

```bash
git clone https://github.com/Hackerdomarketing/cybersecurity-hacker.git ~/.claude/skills/cybersecurity-hacker
```

Para confirmar que deu certo, abra uma sessão nova do Claude Code e digite `/cybersecurity-hacker`. A skill aparece na lista. Também dá para conferir os arquivos direto:

```bash
ls ~/.claude/skills/cybersecurity-hacker/SKILL.md
python3 ~/.claude/skills/cybersecurity-hacker/scripts/testar-ataques.py --modelo | head -3
```

O segundo comando mostra o começo de uma ficha de teste (`{ "_leia_me": ...`).

## Primeiro uso

<p align="center"><img src="docs/imagens/ilustracao-tres-modos.jpg" alt="Ilustração dos três modos: A, uma planta com cadeado sob uma luminária vermelha; B, seis analistas revisando código lado a lado numa sala de comando escura; C, uma página de checkout na mira vermelha, atingida por um laser" width="720"></p>
<p align="center"><em>Ilustração: A planeja antes de programar · B revisa o código com 6 auditores · C ataca o seu ambiente de teste.</em></p>

Abra o Claude Code dentro da pasta do seu projeto e peça com palavras comuns:

| Você diz | Modo | O que recebe |
|---|---|---|
| *"Vou criar um checkout com cupom e coletar CPF. Planeja a segurança."* | **A — Planejamento** | `SECURITY-DESIGN.md`: os riscos, as decisões para tomar antes de programar e a base legal da LGPD |
| *"Faz uma revisão paranóica de segurança antes de eu subir pra produção."* | **B — Revisão** | 6 auditores leem o código em paralelo, um verificador independente relê cada achado para derrubar alarme falso, e você recebe o `report.md`, em ordem de gravidade, e o `PLANO-IMPLEMENTACAO.md`, um passo a passo para quem for corrigir |
| *"Dá pra mudar o preço no checkout? Testa no meu staging."* | **C — Ataque real** | A prova: quais dos 12 ataques passaram, com a evidência mascarada, na pasta da auditoria (fora do seu projeto) |
| *"Tem alguma chave de API minha exposta?"* | **C — Chaves** | Lista das chaves achadas no código, no histórico do git e no site publicado, sempre mascaradas (`sk_live_****p7dc`) |

A skill **nunca corrige nada**. Ela entrega o diagnóstico e o plano, e a correção acontece numa sessão separada, com a sua aprovação. Uma correção de segurança malfeita pode deslogar todos os clientes ou quebrar a integração de pagamento.

## O que o Modo C prova

| Teste | O ataque | Falha quando… |
|---|---|---|
| `preco` | Manda preço 1 / 0,01 / 0 / -1 e quantidade -1 / 0 / 0,5 | O servidor aceita e o total cai |
| `troca_de_produto` | Manda o ID do produto barato no pedido do caro | O produto caro sai pelo preço do barato |
| `cupom_falso` | Aplica cupons inventados | O desconto entra |
| `cupom_repetido` | Aplica N vezes o mesmo cupom válido no carrinho | O total cai de novo a cada repetição |
| `cupom_reuso` | Usa um cupom de uso único em pedidos feitos um depois do outro | Passam mais pedidos que o limite |
| `cupom_corrida` | Dispara 20 pedidos no mesmo instante com um cupom de uso único | Passam mais pedidos que o limite |
| `injecao` | Script (XSS), SQL (com erro e cego) e NoSQL em campos, parâmetros do endereço e cabeçalhos | O script volta sem ser neutralizado numa página, um erro novo do banco vaza ou o login entra sem a senha |
| `limite_de_tentativas` | 30 senhas erradas seguidas e, se bloquear, de novo dizendo ser outro IP | Nada bloqueia, ou o bloqueio cai quando o atacante manda um `X-Forwarded-For` falso |
| `pagina_de_obrigado` | Abre a página de obrigado de um pedido não pago com `?status=approved` | O acesso é liberado |
| `webhook_falso` | Manda um aviso de "pagamento aprovado" forjado, com assinatura inventada | O pedido vira pago |
| `webhook_repetido` | Reenvia um aviso real capturado no sandbox do gateway | O efeito soma de novo (acesso, crédito, comissão) |
| `idor` | Abre o seu próprio registro e depois o de outro usuário de teste | Aparece o dado do outro usuário |
| `procurar-chaves-expostas.py` | Lê código, `.env` enviado ao git, histórico do git, os `.js` do site (inclusive os carregados depois), os `.map` e arquivos esquecidos como `/.env`, `/.git/HEAD` e `backup.sql` | Uma chave secreta está acessível |

Antes de cada ataque o script manda um **pedido de controle** (normal). Se o servidor está fora do ar, o login de teste venceu ou o caminho está errado, o resultado é `NAO_TESTADO`, nunca `PROTEGIDO`.

Resultados: `VULNERAVEL` (provado), `SUSPEITO` (aceitou algo que devia recusar; confirmar no painel), `PROTEGIDO` (o ataque foi tentado e barrado), `NAO_TESTADO` (nada foi provado), `INCONCLUSIVO`. O script termina com código 1 quando algo está vulnerável, 3 quando algum teste não pôde rodar e 0 só quando tudo rodou e aguentou, então dá para rodar na integração contínua do staging.

### Rodando o Modo C você mesmo

O Claude faz estes passos por você. Para rodar à mão:

```bash
cd ~/.claude/skills/cybersecurity-hacker

# 1. Gera a ficha de teste e preencha com as suas rotas, campos e cupom de teste reais
python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json

# 2. Ensaio: mostra cada requisição sem enviar nada
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular

# 3. Ataca o seu ambiente de teste
export COOKIE_DE_TESTE='sessao=...'   # o login de teste não fica escrito na ficha
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida ~/auditorias-de-seguranca/meu-app/modo-c

# 4. Procura chaves expostas (só leitura, seguro em produção)
python3 scripts/procurar-chaves-expostas.py --pasta ~/meu-app --site https://meu-site.com.br
```

<details>
<summary>Preenchendo a ficha de teste: armadilhas comuns</summary>

- **Unidade do preço:** se a sua API trabalha em centavos (Stripe, Mercado Pago), `preco_real` é `49700`, não `497`.
- **`campo_total_resposta`** é o caminho do total na resposta JSON (`pedido.total`, `data.amount`). Sem ele, os testes de preço e cupom só chegam a `SUSPEITO`.
- **Teste de corrida:** coloque `{{N}}` no corpo (`"pedido_ref": "corrida-{{N}}"`) para cada um dos 20 envios ser um pedido novo.
- **`webhook_repetido`** precisa de um aviso real copiado do sandbox do gateway (corpo exato e cabeçalho de assinatura) e de um endereço de `verificacao` que mostre o efeito.
- **`idor`** precisa de dois usuários de teste: o seu e outro, com o e-mail do outro como `marca_de_outro`.
- **Checkout hospedado** (Hotmart, Kiwify, Stripe Checkout): o preço fica na plataforma. Teste a sua rota que *cria* a sessão de checkout e o webhook que *libera o acesso*.
- **Login com token CSRF:** inclua o cookie ou cabeçalho de uma sessão real em `cabecalhos`.

Protocolo completo: [`references/testes-ativos.md`](references/testes-ativos.md).
</details>

## Travas de segurança

- **Só ambiente de teste.** Sem confirmação, o script só ataca o seu próprio computador e a sua rede interna. Um ambiente de teste publicado exige que você confirme na conversa que aquele endereço exato é o *seu* teste (`--confirmo-teste <endereço>`): um nome com "staging" não prova nada. Ele também recusa caminho que aponte para outro site e não segue redirecionamento para outro site.
- **Produção só com autorização escrita.** O Claude só passa `--autorizo-producao <endereço-exato>` depois que você autoriza aquele endereço na conversa, e depois de explicar em palavras simples o que o teste vai causar: pedidos de teste, cupons gastos e usuários de teste bloqueados.
- **Só o seu sistema.** Nunca ataca site de terceiros nem as próprias plataformas de pagamento, apenas a sua integração com elas.
- **Segredos sempre mascarados**, no terminal e nos relatórios.
- **Os scripts não mandam nada para fora.** Os Modos A e B leem arquivos locais; o Modo C conversa só com o seu servidor de teste e lê só os arquivos públicos do seu site publicado. Aviso honesto: o código que os auditores leem passa pelo provedor do modelo de IA da sua sessão do Claude Code, como em qualquer conversa.

## O que vem na skill

```text
cybersecurity-hacker/
├── SKILL.md                      # Os três modos, quando cada um ativa, o fluxo
├── auditores/                    # Os 6 auditores do Modo B
│   ├── auditor-operacao.md       #   observabilidade, recuperação de desastre, incidentes, custo de nuvem
│   ├── auditor-seguranca.md      #   segredos, permissões (RBAC/IDOR), WAF, TLS
│   ├── auditor-dados.md          #   código (OWASP), dependências, webhooks, filas, migrations, backups
│   ├── auditor-interface.md      #   API gateway, limite de requisições, DNS/e-mail, uploads, tempo real
│   ├── auditor-produto.md        #   pagamentos, cupons, analytics, painel admin, multi-tenancy
│   ├── auditor-conformidade.md   #   LGPD, infraestrutura como código, CI/CD, contêineres, segurança de IA/LLM
│   ├── verificador-de-achados.md #   segunda conferência independente de cada achado
│   └── regras-comuns-dos-auditores.md # regras comuns e formato JSON da resposta
├── references/                   # 38 manuais por domínio: o que procurar, gravidade, padrão correto
│   ├── README.md                 #   índice por família
│   ├── pagamentos.md             #   preço adulterado, cupons, corrida, plataformas brasileiras
│   ├── lgpd.md                   #   bases legais, direitos do titular, cookies, ANPD, checklist do infoprodutor
│   ├── secrets.md                #   padrões de chave e onde elas vazam
│   ├── testes-ativos.md          #   protocolo do Modo C
│   └── estudo-base/              #   pesquisa de origem dos manuais
├── scripts/
│   ├── testar-ataques.py         # Modo C: os 12 ataques, com pedido de controle e trava de ambiente de teste
│   ├── procurar-chaves-expostas.py  # Modo C: chaves expostas no código, no histórico do git e no site
│   ├── detectar-stack.py         # Detecta linguagens, frameworks, fornecedores e áreas sensíveis
│   ├── dispatcher-agentes.py     # Monta o pacote de contexto e os prompts dos 6 auditores
│   ├── juntar-respostas-dos-auditores.py # Valida as respostas, funde duplicados, faz a segunda conferência
│   ├── comum_achados.py          # Regras compartilhadas (gravidade, leitura do JSON, "mesmo defeito")
│   └── gerar-plano-implementacao.py # Achados + resultado do Modo C → report.md + plano
├── testes/                       # Loja de treino com cada golpe plantado + testes automáticos
├── assets/                       # Modelos do relatório, do plano e do SECURITY-DESIGN.md
└── docs/imagens/                 # Imagens usadas por este README
```

## O que ela gera

| Onde | O quê |
|---|---|
| Seu projeto | `SECURITY-DESIGN.md` (Modo A) |
| `~/auditorias-de-seguranca/<projeto>/<data>/` | `report.md` e `PLANO-IMPLEMENTACAO.md` (Modo B, com "CONFIRMADO POR ATAQUE" quando o Modo C rodou), o pacote de contexto, os prompts e respostas dos auditores, a segunda conferência e `modo-c/` com o resultado dos ataques e o `chaves.md` |

A pasta da auditoria fica **fora do seu projeto** de propósito: ela lista falhas abertas e não pode acabar num repositório. Nada é gravado na pasta da skill.

## Limites

- **Não é um teste de invasão completo.** O Modo C cobre os ataques mais comuns de checkout, cupom, injeção e força bruta. Engenharia social, fuzzing amplo e cadeias de exploit continuam precisando de um pentester humano.
- **XSS armazenado** (um comentário que aparece para outros usuários) não é provado pelo teste automático. O passo manual está em `references/testes-ativos.md`.
- **Alguns itens dos manuais estão marcados "[conferir na fonte oficial]"**: números e prazos de resoluções da ANPD e o formato exato da assinatura de webhook de algumas plataformas. A lista está em `references/README.md`.
- **A orientação de LGPD é técnica e não substitui um advogado.**
- **O Modo B** dispara 6 subagentes em paralelo e os verificadores da segunda conferência, um recurso do Claude Code.
- **Ainda manual no Modo C:** XSS armazenado, reembolso que não revoga o acesso e checkout hospedado (passos em `references/testes-ativos.md`).

## Autor

**Hackers Do Marketing**

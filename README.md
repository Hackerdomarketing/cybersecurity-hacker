<a name="english"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-figura-de-frente.jpg" alt="Cybersecurity Hacker banner: the title in red neon on the left and, on the right, a hooded figure with glowing red eyes facing the camera in a dark room full of red monitors showing code and a checkout page" width="100%"></p>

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
VULNERAVEL    CRÍTICO  cupom_corrida
VULNERAVEL    CRÍTICO  injecao
VULNERAVEL    ALTO     limite_de_tentativas

Relatório: …/relatorio-seguranca-modo-c/resultado-modo-c.md
```

*This is a real run against a deliberately vulnerable local test server built for this check. The same run against a hardened version returned `PROTEGIDO` on all 7 tests, and pointing it at a production address returned `⛔ BLOQUEADO`.*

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
| *"Run a paranoid security review before I deploy."* | **B — Review** | 6 auditors read the code in parallel and write `report.md`, sorted by severity, plus `PLANO-IMPLEMENTACAO.md`, a step-by-step plan for whoever does the fixes |
| *"Can someone change the price at checkout? Test it on my staging."* | **C — Real attack** | Proof: which of the 7 attacks got through, with masked evidence, in `relatorio-seguranca-modo-c/` |
| *"Is any API key of mine exposed?"* | **C — Keys** | List of keys found in the code, in the git history and in the published site, always masked (`sk_live_****p7dc`) |

The skill **never fixes anything**. It delivers the diagnosis and the plan, and the fixes happen in a separate session with your approval. One wrong security fix can log every user out or break the payment integration.

## What Mode C proves

| Test | The attack | Fails when… |
|---|---|---|
| `preco` | Sends price 1 / 0.01 / 0 / -1 and quantity -1 / 0 / 0.5 | The server accepts it and the total drops |
| `troca_de_produto` | Sends a cheap product's ID in the order for the expensive one | The expensive product comes out at the cheap price |
| `cupom_falso` | Applies made-up coupons | A discount is applied |
| `cupom_repetido` | Applies the same valid coupon N times | The total drops again on each repeat |
| `cupom_corrida` | Fires 20 orders in the same instant with a single-use coupon | More orders are accepted than the limit |
| `injecao` | Script (XSS), SQL and NoSQL in every form field | The script comes back unescaped, a database error leaks, or login works without the password |
| `limite_de_tentativas` | 30 wrong passwords in a row | Nothing blocks |
| `procurar-chaves-expostas.py` | Reads code, `.env`, git history, the site's `.js` files and `.map` files, and tries `/.env` | A secret key is reachable |

Verdicts: `VULNERAVEL` (proven), `SUSPEITO` (accepted something it should refuse; confirm in the dashboard), `PROTEGIDO`, `INCONCLUSIVO`. The script exits with code 1 when anything is vulnerable, so it can run in a staging CI.

### Running Mode C yourself

Claude does these steps for you. To run them by hand:

```bash
cd ~/.claude/skills/cybersecurity-hacker

# 1. Generate a test sheet and fill it with your real routes, fields and test coupon
python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json

# 2. Dry run: prints every request without sending anything
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular

# 3. Attack your test environment
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida ~/my-app/relatorio-seguranca-modo-c

# 4. Look for exposed keys (read-only, safe on production)
python3 scripts/procurar-chaves-expostas.py --pasta ~/my-app --site https://my-site.com
```

<details>
<summary>Filling in the test sheet: common pitfalls</summary>

- **Price unit:** if your API works in cents (Stripe, Mercado Pago), `preco_real` is `49700`, not `497`.
- **`campo_total_resposta`** is the path to the total in the JSON response (`pedido.total`, `data.amount`). Without it, the price and coupon tests can only reach `SUSPEITO`.
- **Race test:** put `{{N}}` in the body (`"pedido_ref": "corrida-{{N}}"`) so each of the 20 requests is a new order.
- **Hosted checkouts** (Hotmart, Kiwify, Stripe Checkout): the price lives on the platform. Test your route that *creates* the checkout session and the webhook that *grants access*.
- **Login with CSRF token:** include a real session's cookie/header in `cabecalhos`.

Full protocol: [`references/testes-ativos.md`](references/testes-ativos.md).
</details>

## Safety rules built in

- **Test environments only.** The script refuses any address that does not look like a test one (`localhost`, internal IP, or a name containing `staging`, `homolog`, `dev`, `test`, `preview`, `sandbox`, `qa`).
- **Production needs written permission.** Claude only passes `--autorizo-producao <exact-host>` after you authorize that address in the conversation and after it has explained in plain words what the test will cause: test orders, spent coupons and blocked test users.
- **Only your own system.** It never attacks third-party sites or the payment platforms themselves, only your integration with them.
- **Secrets are always masked**, in the terminal and in the reports.
- **Nothing leaves your machine** in Modes A and B: the agents read local files. Mode C talks only to your test server and reads only the public files of your published site.

## What's inside

```text
cybersecurity-hacker/
├── SKILL.md                      # The three modes, when each one activates, the workflow
├── agents/                       # The 6 Mode B auditors
│   ├── auditor-operacao.md       #   observability, disaster recovery, incident response, cloud cost
│   ├── auditor-seguranca.md      #   secrets, permissions (RBAC/IDOR), WAF, TLS
│   ├── auditor-dados.md          #   OWASP code, dependencies, webhooks, queues, migrations, backups
│   ├── auditor-interface.md      #   API gateway, rate limit, DNS/e-mail, uploads, real-time
│   ├── auditor-produto.md        #   payments, coupons, analytics, admin panel, multi-tenancy
│   └── auditor-conformidade.md   #   LGPD, infrastructure as code, CI/CD, AI/LLM security
├── references/                   # 37 domain manuals: what to look for, severity, correct pattern
│   ├── README.md                 #   index by family
│   ├── pagamentos.md             #   price tampering, coupons, race condition, Brazilian platforms
│   ├── lgpd.md                   #   legal bases, data-subject rights, cookies, ANPD, infoproduct checklist
│   ├── secrets.md                #   key patterns and where they leak
│   ├── testes-ativos.md          #   Mode C protocol
│   └── estudo-base/              #   original research the manuals were built from
├── scripts/
│   ├── testar-ataques.py         # Mode C: the 7 attacks, with the test-environment lock
│   ├── procurar-chaves-expostas.py  # Mode C: exposed keys in code, git history and site
│   ├── detectar-stack.py         # Detects languages, frameworks, vendors and sensitive areas
│   ├── dispatcher-agentes.py     # Builds the context package and the 6 auditor prompts
│   └── gerar-plano-implementacao.py # Findings + Mode C result → report.md + plan
├── assets/                       # Templates for the report, the plan and SECURITY-DESIGN.md
└── docs/imagens/                 # Images used by this README
```

## What it generates in your project

| File | Created by |
|---|---|
| `SECURITY-DESIGN.md` | Mode A |
| `report.md` and `PLANO-IMPLEMENTACAO.md` | Mode B (and Mode C, with a "CONFIRMADO POR ATAQUE" section) |
| `.auditoria-seguranca/` | `dispatcher-agentes.py`: context package and auditor prompts |
| `relatorio-seguranca-modo-c/resultado-modo-c.md` and `.json` | `testar-ataques.py` |
| `relatorio-seguranca-modo-c/chaves.md` | `procurar-chaves-expostas.py` with `--saida` |

These files are written in *your* project folder, never in the skill folder.

## Limits

- **Not a full penetration test.** Mode C covers the most common checkout, coupon, injection and brute-force attacks. Social engineering, broad fuzzing and exploit chains still need a human pentester.
- **Stored XSS** (a comment that shows up for other users) is not proven by the automatic test. The manual step is in `references/testes-ativos.md`.
- **Some manual items are marked "[conferir na fonte oficial]"**: ANPD resolution numbers and deadlines, and the exact webhook signature format of some platforms. The list is in `references/README.md`.
- **LGPD guidance is technical, not legal advice.**
- **Mode B** dispatches 6 parallel subagents, a Claude Code feature.

## Author

**Hackers Do Marketing**

---

<a name="pt-br"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-figura-de-frente.jpg" alt="Banner do Cybersecurity Hacker: o título em neon vermelho à esquerda e, à direita, uma figura de capuz com olhos vermelhos brilhando, de frente, numa sala escura cheia de monitores vermelhos com código e uma página de checkout" width="100%"></p>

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
VULNERAVEL    CRÍTICO  cupom_corrida
VULNERAVEL    CRÍTICO  injecao
VULNERAVEL    ALTO     limite_de_tentativas

Relatório: …/relatorio-seguranca-modo-c/resultado-modo-c.md
```

*Execução real contra um servidor de teste local, feito vulnerável de propósito para esta verificação. A mesma execução contra uma versão protegida deu `PROTEGIDO` nos 7 testes, e apontar para um endereço de produção deu `⛔ BLOQUEADO`.*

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
| *"Faz uma revisão paranóica de segurança antes de eu subir pra produção."* | **B — Revisão** | 6 auditores leem o código em paralelo e geram o `report.md`, em ordem de gravidade, e o `PLANO-IMPLEMENTACAO.md`, um passo a passo para quem for corrigir |
| *"Dá pra mudar o preço no checkout? Testa no meu staging."* | **C — Ataque real** | A prova: quais dos 7 ataques passaram, com a evidência mascarada, em `relatorio-seguranca-modo-c/` |
| *"Tem alguma chave de API minha exposta?"* | **C — Chaves** | Lista das chaves achadas no código, no histórico do git e no site publicado, sempre mascaradas (`sk_live_****p7dc`) |

A skill **nunca corrige nada**. Ela entrega o diagnóstico e o plano, e a correção acontece numa sessão separada, com a sua aprovação. Uma correção de segurança malfeita pode deslogar todos os clientes ou quebrar a integração de pagamento.

## O que o Modo C prova

| Teste | O ataque | Falha quando… |
|---|---|---|
| `preco` | Manda preço 1 / 0,01 / 0 / -1 e quantidade -1 / 0 / 0,5 | O servidor aceita e o total cai |
| `troca_de_produto` | Manda o ID do produto barato no pedido do caro | O produto caro sai pelo preço do barato |
| `cupom_falso` | Aplica cupons inventados | O desconto entra |
| `cupom_repetido` | Aplica N vezes o mesmo cupom válido | O total cai de novo a cada repetição |
| `cupom_corrida` | Dispara 20 pedidos no mesmo instante com um cupom de uso único | Passam mais pedidos que o limite |
| `injecao` | Script (XSS), SQL e NoSQL em cada campo do formulário | O script volta sem ser neutralizado, um erro do banco vaza ou o login entra sem a senha |
| `limite_de_tentativas` | 30 senhas erradas seguidas | Nada bloqueia |
| `procurar-chaves-expostas.py` | Lê código, `.env`, histórico do git, os `.js` e os `.map` do site, e tenta abrir `/.env` | Uma chave secreta está acessível |

Resultados: `VULNERAVEL` (provado), `SUSPEITO` (aceitou algo que devia recusar; confirmar no painel), `PROTEGIDO`, `INCONCLUSIVO`. O script termina com código 1 quando algo está vulnerável, então dá para rodar na integração contínua do staging.

### Rodando o Modo C você mesmo

O Claude faz estes passos por você. Para rodar à mão:

```bash
cd ~/.claude/skills/cybersecurity-hacker

# 1. Gera a ficha de teste e preencha com as suas rotas, campos e cupom de teste reais
python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json

# 2. Ensaio: mostra cada requisição sem enviar nada
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular

# 3. Ataca o seu ambiente de teste
python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida ~/meu-app/relatorio-seguranca-modo-c

# 4. Procura chaves expostas (só leitura, seguro em produção)
python3 scripts/procurar-chaves-expostas.py --pasta ~/meu-app --site https://meu-site.com.br
```

<details>
<summary>Preenchendo a ficha de teste: armadilhas comuns</summary>

- **Unidade do preço:** se a sua API trabalha em centavos (Stripe, Mercado Pago), `preco_real` é `49700`, não `497`.
- **`campo_total_resposta`** é o caminho do total na resposta JSON (`pedido.total`, `data.amount`). Sem ele, os testes de preço e cupom só chegam a `SUSPEITO`.
- **Teste de corrida:** coloque `{{N}}` no corpo (`"pedido_ref": "corrida-{{N}}"`) para cada um dos 20 envios ser um pedido novo.
- **Checkout hospedado** (Hotmart, Kiwify, Stripe Checkout): o preço fica na plataforma. Teste a sua rota que *cria* a sessão de checkout e o webhook que *libera o acesso*.
- **Login com token CSRF:** inclua o cookie ou cabeçalho de uma sessão real em `cabecalhos`.

Protocolo completo: [`references/testes-ativos.md`](references/testes-ativos.md).
</details>

## Travas de segurança

- **Só ambiente de teste.** O script recusa qualquer endereço que não pareça de teste (`localhost`, IP interno, ou nome com `staging`, `homolog`, `dev`, `test`, `preview`, `sandbox`, `qa`).
- **Produção só com autorização escrita.** O Claude só passa `--autorizo-producao <endereço-exato>` depois que você autoriza aquele endereço na conversa, e depois de explicar em palavras simples o que o teste vai causar: pedidos de teste, cupons gastos e usuários de teste bloqueados.
- **Só o seu sistema.** Nunca ataca site de terceiros nem as próprias plataformas de pagamento, apenas a sua integração com elas.
- **Segredos sempre mascarados**, no terminal e nos relatórios.
- **Nada sai do seu computador** nos Modos A e B: os auditores leem arquivos locais. O Modo C conversa só com o seu servidor de teste e lê só os arquivos públicos do seu site publicado.

## O que vem na skill

```text
cybersecurity-hacker/
├── SKILL.md                      # Os três modos, quando cada um ativa, o fluxo
├── agents/                       # Os 6 auditores do Modo B
│   ├── auditor-operacao.md       #   observabilidade, recuperação de desastre, incidentes, custo de nuvem
│   ├── auditor-seguranca.md      #   segredos, permissões (RBAC/IDOR), WAF, TLS
│   ├── auditor-dados.md          #   código (OWASP), dependências, webhooks, filas, migrations, backups
│   ├── auditor-interface.md      #   API gateway, limite de requisições, DNS/e-mail, uploads, tempo real
│   ├── auditor-produto.md        #   pagamentos, cupons, analytics, painel admin, multi-tenancy
│   └── auditor-conformidade.md   #   LGPD, infraestrutura como código, CI/CD, segurança de IA/LLM
├── references/                   # 37 manuais por domínio: o que procurar, gravidade, padrão correto
│   ├── README.md                 #   índice por família
│   ├── pagamentos.md             #   preço adulterado, cupons, corrida, plataformas brasileiras
│   ├── lgpd.md                   #   bases legais, direitos do titular, cookies, ANPD, checklist do infoprodutor
│   ├── secrets.md                #   padrões de chave e onde elas vazam
│   ├── testes-ativos.md          #   protocolo do Modo C
│   └── estudo-base/              #   pesquisa de origem dos manuais
├── scripts/
│   ├── testar-ataques.py         # Modo C: os 7 ataques, com a trava de ambiente de teste
│   ├── procurar-chaves-expostas.py  # Modo C: chaves expostas no código, no histórico do git e no site
│   ├── detectar-stack.py         # Detecta linguagens, frameworks, fornecedores e áreas sensíveis
│   ├── dispatcher-agentes.py     # Monta o pacote de contexto e os prompts dos 6 auditores
│   └── gerar-plano-implementacao.py # Achados + resultado do Modo C → report.md + plano
├── assets/                       # Modelos do relatório, do plano e do SECURITY-DESIGN.md
└── docs/imagens/                 # Imagens usadas por este README
```

## O que ela gera no seu projeto

| Arquivo | Gerado por |
|---|---|
| `SECURITY-DESIGN.md` | Modo A |
| `report.md` e `PLANO-IMPLEMENTACAO.md` | Modo B (e Modo C, com a seção "CONFIRMADO POR ATAQUE") |
| `.auditoria-seguranca/` | `dispatcher-agentes.py`: pacote de contexto e prompts dos auditores |
| `relatorio-seguranca-modo-c/resultado-modo-c.md` e `.json` | `testar-ataques.py` |
| `relatorio-seguranca-modo-c/chaves.md` | `procurar-chaves-expostas.py` com `--saida` |

Esses arquivos são gravados na pasta do *seu* projeto, nunca na pasta da skill.

## Limites

- **Não é um teste de invasão completo.** O Modo C cobre os ataques mais comuns de checkout, cupom, injeção e força bruta. Engenharia social, fuzzing amplo e cadeias de exploit continuam precisando de um pentester humano.
- **XSS armazenado** (um comentário que aparece para outros usuários) não é provado pelo teste automático. O passo manual está em `references/testes-ativos.md`.
- **Alguns itens dos manuais estão marcados "[conferir na fonte oficial]"**: números e prazos de resoluções da ANPD e o formato exato da assinatura de webhook de algumas plataformas. A lista está em `references/README.md`.
- **A orientação de LGPD é técnica e não substitui um advogado.**
- **O Modo B** dispara 6 subagentes em paralelo, um recurso do Claude Code.

## Autor

**Hackers Do Marketing**

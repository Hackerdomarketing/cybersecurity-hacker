<a name="english"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-cadeado-explodindo.jpg" alt="Cybersecurity Hacker banner: a hooded figure with glowing red eyes stands in front of a giant padlock exploding into red shards, under the title in massive red metal letters" width="100%"></p>

# Cybersecurity Hacker

**A Claude Code skill that audits your app's security and LGPD compliance, and proves the checkout holes by attacking your test environment. It works together with Cloudflare's official security-audit skill, which installs with it and stays up to date.**

[Leia em português (Brasil)](#pt-br)

> **Installed before December 2026?** Your copy does not update by itself. [Switch to the plugin store in 4 steps](#upgrade-from-a-copied-folder) and every improvement reaches you automatically.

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

You need [Claude Code](https://claude.com/claude-code) 2.1.275 or later, Python 3 (the scripts use only the standard library, so there is nothing to `pip install`), git, and Node.js 18 or later for the Cloudflare part.

Inside Claude Code, one line installs this skill **and** Cloudflare's security-audit skill, downloaded straight from Cloudflare's repository:

```text
/plugin install cybersecurity-hacker --marketplace Hackerdomarketing/cybersecurity-hacker
```

The same in two terminal commands:

```bash
claude plugin marketplace add Hackerdomarketing/cybersecurity-hacker
claude plugin install cybersecurity-hacker@hackers-do-marketing
```

To confirm it worked, run `claude plugin list`: it shows `cybersecurity-hacker@hackers-do-marketing` and `security-audit@hackers-do-marketing`. In a new Claude Code session the two skills are `/cybersecurity-hacker:cybersecurity-hacker` and `/security-audit:security-audit`.

**Turn on automatic updates once**, so every improvement Cloudflare publishes reaches you: in Claude Code type `/plugin`, open **Marketplaces**, choose `hackers-do-marketing` and turn on auto-update. Claude Code checks for new versions a few minutes after a session opens; an audit already running keeps the version it started with. Without auto-update, run `claude plugin update security-audit@hackers-do-marketing` between audits.

<details>
<summary>Without the plugin store (git clone)</summary>

```bash
git clone https://github.com/Hackerdomarketing/cybersecurity-hacker.git ~/.claude/skills/cybersecurity-hacker
python3 ~/.claude/skills/cybersecurity-hacker/scripts/parceiro-cloudflare.py instalar
```

The second command copies Cloudflare's skill to `~/.claude/skills/security-audit` the way Cloudflare's README says (`cp -rL`). Run `parceiro-cloudflare.py novidade` to see if there is a newer version and `parceiro-cloudflare.py atualizar` between audits. Without Cloudflare's skill, Mode B still runs with our 6 auditors covering everything. A copied folder does not update by itself, so the skill reminds you at each audit how to switch to the store.

</details>

### Upgrade from a copied folder

If you installed by copying the folder (the `git clone` above, which was the only way before December 2026), your copy stays frozen on the version you downloaded. Switch to the plugin store once:

1. Move the old folder out of the skills folder (keep it, don't delete it):

   ```bash
   mv ~/.claude/skills/cybersecurity-hacker ~/cybersecurity-hacker-old-copy
   ```

2. Add the store: `claude plugin marketplace add Hackerdomarketing/cybersecurity-hacker`
3. Install: `claude plugin install cybersecurity-hacker@hackers-do-marketing` (Cloudflare's skill comes with it)
4. Turn on auto-update: in Claude Code type `/plugin`, open **Marketplaces**, choose `hackers-do-marketing` and turn on auto-update.

`claude plugin list` now shows both plugins. When everything works, you can delete `~/cybersecurity-hacker-old-copy`.

> The skill's instructions, manuals and reports are written in Brazilian Portuguese. You can talk to Claude in any language.

## First use

<p align="center"><img src="docs/imagens/ilustracao-tres-modos.jpg" alt="Illustration of the three modes: A, a blueprint with a padlock under a red lamp; B, six analysts reviewing code side by side in a dark war room; C, a checkout page locked in red crosshairs and hit by a laser" width="720"></p>
<p align="center"><em>Illustration: A plans before coding · B reviews the code with 6 auditors · C attacks your test environment.</em></p>

Open Claude Code inside your project folder and ask in plain words:

| You say | Mode | What you get |
|---|---|---|
| *"I'm about to build a checkout with coupons and collect CPF. Plan the security."* | **A — Planning** | `SECURITY-DESIGN.md`: the risks, the decisions to make before writing code, and the LGPD legal basis |
| *"Run a paranoid security review before I deploy."* | **B — Review** | Cloudflare's skill reads the code in chunks hunting for vulnerabilities while our 6 auditors cover LGPD, operations, infrastructure, money and Brazilian platforms. Every finding gets an independent second check, and you get one `report.md` in plain Portuguese, sorted by severity, plus `PLANO-IMPLEMENTACAO.md`, a step-by-step plan for whoever does the fixes |
| *"Can someone change the price at checkout? Test it on my staging."* | **C — Real attack** | Proof: which of the 12 attacks got through, with masked evidence, in the audit folder (outside your project) |
| *"Is any API key of mine exposed?"* | **C — Keys** | List of keys found in the code, in the git history and in the published site, always masked (`sk_live_****p7dc`) |
| *"Review this change before I merge it."* | **D — Gatekeeper** | Cloudflare's diff review reads the change and says whether it can go in; we explain each blocking finding in plain words. It can also run by itself on every GitHub pull request |

The skill **never fixes anything**. It delivers the diagnosis and the plan, and the fixes happen in a separate session with your approval. One wrong security fix can log every user out or break the payment integration.

## Working with Cloudflare's security-audit skill

Cloudflare published an audit skill that reads code in chunks of about 12 files, double-checks every finding and checks dependencies against the public OSV database. Instead of copying it, this skill **calls it** and adds what only this skill does. The two stay separate: Cloudflare's files are never edited, so each update Cloudflare publishes reaches you through the plugin store.

| Step | Who does it |
|---|---|
| Find vulnerabilities by reading the code, with a second check | Cloudflare (unit review) |
| Dependencies with known vulnerabilities | Cloudflare (only after you say yes: package names and versions go to OSV) |
| Review each change (Mode D) | Cloudflare (diff review) |
| Plain-language interview with the owner, threat model the Cloudflare skill reads by itself | This skill (Mode A writes `THREAT-MODEL.md` and `.security-audit/context.md` with Hotmart, Kiwify, Mercado Pago, Pix, coupon and WhatsApp facts) |
| LGPD, operations, infrastructure, money rules, Brazilian payment platforms | This skill (6 auditors) |
| Real attacks against the running system and exposed keys | This skill (Mode C) |
| One report in plain Portuguese + a fix plan for the next AI | This skill |

A finding both skills report becomes one entry with both sources. What Cloudflare leaves open ("depends on the running system") becomes a suggested Mode C test. A contract test runs Cloudflare's own scripts on a fixed example and warns if a new version changes the result format (`parceiro-cloudflare.py conferir-contrato`).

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
- **The scripts send nothing anywhere else.** Modes A and B read local files; Mode C talks only to your test server and reads only the public files of your published site. Two read-only exceptions: `parceiro-cloudflare.py` asks GitHub for Cloudflare's latest version and downloads their public repository when you install without the plugin store. Cloudflare's dependency check sends public package names and versions to OSV only after you say yes. Honest note: the code the agents read goes through the AI model provider of your Claude Code session, as in any conversation.

## What's inside

```text
cybersecurity-hacker/
├── .claude-plugin/marketplace.json # Plugin store: installs this skill + Cloudflare's skill
├── SKILL.md                      # The four modes, the Cloudflare partnership, the workflow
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
│   ├── gerar-plano-implementacao.py # Findings + Mode C result → report.md + plan
│   ├── parceiro-cloudflare.py    # Finds Cloudflare's skill, version, Node; contract check; install without the store
│   ├── importar-resultado-cloudflare.py # Brings Cloudflare's findings into our report
│   └── gerar-mapa-de-ameacas.py  # Mode A: owner's answers → THREAT-MODEL.md + .security-audit/context.md
├── testes/                       # Training shop with every attack planted + automatic tests
│   └── contrato-cloudflare/      #   fixed example and a sample made by Cloudflare's own scripts
├── assets/                       # Templates for the report, the plan, SECURITY-DESIGN.md and the Brazil context
└── docs/imagens/                 # Images used by this README
```

## What it generates

| Where | What |
|---|---|
| Your project | `SECURITY-DESIGN.md`, `THREAT-MODEL.md` and `.security-audit/context.md` (Mode A; an existing file of yours is never overwritten, a proposal is saved next to it) |
| `~/auditorias-de-seguranca/<project>/<date>/` | `report.md` and `PLANO-IMPLEMENTACAO.md` (Mode B, in three shelves: proven by attack, vulnerabilities, compliance), the context package, the auditor prompts and answers, the second check, `cloudflare/` with Cloudflare's own report, and `modo-c/` with the attack results and `chaves.md` |

The audit folder stays **outside your project** on purpose: it lists open holes and must not end up in a repository. Nothing is ever written in the skill folder.

## Limits

- **Not a full penetration test.** Mode C covers the most common checkout, coupon, injection and brute-force attacks. Social engineering, broad fuzzing and exploit chains still need a human pentester.
- **Stored XSS** (a comment that shows up for other users) is not proven by the automatic test. The manual step is in `references/testes-ativos.md`.
- **Some manual items are marked "[conferir na fonte oficial]"**: ANPD resolution numbers and deadlines, and the exact webhook signature format of some platforms. The list is in `references/README.md`.
- **LGPD guidance is technical, not legal advice.**
- **Mode B** dispatches 6 parallel subagents plus the checkers of the second check, a Claude Code feature. With Cloudflare's skill it also runs one reviewer per chunk of code on Opus: Cloudflare measured 50 to 65 agents and 1 to 1.5 hours on 50,000 to 80,000 lines. The skill tells you the estimate and waits for your yes.
- **Still manual in Mode C:** stored XSS, a refund that does not revoke access, and hosted checkouts (steps in `references/testes-ativos.md`).

## Author

**Hackers Do Marketing**

The code-review part uses [Cloudflare's security-audit skill](https://github.com/cloudflare/security-audit-skill) (MIT license) as published, through the plugin store. This repository does not copy or change it.

---

<a name="pt-br"></a>
<p align="center"><img src="docs/imagens/banner-cybersecurity-hacker-cadeado-explodindo.jpg" alt="Banner do Cybersecurity Hacker: uma figura de capuz com olhos vermelhos brilhando, diante de um cadeado gigante explodindo em estilhaços vermelhos, sob o título em letras enormes de metal vermelho" width="100%"></p>

# Cybersecurity Hacker

**Skill para Claude Code que audita a segurança e a LGPD do seu sistema e prova os buracos do checkout atacando o seu ambiente de teste. Trabalha junto com a skill oficial de auditoria do Cloudflare, que vem na instalação e se mantém atualizada.**

[Read in English](#english)

> **Instalou antes de dezembro de 2026?** A sua cópia não se atualiza sozinha. [Troque pela loja de plugins em 4 passos](#atualizar-de-uma-pasta-copiada) e cada melhoria chega até você automaticamente.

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

Você precisa do [Claude Code](https://claude.com/claude-code) 2.1.275 ou mais novo, do Python 3 (os scripts usam só a biblioteca padrão, então não há nada para instalar com `pip`), do git e do Node.js 18 ou mais novo para a parte do Cloudflare.

Dentro do Claude Code, uma linha instala esta skill **e** a skill de auditoria do Cloudflare, baixada direto do repositório do Cloudflare:

```text
/plugin install cybersecurity-hacker --marketplace Hackerdomarketing/cybersecurity-hacker
```

O mesmo em dois comandos no terminal:

```bash
claude plugin marketplace add Hackerdomarketing/cybersecurity-hacker
claude plugin install cybersecurity-hacker@hackers-do-marketing
```

Para confirmar que deu certo, rode `claude plugin list`: aparecem `cybersecurity-hacker@hackers-do-marketing` e `security-audit@hackers-do-marketing`. Numa sessão nova do Claude Code, as duas skills são `/cybersecurity-hacker:cybersecurity-hacker` e `/security-audit:security-audit`.

**Ligue a atualização automática uma vez**, para cada melhoria que o Cloudflare publicar chegar até você: no Claude Code, digite `/plugin`, abra **Marketplaces**, escolha `hackers-do-marketing` e ligue a atualização automática. O Claude Code procura versão nova alguns minutos depois de abrir uma sessão; uma auditoria que já está rodando continua na versão com que começou. Sem a atualização automática, rode `claude plugin update security-audit@hackers-do-marketing` entre uma auditoria e outra.

<details>
<summary>Sem a loja de plugins (git clone)</summary>

```bash
git clone https://github.com/Hackerdomarketing/cybersecurity-hacker.git ~/.claude/skills/cybersecurity-hacker
python3 ~/.claude/skills/cybersecurity-hacker/scripts/parceiro-cloudflare.py instalar
```

O segundo comando copia a skill do Cloudflare para `~/.claude/skills/security-audit` do jeito que o README do Cloudflare manda (`cp -rL`). Rode `parceiro-cloudflare.py novidade` para ver se há versão nova e `parceiro-cloudflare.py atualizar` entre uma auditoria e outra. Sem a skill do Cloudflare, o Modo B continua rodando com os nossos 6 auditores cobrindo tudo. Uma pasta copiada não se atualiza sozinha, por isso a skill lembra a cada auditoria como trocar pela loja.

</details>

### Atualizar de uma pasta copiada

Se você instalou copiando a pasta (o `git clone` acima, que era o único jeito antes de dezembro de 2026), a sua cópia ficou parada na versão que você baixou. Troque pela loja de plugins uma vez:

1. Tire a pasta antiga da pasta de skills (guarde, não apague):

   ```bash
   mv ~/.claude/skills/cybersecurity-hacker ~/cybersecurity-hacker-copia-antiga
   ```

2. Adicione a loja: `claude plugin marketplace add Hackerdomarketing/cybersecurity-hacker`
3. Instale: `claude plugin install cybersecurity-hacker@hackers-do-marketing` (a skill do Cloudflare vem junto)
4. Ligue a atualização automática: no Claude Code, digite `/plugin`, abra **Marketplaces**, escolha `hackers-do-marketing` e ligue a atualização automática.

Agora `claude plugin list` mostra os dois plugins. Quando tudo estiver funcionando, pode apagar `~/cybersecurity-hacker-copia-antiga`.

## Primeiro uso

<p align="center"><img src="docs/imagens/ilustracao-tres-modos.jpg" alt="Ilustração dos três modos: A, uma planta com cadeado sob uma luminária vermelha; B, seis analistas revisando código lado a lado numa sala de comando escura; C, uma página de checkout na mira vermelha, atingida por um laser" width="720"></p>
<p align="center"><em>Ilustração: A planeja antes de programar · B revisa o código com 6 auditores · C ataca o seu ambiente de teste.</em></p>

Abra o Claude Code dentro da pasta do seu projeto e peça com palavras comuns:

| Você diz | Modo | O que recebe |
|---|---|---|
| *"Vou criar um checkout com cupom e coletar CPF. Planeja a segurança."* | **A — Planejamento** | `SECURITY-DESIGN.md`: os riscos, as decisões para tomar antes de programar e a base legal da LGPD |
| *"Faz uma revisão paranóica de segurança antes de eu subir pra produção."* | **B — Revisão** | A skill do Cloudflare lê o código em pedaços caçando falhas, enquanto os nossos 6 auditores cuidam de LGPD, operação, infraestrutura, dinheiro e plataformas brasileiras. Cada achado passa por uma segunda conferência independente, e você recebe um `report.md` só, em português simples e em ordem de gravidade, e o `PLANO-IMPLEMENTACAO.md`, um passo a passo para quem for corrigir |
| *"Dá pra mudar o preço no checkout? Testa no meu staging."* | **C — Ataque real** | A prova: quais dos 12 ataques passaram, com a evidência mascarada, na pasta da auditoria (fora do seu projeto) |
| *"Tem alguma chave de API minha exposta?"* | **C — Chaves** | Lista das chaves achadas no código, no histórico do git e no site publicado, sempre mascaradas (`sk_live_****p7dc`) |
| *"Revisa essa mudança antes de eu juntar."* | **D — Porteiro** | A revisão de mudança do Cloudflare lê a alteração e diz se ela pode entrar; nós explicamos cada achado que bloqueia em palavras simples. Também pode rodar sozinha em cada pull request do GitHub |

A skill **nunca corrige nada**. Ela entrega o diagnóstico e o plano, e a correção acontece numa sessão separada, com a sua aprovação. Uma correção de segurança malfeita pode deslogar todos os clientes ou quebrar a integração de pagamento.

## Parceria com a skill do Cloudflare

O Cloudflare publicou uma skill de auditoria que lê o código em pedaços de uns 12 arquivos, confere cada achado duas vezes e verifica as dependências na base pública OSV. Em vez de copiar, esta skill **chama a dela** e soma o que só esta faz. As duas ficam separadas: os arquivos do Cloudflare nunca são editados, então cada atualização que o Cloudflare publica chega até você pela loja de plugins.

| Etapa | Quem faz |
|---|---|
| Achar falhas lendo o código, com segunda conferência | Cloudflare (revisão por pedaços) |
| Dependências com falha conhecida | Cloudflare (só depois do seu "sim": nomes e versões dos pacotes vão para a OSV) |
| Revisar cada mudança (Modo D) | Cloudflare (revisão de mudança) |
| Entrevista em linguagem simples com o dono e o mapa de ameaças que a skill do Cloudflare lê sozinha | Esta skill (o Modo A grava `THREAT-MODEL.md` e `.security-audit/context.md` com fatos de Hotmart, Kiwify, Mercado Pago, Pix, cupom e WhatsApp) |
| LGPD, operação, infraestrutura, regras de dinheiro, plataformas de pagamento brasileiras | Esta skill (6 auditores) |
| Ataques de verdade com o sistema rodando e chaves expostas | Esta skill (Modo C) |
| Um relatório só, em português simples, + o plano de correção para a próxima IA | Esta skill |

Um achado que as duas skills encontram vira uma entrada só, com as duas fontes. O que o Cloudflare deixa em aberto ("depende do sistema rodando") vira sugestão de teste do Modo C. Um teste de contrato roda os programas do próprio Cloudflare num exemplo fixo e avisa se uma versão nova mudar o formato do resultado (`parceiro-cloudflare.py conferir-contrato`).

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
- **Os scripts não mandam nada para fora.** Os Modos A e B leem arquivos locais; o Modo C conversa só com o seu servidor de teste e lê só os arquivos públicos do seu site publicado. Duas exceções, só de leitura: o `parceiro-cloudflare.py` pergunta ao GitHub qual é a versão mais nova do Cloudflare e baixa o repositório público dele quando você instala sem a loja. A verificação de dependências do Cloudflare manda nomes e versões de pacotes públicos para a OSV só depois do seu "sim". Aviso honesto: o código que os auditores leem passa pelo provedor do modelo de IA da sua sessão do Claude Code, como em qualquer conversa.

## O que vem na skill

```text
cybersecurity-hacker/
├── .claude-plugin/marketplace.json # Loja de plugins: instala esta skill + a do Cloudflare
├── SKILL.md                      # Os quatro modos, a parceria com o Cloudflare, o fluxo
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
│   ├── gerar-plano-implementacao.py # Achados + resultado do Modo C → report.md + plano
│   ├── parceiro-cloudflare.py    # Acha a skill do Cloudflare, versão, Node; teste de contrato; instalação sem a loja
│   ├── importar-resultado-cloudflare.py # Traz os achados do Cloudflare para o nosso relatório
│   └── gerar-mapa-de-ameacas.py  # Modo A: respostas do dono → THREAT-MODEL.md + .security-audit/context.md
├── testes/                       # Loja de treino com cada golpe plantado + testes automáticos
│   └── contrato-cloudflare/      #   exemplo fixo e amostra gerada pelos programas do próprio Cloudflare
├── assets/                       # Modelos do relatório, do plano, do SECURITY-DESIGN.md e do contexto Brasil
└── docs/imagens/                 # Imagens usadas por este README
```

## O que ela gera

| Onde | O quê |
|---|---|
| Seu projeto | `SECURITY-DESIGN.md`, `THREAT-MODEL.md` e `.security-audit/context.md` (Modo A; um arquivo seu que já existe nunca é sobrescrito, a proposta é gravada ao lado) |
| `~/auditorias-de-seguranca/<projeto>/<data>/` | `report.md` e `PLANO-IMPLEMENTACAO.md` (Modo B, em três prateleiras: provado por ataque, vulnerabilidades, conformidade), o pacote de contexto, os prompts e respostas dos auditores, a segunda conferência, `cloudflare/` com o relatório do próprio Cloudflare e `modo-c/` com o resultado dos ataques e o `chaves.md` |

A pasta da auditoria fica **fora do seu projeto** de propósito: ela lista falhas abertas e não pode acabar num repositório. Nada é gravado na pasta da skill.

## Limites

- **Não é um teste de invasão completo.** O Modo C cobre os ataques mais comuns de checkout, cupom, injeção e força bruta. Engenharia social, fuzzing amplo e cadeias de exploit continuam precisando de um pentester humano.
- **XSS armazenado** (um comentário que aparece para outros usuários) não é provado pelo teste automático. O passo manual está em `references/testes-ativos.md`.
- **Alguns itens dos manuais estão marcados "[conferir na fonte oficial]"**: números e prazos de resoluções da ANPD e o formato exato da assinatura de webhook de algumas plataformas. A lista está em `references/README.md`.
- **A orientação de LGPD é técnica e não substitui um advogado.**
- **O Modo B** dispara 6 subagentes em paralelo e os verificadores da segunda conferência, um recurso do Claude Code. Com a skill do Cloudflare, roda também um revisor por pedaço de código, no Opus: o Cloudflare mediu de 50 a 65 agentes e de 1 a 1,5 hora em 50 a 80 mil linhas. A skill mostra a estimativa e espera o seu "sim".
- **Ainda manual no Modo C:** XSS armazenado, reembolso que não revoga o acesso e checkout hospedado (passos em `references/testes-ativos.md`).

## Autor

**Hackers Do Marketing**

A parte de revisão do código usa a [skill security-audit do Cloudflare](https://github.com/cloudflare/security-audit-skill) (licença MIT) como ela é publicada, pela loja de plugins. Este repositório não copia nem altera essa skill.

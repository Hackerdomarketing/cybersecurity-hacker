# Dependências (SCA — Software Composition Analysis)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (OWASP A06 citado no bundle) + OWASP Top 10:2025 A03 Software Supply Chain Failures (ampliação de A06:2021 Vulnerable and Outdated Components; https://top10.owasp.org/2025/ — conferido em 2026-12-12), OWASP Dependency-Check, OSV / osv-scanner, OpenSSF Scorecard, CycloneDX/SPDX, docs de npm/pnpm/pip/cargo/bundler. Complementa `ai-vibe-coding.md` itens 5, 6 e 7 (não duplica: o item 5 é a fonte canônica de slopsquatting).

## Princípio operacional

**Todo pacote de terceiro é código de um desconhecido rodando com as mesmas permissões do seu app.** A superfície não é só "tem CVE?": é também *quem* publicou, *como* a versão foi travada e *o que* roda na instalação (scripts `postinstall`). Três perguntas por dependência: (1) a versão instalada é reproduzível (lockfile)? (2) ela tem vulnerabilidade conhecida? (3) ela é legítima e mantida?

A auditoria roda 100% local (regra 5 do auditor): a fonte de verdade das **versões instaladas** é o **lockfile**. Mas a fonte de verdade das **vulnerabilidades** nunca é a memória do auditor nem do modelo: CVE se confirma com ferramenta real contra um banco de vulnerabilidades (OSV, GitHub Advisory, registro do npm). Duas situações:
- **Com rede e autorização do usuário:** rodar `osv-scanner`, `npm audit` / `pip-audit` (ver "Padrão correto") e registrar a saída como evidência.
- **Sem rede (modo estritamente offline):** o `npm audit` e o `pip-audit` **não funcionam** — o `npm audit` envia a lista de dependências ao registro e o `pip-audit` consulta PyPI/OSV por padrão. A opção offline é o `osv-scanner` com banco **baixado antes** (`--offline` exige o banco local; sem ele dá erro). Se nada disso estiver disponível, o achado sai como "versão antiga em path crítico — **não verificado contra banco de CVE**; rodar osv-scanner/npm audit/pip-audit" e **nunca** como CVE específico citado de cabeça.
(fonte oficial conferida em 2026-12-12: https://docs.npmjs.com/cli/v10/commands/npm-audit , https://github.com/pypa/pip-audit , https://google.github.io/osv-scanner/usage/offline-mode/)

## O que procurar no código

**Manifests e lockfiles por ecossistema** (manifest sem lockfile correspondente = achado):

| Ecossistema | Manifest | Lockfile esperado |
|---|---|---|
| Node | `package.json` | `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` / `bun.lock(b)` |
| Python | `requirements.txt` / `pyproject.toml` / `Pipfile` | `requirements.txt` com `==` (+ `--hash`) / `poetry.lock` / `uv.lock` / `Pipfile.lock` |
| Rust | `Cargo.toml` | `Cargo.lock` (obrigatório em binários) |
| Go | `go.mod` | `go.sum` |
| Ruby | `Gemfile` | `Gemfile.lock` |
| PHP | `composer.json` | `composer.lock` |
| Java | `pom.xml` / `build.gradle` | versões fixas + `gradle.lockfile` se usar ranges |

**Sinais (grep):**
```bash
# Versões soltas em produção
grep -nE '"[^"]+":\s*"(\*|latest|>=?[0-9]|x)' package.json
# Python: lista toda linha ativa do requirements que NÃO é pin exato (==). Mostra também -r/-e/-c/--index-url
# (o grep antigo '==|^#|^-|^\s*$' descartava em silêncio qualquer linha começando com "-", inclusive "-e git+..." e "-r outro.txt")
grep -nvE '^\s*(#|$)' requirements.txt | grep -vE '^[0-9]+:\s*--hash=' | grep -vE '==[^*]*$'
#  - pula só comentário e linha vazia; "--hash=..." em linha de continuação (formato pip-compile) é ignorado
#  - "pacote==1.*" (wildcard) NÃO conta como pin e aparece
#  - "-r base.txt" e "-c constraints.txt": não são pacote — abra esses arquivos e rode o mesmo grep neles
#  - "-e git+https://..." / URL: dependência fora do registro; só é fixa se tiver @<commit> (check D11)
#  - "--index-url" / "--extra-index-url": revisar (check D15, dependency confusion)
# pyproject.toml/Pipfile/poetry: conferir se há poetry.lock / uv.lock / Pipfile.lock commitado
# Dependência apontando para git/URL sem commit fixo
grep -nE '"(github:|git\+|https?://)[^"#]+"' package.json
# Scripts de instalação (vetor clássico de supply chain)
grep -nE '"(preinstall|install|postinstall)"' package.json node_modules/*/package.json 2>/dev/null | head
# CI instalando sem respeitar o lockfile
grep -rnE 'npm install( |$)' .github/ Dockerfile* 2>/dev/null   # em CI o certo é npm ci
# Automação de atualização
ls .github/dependabot.yml renovate.json .renovaterc* 2>/dev/null
# SBOM
ls *sbom* *.cdx.json *.spdx.json 2>/dev/null
```

**Slopsquatting / typosquatting:** comparar nomes do manifest com pacotes populares (`expres`, `lodahs`, `reqeusts`); listar dependências adicionadas recentemente (`git log -p -- package.json` se houver histórico) e marcar as desconhecidas para revisão. Detalhe e critérios: `ai-vibe-coding.md` ITEM 5.

**Vulnerabilidades conhecidas — com ferramenta, não de memória:** cruzar nome+versão do lockfile com um banco real. Exemplos de incidentes notórios que a ferramenta deve acusar (e que servem só como teste de sanidade, não como substituto da consulta): Log4Shell CVE-2021-44228 (`log4j-core` 2.0-beta9 a 2.15.0, exceto as versões de correção listadas) e a backdoor do `xz` CVE-2024-3094 (a partir da 5.6.0). Ambos conferidos em 2026-12-12 na base OSV (https://api.osv.dev/v1/vulns/CVE-2021-44228 e https://api.osv.dev/v1/vulns/CVE-2024-3094). **Nunca inventar CVE**: se não houver como consultar, registrar como "versão antiga em path crítico — **confirmar com `osv-scanner` / `npm audit` / `pip-audit`**".

**Dependency confusion:** nome de pacote **interno/privado** que também pode existir (ou ser registrado por um atacante) no registro público. Procurar:
```bash
grep -nE '"name":\s*"[^@"][^"]*"' package.json                         # nome do próprio projeto sem escopo (@org/...)
grep -nE '"(@[a-z0-9-]+/)?[a-z0-9._-]+":' package.json | grep -vE '"@'   # dependências sem escopo: alguma é interna?
grep -hE '^(@[^:=]+:)?registry=' .npmrc ~/.npmrc 2>/dev/null          # escopo interno apontado ao registro privado? (NÃO imprimir o arquivo todo: linhas _authToken são segredo)
grep -rnE -- '--extra-index-url|extra-index-url' requirements*.txt pip.conf pyproject.toml Dockerfile* .github/ 2>/dev/null
```
Correto: pacotes internos sempre com **escopo** (`@suaempresa/pacote`), o escopo reservado no registro público e ligado ao registro privado no `.npmrc` (`@suaempresa:registry=https://...`). No Python, evitar `--extra-index-url` para pacote privado: a documentação do pip chama de **inseguro** buscar pacotes privados em índices adicionais, porque um atacante pode publicar o mesmo nome no índice público. (fonte oficial conferida em 2026-12-12: https://docs.npmjs.com/threats-and-mitigations , https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html , https://pip.pypa.io/en/stable/cli/pip_install/)

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| D1 | Pacote suspeito (typosquat/slopsquat) instalado em produção | **CRÍTICO** (ver ITEM 5 — potencial RCE) |
| D2 | Nome parecido com pacote popular ou pacote pouco conhecido recém-adicionado "sugerido pela IA" | **ALTO** (até confirmação) |
| D3 | Lockfile ausente / não commitado | **ALTO** — build não reproduzível |
| D4 | Dependência com CVE conhecido de alta gravidade em path crítico (auth, pagamento, parser, upload) | **ALTO** (CRÍTICO se explorável remotamente e alcançável) |
| D5 | CI usa `npm install` / `pip install` sem lock em vez de `npm ci` / instalação com hash | **MÉDIO** |
| D6 | Ranges largos (`^`, `~`, `*`, `latest`, `>=`) em dependências de produção sem lockfile para compensar | **MÉDIO** |
| D7 | Dependência abandonada (sem release/commit há mais de 2 anos) em path crítico | **MÉDIO** (VALIDAÇÃO HUMANA: confirmar fora do lockfile) |
| D8 | Dependabot/Renovate ausente (ITEM 6) | **MÉDIO** |
| D9 | Sem `npm audit` / `pip-audit` / equivalente no CI após build (ITEM 7) | **MÉDIO** |
| D10 | Pacote recém-adicionado sem mantenedor verificável / repositório | **MÉDIO** (revisão manual) |
| D11 | Dependência via git/URL sem commit/hash fixo | **MÉDIO** |
| D12 | `postinstall` de dependências executando livremente no CI com secrets no ambiente | **MÉDIO** |
| D13 | Dependências de dev empacotadas na imagem de produção | **BAIXO** |
| D14 | SBOM ausente | **BAIXO** (exigência crescente em contratos B2B) |
| D15 | Dependency confusion: pacote interno sem escopo / sem registro privado ligado ao escopo; `--extra-index-url` usado para pacote privado | **ALTO** (potencial RCE no build/CI; CRÍTICO se o nome interno já é conhecido e livre no registro público) |
| D16 | Vulnerabilidade não verificada: relatório cita CVE ou "sem CVE" sem ter rodado osv-scanner/npm audit/pip-audit (nem baixado banco offline) | **MÉDIO** (VALIDAÇÃO HUMANA — o relatório deve dizer "não verificado") |

## Padrão correto

```yaml
# CI (GitHub Actions) — instala exatamente o lockfile e falha em vuln alta
- run: npm ci --ignore-scripts        # scripts só para pacotes aprovados
- run: npm audit --omit=dev --audit-level=high   # precisa de rede (envia a lista de dependências ao registro)
```
`--audit-level=high` só muda o **limite de falha** (o código de saída); o relatório continua listando tudo. `--omit=dev` exclui devDependencies da auditoria (e passa a ser o padrão quando `NODE_ENV=production`).
```bash
# osv-scanner (Google/OSV) — varre os lockfiles do projeto contra o banco OSV (precisa de rede)
osv-scanner scan -r ./                       # recursivo; os formatos de lockfile suportados estão em "Supported Artifacts" na doc do osv-scanner
osv-scanner scan -L package-lock.json        # um lockfile específico
# Sem rede: baixar o banco antes (com rede) e depois rodar offline. Sem banco local, --offline dá erro.
osv-scanner --offline-vulnerabilities --download-offline-databases ./   # baixa/atualiza o banco local e usa só ele para vulnerabilidades
osv-scanner --offline ./                     # só usa o banco já baixado; nenhuma chamada de rede
# Python
pip-audit -r requirements.txt                # padrão consulta o PyPI; -s osv usa a base OSV; saída 1 = há vulnerabilidade
pip-audit --require-hashes --disable-pip -r requirements.txt   # para requirements com hashes: auditoria reprodutível sem resolver dependências
```
(fonte oficial conferida em 2026-12-12: https://google.github.io/osv-scanner/usage/ , https://google.github.io/osv-scanner/usage/offline-mode/ , https://github.com/pypa/pip-audit — os comandos seguem a sintaxe documentada em 2026-12-12; a CLI do osv-scanner mudou entre versões, confira `osv-scanner --help` na versão instalada. Banco consultado: https://osv.dev/)
```text
# Python — pin exato + hash (pip install --require-hashes -r requirements.txt)
requests==2.32.3 --hash=sha256:<hash-gerado-por-pip-compile>
```
Mais: `.github/dependabot.yml` agrupando patches (exemplo em `ai-vibe-coding.md`, Reforço item 6); SBOM gerado no build (`syft`, `cyclonedx-npm`); Socket/Snyk no PR para bloquear pacote novo suspeito.

## Antipadrões

- "A IA mandou instalar, então instalei" — sem checar existência, downloads, idade e mantenedor (ITEM 5)
- `.gitignore` com `package-lock.json` "porque dá conflito de merge"
- `npm audit fix --force` às cegas em produção (pode subir major e quebrar)
- Fixar versão antiga "porque funciona" e nunca mais atualizar
- Copiar `node_modules` entre máquinas ou commitar `vendor/` sem verificação de integridade
- Rodar `npm install` no CI com `NPM_TOKEN`, chaves de cloud e de pagamento expostas a qualquer `postinstall`

## Como explicar ao usuário leigo

- **Dependência** [pedaço de programa pronto, feito por outra pessoa, que seu sistema usa — como ingredientes comprados prontos para uma receita]. Se um ingrediente vier contaminado, o prato inteiro fica contaminado, mesmo que sua receita esteja perfeita.
- **Lockfile** [lista que anota a versão exata de cada ingrediente usado]. Sem ela, cada vez que alguém "cozinha" o sistema de novo pode vir uma marca diferente — inclusive uma adulterada.
- **CVE** [número oficial de uma falha de segurança já conhecida publicamente]. É como um recall de carro: o defeito é público, e quem não leva para consertar fica exposto.
- **Slopsquatting** [criminoso registra um pacote com o nome que a IA costuma "inventar"]. É como alguém abrir uma loja falsa exatamente no endereço que o GPS errado costuma indicar.
- **Dependabot/Renovate** [robô que avisa e prepara a troca quando sai versão corrigida]. É o lembrete automático da revisão do carro.

## Fontes

- OWASP Top 10:2025 — A03 Software Supply Chain Failures; A08 Software or Data Integrity Failures (2021: A06 Vulnerable and Outdated Components; A08)
- OWASP Dependency-Check e OWASP CycloneDX; SPDX (Linux Foundation)
- OpenSSF Scorecard (sinais de manutenção e práticas de segurança de projetos open source)
- Docs oficiais: `npm ci`, `npm audit`, `pip --require-hashes`, `pip-audit` (PyPA), `cargo audit` (RustSec), `bundle audit`, `osv-scanner` (Google/OSV, https://google.github.io/osv-scanner/) e a base OSV (https://osv.dev/)
- GitHub Docs — Dependabot version/security updates
- `references/ai-vibe-coding.md` — itens 5, 6, 7

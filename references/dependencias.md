# Dependências (SCA — Software Composition Analysis)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (OWASP A06 citado no bundle) + OWASP Top 10 (A06:2021 Vulnerable and Outdated Components), OWASP Dependency-Check, OpenSSF Scorecard, CycloneDX/SPDX, docs de npm/pnpm/pip/cargo/bundler. Complementa `ai-vibe-coding.md` itens 5, 6 e 7 (não duplica: o item 5 é a fonte canônica de slopsquatting).

## Princípio operacional

**Todo pacote de terceiro é código de um desconhecido rodando com as mesmas permissões do seu app.** A superfície não é só "tem CVE?": é também *quem* publicou, *como* a versão foi travada e *o que* roda na instalação (scripts `postinstall`). Três perguntas por dependência: (1) a versão instalada é reproduzível (lockfile)? (2) ela tem vulnerabilidade conhecida? (3) ela é legítima e mantida?

A auditoria roda 100% local (regra 5 do auditor): a fonte de verdade é o **lockfile**, não um `npm audit` real com rede. Consultas online (OSV, Snyk, Socket) só se o usuário autorizar — e o resultado delas é complemento, não pré-requisito.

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
grep -nvE '==|^#|^-|^\s*$' requirements.txt          # linhas sem pin exato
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

**Vulnerabilidades conhecidas offline:** cruzar nome+versão do lockfile com o conhecimento do auditor sobre incidentes públicos e notórios (ex.: Log4Shell CVE-2021-44228 em `log4j-core` 2.x antigos; backdoor do `xz-utils` CVE-2024-3094). **Nunca inventar CVE**: se não houver certeza, registrar como "versão antiga em path crítico — confirmar com `npm audit` / `pip-audit` / `osv-scanner`".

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

## Padrão correto

```yaml
# CI (GitHub Actions) — instala exatamente o lockfile e falha em vuln alta
- run: npm ci --ignore-scripts        # scripts só para pacotes aprovados
- run: npm audit --omit=dev --audit-level=high
```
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

- OWASP Top 10:2021 — A06 Vulnerable and Outdated Components; A08 Software and Data Integrity Failures
- OWASP Dependency-Check e OWASP CycloneDX; SPDX (Linux Foundation)
- OpenSSF Scorecard (sinais de manutenção e práticas de segurança de projetos open source)
- Docs oficiais: `npm ci`, `npm audit`, `pip --require-hashes`, `pip-audit` (PyPA), `cargo audit` (RustSec), `bundle audit`, `osv-scanner` (Google/OSV)
- GitHub Docs — Dependabot version/security updates
- `references/ai-vibe-coding.md` — itens 5, 6, 7

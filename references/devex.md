# DevEx — CI/CD, Supply Chain do Build e Experiência do Desenvolvedor

> Consultado por: auditor-conformidade. Fonte: estudo-base 07 (domínio DevEx) + GitHub Actions Security Hardening, OpenSSF Scorecard, SLSA, sigstore/cosign, RFC 9116.

## Princípio operacional

**O pipeline de build tem as chaves de produção. Quem controla o pipeline controla o produto.** E **DevEx ruim gera atalho inseguro**: quando o setup é confuso, o time passa `.env` pelo Slack, copia banco de produção para o laptop e faz deploy manual por SSH. Boa experiência do desenvolvedor também é segurança.

Duas frentes:
1. **CI/CD e supply chain** (o foco dos checks do auditor): GitHub Actions, GitLab CI, CircleCI, Azure Pipelines.
2. **Higiene de time** (bundle 07): README, docs, runbooks, OpenAPI, acesso a produção.

## O que procurar no código (sinais concretos)

**CI/CD (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `.circleci/config.yml`, `azure-pipelines.yml`):**
- `on: pull_request_target` combinado com `actions/checkout` do código do PR (`ref: ${{ github.event.pull_request.head.sha }}`) → código do atacante roda com secrets.
- `${{ github.event.issue.title }}`, `...pull_request.title`, `...head_ref`, `...comment.body` direto dentro de `run:` → workflow injection.
- Ausência de bloco `permissions:` no topo (GITHUB_TOKEN pode ter escrita por padrão, conforme config do repo).
- `uses: dono/acao@v1` ou `@main` em vez de SHA de 40 caracteres.
- `echo $TOKEN`, `set -x`, `ACTIONS_STEP_DEBUG: true`, `printenv`, `env | sort` → segredo no log.
- Secrets de longa duração de cloud (`AWS_ACCESS_KEY_ID`) em vez de OIDC (`id-token: write` + role).
- Runner self-hosted em repositório público ou compartilhado entre projetos sensíveis.
- Deploy sem `environment:` com required reviewers.
- `.github/dependabot.yml` / `renovate.json` sem ecossistema `github-actions`.
- Ausência de geração de SBOM (`syft`, `cyclonedx`), assinatura (`cosign`, `actions/attest-build-provenance`).
- Ausência de `CODEOWNERS` cobrindo `.github/workflows/` e arquivos de infra.

**Higiene de time:**
- README sem passo de setup funcional; ausência de `.env.example`; `devcontainer.json`/Makefile ausentes.
- Instruções do tipo "pede o .env para fulano"; script de deploy via `ssh` manual.
- Dump de produção (`*.sql`, `prod_backup`) usado como dado de teste.
- Ausência de `security.txt` (`/.well-known/security.txt`, RFC 9116).
- APIs sem spec OpenAPI versionada; serviços sem runbook (deploy, rollback, debug).

## Checks com severidade (CRÍTICO/ALTO/MÉDIO/BAIXO)

| Severidade | Check |
|---|---|
| CRÍTICO | Secret impresso no log do CI (echo, debug verbose) |
| CRÍTICO | `pull_request_target` fazendo checkout/execução do código do PR |
| CRÍTICO | Fork PR rodando workflow com acesso a secrets |
| CRÍTICO | Workflow injection (`${{ github.event.* }}` interpolado em `run:`) |
| ALTO | Sem `permissions:` explícito (token com escrita por padrão) |
| ALTO | Sem required reviewers / branch protection em `main` |
| ALTO | Action de terceiro sem pin de SHA (tag pode ser reescrita) |
| ALTO | Deploy manual via SSH sem trilha de auditoria / segredo circulando em chat |
| MÉDIO | Artefato/imagem sem assinatura sigstore/cosign |
| MÉDIO | Runner compartilhado com workloads sensíveis sem isolamento |
| MÉDIO | Muitos secrets no repositório sem rotação (preferir OIDC) |
| MÉDIO | Dependabot/Renovate sem cobrir versões de actions |
| MÉDIO | Sem commits assinados em arquivos sensíveis (CODEOWNERS, workflows) |
| MÉDIO | Dado de produção real usado em dev/teste (deveria ser anonimizado) |
| MÉDIO | Acesso permanente a produção por chave SSH em laptop (preferir just-in-time) |
| BAIXO | Sem SBOM gerado no build (exigência crescente) |
| BAIXO | Sem nível SLSA documentado em release público |
| BAIXO | Sem `security.txt` / política de divulgação |
| BAIXO | README de setup desatualizado; sem devcontainer/Makefile |
| BAIXO | Pre-commit lento (> ~5 s) que leva o time a usar `--no-verify` |
| BAIXO | APIs sem OpenAPI versionada; serviços sem runbook/ADR |

## Padrão correto (trecho curto)

```yaml
on: pull_request            # não pull_request_target para código de fork
permissions:
  contents: read            # mínimo; abrir por job só o necessário
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<SHA-de-40-caracteres>  # v4.x
      - name: Validar título sem injection
        env:
          TITULO: ${{ github.event.pull_request.title }}   # passa por env, nunca direto no run
        run: echo "Título recebido" && test -n "$TITULO"
  deploy:
    needs: build
    environment: production  # required reviewers configurados no repo
    permissions: { id-token: write, contents: read }       # OIDC, sem chave fixa de cloud
```

## Antipadrões

- "Pega o .env no Slack" → segredo vivendo em histórico de chat.
- "Pede para o João liberar acesso" → uma pessoa só sabe tudo (bus factor 1).
- Deploy manual por SSH → sem auditoria e sem rollback consistente.
- `uses: alguem/acao@main` → qualquer push do autor da action muda o seu pipeline.
- Pre-commit que roda a suíte inteira → todo mundo usa `--no-verify`.
- README que ninguém testou com um dev novo.

## Como explicar ao usuário leigo

- **CI/CD** [robô que testa e publica o sistema sozinho a cada mudança] → linha de montagem da fábrica: se alguém sabota a esteira, todo produto sai estragado.
- **Secret no log** [senha aparecendo no relatório do robô] → anotar a senha do cofre no quadro de avisos da fábrica.
- **Workflow injection** [texto escrito por um estranho virando comando] → cliente escreve "e abra o cofre" no pedido e a máquina obedece.
- **Pin de SHA** [travar a versão exata de uma peça de terceiro] → comprar a peça pelo número de série, não "a peça da marca X", que o fornecedor pode trocar.
- **SBOM** [lista de ingredientes do software] → rótulo nutricional: quando sai recall de um ingrediente, você sabe se usou.
- **Assinatura (cosign)** [selo que prova quem fabricou] → lacre de segurança do remédio.

## Fontes

- Estudo-base 07 — domínio DevEx (checks operacionais e antipadrões); triangulação: pre-commit rápido, ADRs, security.txt (RFC 9116)
- GitHub Docs — Security hardening for GitHub Actions; "Keeping your GitHub Actions and workflows secure" (GitHub Security Lab, pull_request_target)
- OpenSSF Scorecard; SLSA framework (slsa.dev); sigstore/cosign
- RFC 9116 (security.txt)
- Backstage docs; Stripe/Spotify/GitHub Engineering blogs (DevEx, ADRs, golden path)

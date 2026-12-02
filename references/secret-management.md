# Secret Management avançado — guardar, distribuir e rotacionar segredos
> Consultado por: auditor-seguranca. Fonte: estudo-base 03 + NIST SP 800-57 (Key Management), OWASP Secrets Management Cheat Sheet, AWS KMS / GCP Cloud KMS / HashiCorp Vault docs, GitHub Actions OIDC docs, Sigstore/Cosign.

Escopo: o ciclo de vida do segredo depois que ele está fora do código. Achar segredo exposto é `secrets.md`. Relacionado em `ai-vibe-coding.md`: ITEM 3 (keys em `process.env`), ITEM 4 (rotação ≤ 90 dias), ITEM 23 (test e prod separados — aqui só a parte de segredo compartilhado).

## Princípio operacional

- **Secret zero problem:** todo sistema precisa de UMA credencial para abrir o cofre. A resposta moderna não é "outra senha em outro lugar", é **workload identity** — a infraestrutura atesta quem é o chamador (OIDC, metadata da instância, ServiceAccount) sem segredo pré-compartilhado.
- **Segredo curto vence segredo longo.** Credencial dinâmica com TTL de 15 min a 1 h, revogada sozinha, reduz o estrago de qualquer vazamento.
- **Rotação com janela dupla:** o segredo novo passa a valer antes do antigo morrer; apps recarregam; depois o antigo é revogado. Sem janela, rotação vira queda.
- **Stack-aware (regra 3 do auditor):** não recomendar Vault para CLI local nem AWS Secrets Manager para projeto Vercel+Supabase. Escolher a ferramenta que a stack já tem.

### Hierarquia de soluções por contexto

| Solução | Quando usar | Anti-uso |
|---|---|---|
| Variáveis de ambiente do provedor (Vercel, Netlify, Railway, Supabase Edge secrets) | App pequeno/médio em PaaS | Não tem rotação automática nem audit de leitura |
| Doppler / Infisical | Time pequeno, vários ambientes, sincroniza para PaaS | Mais um fornecedor crítico |
| AWS Secrets Manager / GCP Secret Manager / Azure Key Vault | Já está na nuvem; rotação nativa para bancos gerenciados | Lock-in |
| HashiCorp Vault / OpenBao | Segredo dinâmico (DB, cloud), transit encryption, PKI | Exige HA + DR; overkill em projeto pequeno |
| KMS gerenciado (AWS/GCP/Azure) | Chaves de criptografia, envelope encryption | Não é cofre de segredo arbitrário |
| HSM (CloudHSM, Key Vault Premium) | FIPS 140-2/3 nível 3, assinatura de releases, exigência regulatória | Caro, só quando exigido |
| SOPS + age/KMS | Segredo encriptado dentro do git (GitOps) | Sem rotação automática nem audit de leitura |

### Conceitos

- **Envelope encryption:** o dado é cifrado por uma DEK (Data Encryption Key) descartável; a DEK é cifrada por uma KEK que mora no KMS/HSM e nunca sai de lá.
- **Workload identity / OIDC federation:** GitHub Actions, Kubernetes ServiceAccount, EC2/GCE metadata trocam um token assinado por credencial temporária de nuvem. Nomes: IRSA / EKS Pod Identity (AWS), GKE Workload Identity, Azure Workload Identity.
- **Dynamic secrets:** Vault gera usuário de banco sob demanda com TTL; expira e some sozinho.
- **Break-glass:** procedimento de emergência para recuperar acesso se o cofre cair, com chaves divididas entre N pessoas (Shamir no unseal do Vault).

## O que procurar no código

```bash
# Secret manager em uso?
rg -l '@aws-sdk/client-secrets-manager|@google-cloud/secret-manager|node-vault|hvac|@doppler|infisical|azure/keyvault' .
ls .sops.yaml doppler.yaml .infisical.json 2>/dev/null

# Chave estática de nuvem no CI (deveria ser OIDC)
rg -n 'AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GOOGLE_APPLICATION_CREDENTIALS|AZURE_CLIENT_SECRET' .github/workflows .gitlab-ci.yml
rg -n 'id-token:\s*write|aws-actions/configure-aws-credentials|role-to-assume|google-github-actions/auth' .github/workflows

# Mesmo segredo em staging e prod
diff <(grep -v '^#' .env.staging | cut -d= -f1,2) <(grep -v '^#' .env.production | cut -d= -f1,2)   # só local; nunca imprimir valores no relatório

# Secret zero hardcoded (token do cofre no código/Dockerfile)
rg -n 'VAULT_TOKEN\s*=|hvs\.[A-Za-z0-9]{20,}|DOPPLER_TOKEN\s*=|dp\.st\.' .

# Criptografia com chave em variável de ambiente (sem KMS)
rg -n 'createCipheriv\(.*process\.env|Fernet\(os\.environ|AES\.new\(.*environ' .

# Infra como código: rotação e KMS
rg -n 'enable_key_rotation|rotation_rules|aws_secretsmanager_secret_rotation|kms_key_id|customer_managed' -g '*.tf'

# Assinatura de artefatos
rg -n 'cosign sign|sigstore|slsa-github-generator' .github/workflows
```

Sinais: arquivo `.env.production` com mesmos valores de `.env.staging`; `Dockerfile` com `ENV DATABASE_URL=...`; `GOOGLE_APPLICATION_CREDENTIALS` apontando para JSON commitado; chave de criptografia com nome `ENCRYPTION_KEY` lida direto do ambiente para cifrar dados pessoais em volume.

## Checks com severidade

| Check | Severidade |
|---|---|
| Bootstrap secret (Secret Zero: token do Vault/Doppler, chave mestra) hardcoded em código, imagem ou repo | ALTO (CRÍTICO se versionado — ver `secrets.md`) |
| Segredos compartilhados entre staging e produção | ALTO |
| Service account / CI com credencial de longa duração quando workload identity está disponível (IRSA, GKE Workload Identity, GitHub OIDC) | ALTO |
| Chave de assinatura de releases/binários fora de HSM ou KMS | ALTO |
| Rotação automática ausente para segredos de longa duração (DB, API keys de terceiros) | MÉDIO |
| Sem KMS / sem encryption-at-rest customer-managed quando há dado sensível em volume | MÉDIO |
| Vault / Secret Manager sem audit log de LEITURA | MÉDIO |
| Acesso a segredos por wildcard (`secretsmanager:*`, policy `path "*"`) | MÉDIO |
| Mesma chave KMS para tudo (blast radius único) | MÉDIO |
| Rotação sem janela dupla (troca causa queda) | MÉDIO |
| Key rotation do KMS desabilitada | BAIXO |
| Break-glass e backup do cofre não documentados/testados | BAIXO (MÉDIO se o cofre é ponto único de falha) |
| Artefatos publicados sem assinatura (Cosign + Rekor) | BAIXO |

Cadência de referência: chaves de API ≤ 90 dias (ITEM 4 de `ai-vibe-coding.md`), certificados públicos via ACME automático (ver `tls-certificados.md`).

## Padrão correto

```yaml
# .github/workflows/deploy.yml — sem AWS_ACCESS_KEY_ID guardada
permissions:
  id-token: write   # permite pedir token OIDC
  contents: read
steps:
  - uses: aws-actions/configure-aws-credentials@v4
    with:
      role-to-assume: arn:aws:iam::123456789012:role/deploy-producao
      aws-region: sa-east-1
```
```ts
// Ler do cofre no boot, com cache curto; nada em disco
const segredo = await clienteSecretsManager.send(
  new GetSecretValueCommand({ SecretId: 'producao/banco' })
);
```
Stack Vercel + Supabase: variáveis de ambiente separadas por ambiente no painel do Vercel (Production ≠ Preview ≠ Development), segredos de Edge Functions via `supabase secrets set`, chaves diferentes por ambiente e rotação agendada no calendário.

## Antipadrões

- Secret zero como variável de ambiente de longa duração quando há workload identity.
- `AWS_ACCESS_KEY_ID` em GitHub Secrets quando OIDC federation está disponível.
- Rotação manual "quando der" — sem cadência forçada, ninguém roda.
- Mesma chave KMS para todos os dados e ambientes.
- Segredo no log ("conectando com senha=...") — scrub no logger.
- Cofre opcional: se o app sobe sem o cofre, alguém vai usar `.env` em produção.
- Sem audit de leitura: o atacante lê o segredo e ninguém vê.
- Usar a mesma chave de API de terceiros (Stripe, OpenAI) em teste e produção.

## Como explicar ao usuário leigo

- **Secret manager / cofre** [um serviço que guarda as senhas do sistema trancadas e registra quem pegou cada uma] — é o cofre do banco com livro de visitas, em vez de deixar a senha num post-it na gaveta.
- **Rotação** [trocar as senhas de tempos em tempos, automaticamente] — como trocar o segredo do portão a cada estação: quem copiou a antiga fica do lado de fora.
- **Workload identity** [o servidor prova quem ele é pelo "crachá" da própria nuvem, sem precisar guardar senha] — é o funcionário que entra pela biometria em vez de carregar uma chave que pode perder.
- **Separar staging e produção** [ambiente de testes e ambiente real com senhas diferentes] — é ter uma chave da casa de praia diferente da chave de casa: perder uma não abre a outra.
- **KMS / envelope encryption** [uma chave mestra guardada em hardware que tranca as chaves do dia a dia] — é o cadeado mestre do prédio que tranca o chaveiro com as chaves de cada sala.

## Fontes

- Estudo-base 03, domínio Secret Management avançado (hierarquia de soluções, checks, antipadrões)
- NIST SP 800-57 (Key Management); NIST SP 800-207 (Zero Trust)
- OWASP Secrets Management Cheat Sheet
- AWS KMS e AWS Secrets Manager docs (envelope encryption, rotação); GCP Cloud KMS e Secret Manager docs; HashiCorp Vault docs (dynamic secrets, transit, PKI, Shamir)
- GitHub Actions docs (OpenID Connect com provedores de nuvem); SPIFFE/SPIRE specs
- Sigstore / Cosign docs (assinatura e transparency log Rekor)
- `references/ai-vibe-coding.md` itens 3, 4, 23

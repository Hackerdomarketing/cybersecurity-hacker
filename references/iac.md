# IaC — Infraestrutura como Código

> Consultado por: auditor-conformidade. Fonte: estudo-base 07 (domínio IaC) + HashiCorp Terraform docs, OpenTofu, Pulumi, AWS CDK/CloudFormation, Checkov/Trivy/OPA (tfsec foi incorporado ao Trivy), CIS Benchmarks. Fatos de versão revisados em 2026-12-12.

## Princípio operacional

**Sem IaC, segurança em cloud é teatro.** Mudança manual pelo console gera drift (diferença entre o que está escrito e o que existe), zero auditoria e recuperação de desastre impossível. Toda infraestrutura de produção deve estar em código, revisada por PR e validada por política automática.

**Stack-aware:** não sugerir Terraform para quem usa Pulumi, nem Checkov para Ansible.

| Ferramenta | Linguagem | Onde fica o estado / segredo |
|---|---|---|
| Terraform / OpenTofu | HCL | `terraform.tfstate` (backend S3/GCS/Azure/HCP Terraform). Terraform usa licença BSL desde 1.6 (código-fonte aberto à leitura, uso comercial com restrições); OpenTofu é o fork sob MPL-2.0, com criptografia de state nativa (`encryption {}`) (fontes oficiais conferidas em 2026-12-12: https://raw.githubusercontent.com/hashicorp/terraform/main/LICENSE , https://raw.githubusercontent.com/opentofu/opentofu/main/LICENSE , https://opentofu.org/docs/language/state/encryption/) |
| Pulumi | TS/Python/Go/C# | Pulumi Cloud ou backend próprio; secrets com `--secret` |
| CloudFormation / CDK | YAML/JSON, TS/Python | Gerenciado pela AWS; parâmetros via SSM/Secrets Manager |
| Ansible | YAML | Sem state; segredos via `ansible-vault` |

## O que procurar no código (sinais concretos)

- Pastas: `terraform/`, `infra/`, `pulumi/`, `cdk/`, `cloudformation/`, `ansible/`, arquivos `*.tf`, `Pulumi.*.yaml`, `cdk.json`, `template.yaml`, `playbook.yml`.
- **State:** `terraform.tfstate` ou `*.tfstate.backup` commitado no git; ausência de bloco `backend` (= state local); `backend "s3"` sem `encrypt = true` ou sem trava de state (`use_lockfile = true`; o argumento `dynamodb_table` é legado — ver abaixo).
- **Segredos:** `password = "..."`, `access_key`, `secret_key`, `token` literais em `.tf`/`.tfvars`; `*.tfvars` com valores reais no git; `output` com senha sem `sensitive = true`; `variable` de senha sem `sensitive = true`; Pulumi config sem `secure:`.
- **Módulos:** `module "x" { source = "git::https://..." }` sem `?ref=<tag ou SHA>`; módulo de registry sem `version`; módulo de autor desconhecido; `provisioner "local-exec"` / `remote-exec` em módulo de terceiro.
- **Providers:** ausência de `required_providers` com versão pinada; ausência de `.terraform.lock.hcl` no git.
- **IAM:** `"Action": "*"`, `"Resource": "*"`, `actions = ["*"]`, `AdministratorAccess` em role de aplicação ou de CI.
- **Rede/armazenamento:** `aws_s3_bucket_public_access_block` ausente ou com `block_public_acls = false`; `acl = "public-read"`; security group `0.0.0.0/0` em porta 22/3389/5432/3306; RDS `publicly_accessible = true`; `storage_encrypted = false`.
- **Proteção:** recursos críticos (banco, bucket de backup) sem `lifecycle { prevent_destroy = true }` / `deletion_protection = true`.
- **CI:** workflow que roda `terraform apply -auto-approve` em push para `main` sem plan revisado; credencial de CI com conta root/admin; ausência de Checkov/Trivy (`trivy config`)/terrascan/tflint. **tfsec** ainda aparece em pipelines antigos: o repositório oficial informa que foi incorporado ao Trivy e orienta migrar (fonte oficial conferida em 2026-12-12: https://github.com/aquasecurity/tfsec ). Se achar `tfsec` ou `aquasecurity/tfsec-action` no CI, sugerir `trivy config` / `aquasecurity/trivy-action`.

## Checks com severidade (CRÍTICO/ALTO/MÉDIO/BAIXO)

| Severidade | Check |
|---|---|
| CRÍTICO | State com segredos em texto plano acessível (git, bucket público, backend sem criptografia) |
| CRÍTICO | Credencial hardcoded em `.tf`/`.tfvars`/Pulumi config |
| CRÍTICO | IAM com `*` em Action e Resource em role de aplicação ou CI |
| ALTO | State em backend local (sem lock, sem backup, risco em time) |
| ALTO | Backend de state sem criptografia em repouso ou com acesso amplo |
| ALTO | Módulo de fonte não verificada / sem pin de versão (supply chain) |
| ALTO | `apply` automático em `main` sem aprovação humana em infra produtiva |
| ALTO | `public_access_block` desabilitado em S3 / bucket público |
| ALTO | Banco ou porta administrativa exposta para `0.0.0.0/0` |
| MÉDIO | Sem lock de state (S3 `use_lockfile`, DynamoDB legado, ou backend com lock nativo) |
| BAIXO | Backend S3 do **Terraform** ainda em `dynamodb_table` (deprecated, será removido numa versão futura; migrar para `use_lockfile = true`, exige Terraform 1.10+). No **OpenTofu** o DynamoDB não está deprecated (fontes oficiais conferidas em 2026-12-12: https://developer.hashicorp.com/terraform/language/backend/s3 e https://opentofu.org/docs/language/settings/backends/s3/) |
| MÉDIO | Sem `terraform plan` no CI antes do apply (plan não comentado no PR) |
| MÉDIO | Sem Checkov/Trivy/terrascan/OPA no CI (tfsec = legado, migrar para Trivy) |
| MÉDIO | Variável/output sensível sem `sensitive = true` (vaza em log) |
| MÉDIO | Mesmo backend para dev/staging/prod (estado não isolado) |
| MÉDIO | Sem drift detection periódico |
| MÉDIO | Recursos críticos sem `prevent_destroy` / `deletion_protection` |
| BAIXO | Providers sem versão pinada / `.terraform.lock.hcl` fora do git |
| BAIXO | Provider AWS preso em major antigo (`~> 5.0`) sem plano de upgrade: a major atual é a 6.x (6.0 GA em 2025-06-18; última versão conferida em 2026-12-12: v6.75.0). Subir major exige ler o guia de upgrade, pois há breaking changes (fontes oficiais: https://www.hashicorp.com/blog/terraform-aws-provider-6-0-now-generally-available e https://github.com/hashicorp/terraform-provider-aws/releases) |
| BAIXO | Sem `fmt`/`validate`/`tflint` em pre-commit |
| BAIXO | Sem estimativa de custo no PR (Infracost) |
| BAIXO | Módulos críticos sem teste (terratest) |

Lembrete de fronteira: segredo hardcoded no código da aplicação é do `auditor-seguranca`; segredo em state/`.tf` é deste auditor.

## Padrão correto (trecho curto)

```hcl
terraform {
  required_version = ">= 1.10"   # use_lockfile exige Terraform 1.10+

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"         # major atual do provider AWS é a 6.x
    }
  }

  backend "s3" {
    bucket       = "empresa-tfstate-prod"
    key          = "prod/terraform.tfstate"
    region       = "sa-east-1"
    encrypt      = true
    use_lockfile = true          # trava nativa no S3; dynamodb_table está deprecated
  }
}

variable "db_password" {
  type      = string
  sensitive = true               # vem do Secrets Manager/CI, nunca do .tf
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.1.2"              # exemplo; fixar a versão exata ou faixa estreita
}

resource "aws_db_instance" "main" {
  storage_encrypted   = true
  publicly_accessible = false
  deletion_protection = true

  lifecycle {
    prevent_destroy = true
  }
}
```
(Sintaxe HCL: dentro de um bloco `{ }` cada argumento vai em linha própria, sem vírgula; vírgulas só existem dentro de objetos/listas como `aws = { source = "...", version = "..." }`. Uma linha como `variable "x" { type = string, sensitive = true }` é HCL inválido.)

Em OpenTofu, o mesmo backend funciona e dá para cifrar o próprio state no repositório de IaC com `encryption {}` (AES-GCM + KMS/PBKDF2) — fonte oficial conferida em 2026-12-12: https://opentofu.org/docs/language/state/encryption/ .
Migração de locking: durante a transição os dois argumentos (`use_lockfile` e `dynamodb_table`) podem coexistir; depois remover `dynamodb_table` (fonte oficial conferida em 2026-12-12: https://developer.hashicorp.com/terraform/language/backend/s3).
`.gitignore`: `*.tfstate`, `*.tfstate.*`, `.terraform/`, `*.tfvars` (exceto `*.tfvars.example`).

## Antipadrões

- Metade da infra no console, metade no Terraform → drift permanente, auditoria impossível.
- State local no laptop de uma pessoa, sem backup → perdeu o arquivo, perdeu o controle.
- `terraform apply` direto em produção, sem PR.
- Módulo copiado do GitHub sem revisão (pode ter `local-exec` malicioso).
- Output com senha sem `sensitive = true` → aparece no log do CI.
- CI com chave de administrador da conta inteira.
- Usar variável para alternar ambiente no mesmo state em vez de backends separados.

## Como explicar ao usuário leigo

- **IaC** [a infraestrutura descrita em arquivos de texto, em vez de cliques no painel] → planta da casa: dá para reconstruir igual, e se alguém mexer sem planta, ninguém sabe o que mudou.
- **State** [o arquivo onde a ferramenta anota tudo que criou, inclusive senhas] → o caderno do mestre de obras com as chaves de todas as portas; se cair na rua, qualquer um entra.
- **Drift** [diferença entre o que está escrito e o que existe de verdade] → a planta diz parede, mas alguém abriu uma porta sem avisar.
- **Módulo de terceiro** [pedaço de infraestrutura pronto feito por outra pessoa] → comprar uma porta pronta: precisa ver se não vem com chave extra escondida.
- **IAM com `*`** [permissão para fazer tudo em tudo] → dar a chave-mestra do prédio ao entregador de pizza.
- **Policy as Code (Checkov/OPA)** [robô que confere a planta antes da obra] → fiscal que barra a obra se faltar extintor.

## Fontes

- Estudo-base 07 — domínio IaC (checks operacionais e antipadrões)
- HashiCorp Terraform docs — Backends (S3: `use_lockfile`, `dynamodb_table` deprecated), State, Sensitive Data in State, Module Sources (developer.hashicorp.com/terraform/language/backend/s3)
- OpenTofu docs (opentofu.org) — criptografia de state nativa (https://opentofu.org/docs/language/state/encryption/), licença MPL-2.0 (LICENSE no repositório opentofu/opentofu); conferidos em 2026-12-12. Versão em que a criptografia entrou: [conferir na fonte oficial] (a página de docs não informa)
- Terraform AWS provider 6.0 (hashicorp.com/blog/terraform-aws-provider-6-0-now-generally-available)
- Pulumi docs — Secrets & Configuration
- AWS CDK / CloudFormation security best practices
- Checkov, Trivy (sucessor do tfsec: github.com/aquasecurity/tfsec), terrascan, OPA/Conftest, Sentinel
- CIS Benchmarks (AWS/GCP/Azure), AWS Well-Architected — Security Pillar

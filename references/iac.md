# IaC — Infraestrutura como Código

> Consultado por: auditor-conformidade. Fonte: estudo-base 07 (domínio IaC) + HashiCorp Terraform docs, OpenTofu, Pulumi, AWS CDK/CloudFormation, Checkov/tfsec/OPA, CIS Benchmarks.

## Princípio operacional

**Sem IaC, segurança em cloud é teatro.** Mudança manual pelo console gera drift (diferença entre o que está escrito e o que existe), zero auditoria e recuperação de desastre impossível. Toda infraestrutura de produção deve estar em código, revisada por PR e validada por política automática.

**Stack-aware:** não sugerir Terraform para quem usa Pulumi, nem Checkov para Ansible.

| Ferramenta | Linguagem | Onde fica o estado / segredo |
|---|---|---|
| Terraform / OpenTofu | HCL | `terraform.tfstate` (backend S3/GCS/Azure/TF Cloud) |
| Pulumi | TS/Python/Go/C# | Pulumi Cloud ou backend próprio; secrets com `--secret` |
| CloudFormation / CDK | YAML/JSON, TS/Python | Gerenciado pela AWS; parâmetros via SSM/Secrets Manager |
| Ansible | YAML | Sem state; segredos via `ansible-vault` |

## O que procurar no código (sinais concretos)

- Pastas: `terraform/`, `infra/`, `pulumi/`, `cdk/`, `cloudformation/`, `ansible/`, arquivos `*.tf`, `Pulumi.*.yaml`, `cdk.json`, `template.yaml`, `playbook.yml`.
- **State:** `terraform.tfstate` ou `*.tfstate.backup` commitado no git; ausência de bloco `backend` (= state local); `backend "s3"` sem `encrypt = true` ou sem `dynamodb_table`/`use_lockfile`.
- **Segredos:** `password = "..."`, `access_key`, `secret_key`, `token` literais em `.tf`/`.tfvars`; `*.tfvars` com valores reais no git; `output` com senha sem `sensitive = true`; `variable` de senha sem `sensitive = true`; Pulumi config sem `secure:`.
- **Módulos:** `module "x" { source = "git::https://..." }` sem `?ref=<tag ou SHA>`; módulo de registry sem `version`; módulo de autor desconhecido; `provisioner "local-exec"` / `remote-exec` em módulo de terceiro.
- **Providers:** ausência de `required_providers` com versão pinada; ausência de `.terraform.lock.hcl` no git.
- **IAM:** `"Action": "*"`, `"Resource": "*"`, `actions = ["*"]`, `AdministratorAccess` em role de aplicação ou de CI.
- **Rede/armazenamento:** `aws_s3_bucket_public_access_block` ausente ou com `block_public_acls = false`; `acl = "public-read"`; security group `0.0.0.0/0` em porta 22/3389/5432/3306; RDS `publicly_accessible = true`; `storage_encrypted = false`.
- **Proteção:** recursos críticos (banco, bucket de backup) sem `lifecycle { prevent_destroy = true }` / `deletion_protection = true`.
- **CI:** workflow que roda `terraform apply -auto-approve` em push para `main` sem plan revisado; credencial de CI com conta root/admin; ausência de Checkov/tfsec/Trivy/terrascan/tflint.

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
| MÉDIO | Sem lock de state (DynamoDB / lockfile / backend com lock) |
| MÉDIO | Sem `terraform plan` no CI antes do apply (plan não comentado no PR) |
| MÉDIO | Sem Checkov/tfsec/terrascan/OPA no CI |
| MÉDIO | Variável/output sensível sem `sensitive = true` (vaza em log) |
| MÉDIO | Mesmo backend para dev/staging/prod (estado não isolado) |
| MÉDIO | Sem drift detection periódico |
| MÉDIO | Recursos críticos sem `prevent_destroy` / `deletion_protection` |
| BAIXO | Providers sem versão pinada / `.terraform.lock.hcl` fora do git |
| BAIXO | Sem `fmt`/`validate`/`tflint` em pre-commit |
| BAIXO | Sem estimativa de custo no PR (Infracost) |
| BAIXO | Módulos críticos sem teste (terratest) |

Lembrete de fronteira: segredo hardcoded no código da aplicação é do `auditor-seguranca`; segredo em state/`.tf` é deste auditor.

## Padrão correto (trecho curto)

```hcl
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
  backend "s3" {
    bucket         = "empresa-tfstate-prod"
    key            = "prod/terraform.tfstate"
    region         = "sa-east-1"
    encrypt        = true
    dynamodb_table = "tf-locks"   # ou use_lockfile = true em versões recentes [conferir na fonte oficial]
  }
}
variable "db_password" { type = string, sensitive = true }   # vem do Secrets Manager/CI, nunca do .tf
module "vpc" { source = "terraform-aws-modules/vpc/aws", version = "5.1.2" }
resource "aws_db_instance" "main" {
  storage_encrypted   = true
  publicly_accessible = false
  deletion_protection = true
  lifecycle { prevent_destroy = true }
}
```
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
- HashiCorp Terraform docs — Backends, State, Sensitive Data in State, Module Sources (developer.hashicorp.com)
- OpenTofu docs (opentofu.org) — inclui criptografia de state nativa [conferir versão]
- Pulumi docs — Secrets & Configuration
- AWS CDK / CloudFormation security best practices
- Checkov, tfsec/Trivy, terrascan, OPA/Conftest, Sentinel
- CIS Benchmarks (AWS/GCP/Azure), AWS Well-Architected — Security Pillar

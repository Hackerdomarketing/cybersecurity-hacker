# FinOps (custo é problema de engenharia)

> Consultado por: auditor-operacao. Fonte: estudo-base 02 + FinOps Foundation Framework (finops.org), AWS Well-Architected (Cost Optimization / Reliability), documentação de AWS Tag Policies, AWS Cost Anomaly Detection, GCP Recommender.

## Princípio operacional

**Custo cloud é problema de engenharia, não só de financeiro.** Quem escolhe instância, região, retenção de log e quantidade de réplicas é o código e a infraestrutura — então a fatura também é. A FinOps Foundation organiza o trabalho em 3 fases:

1. **Inform** — saber quanto custa e de quem é (tags, allocation, dashboard).
2. **Optimize** — reduzir desperdício (right-sizing, reservas, spot, tiering, limpeza).
3. **Operate** — manter isso contínuo (budgets, alertas, anomalia, revisão periódica).

FinOps **não é "budget cop"**: o objetivo é gastar com consciência, não travar inovação nem cortar redundância.

**Custo de API de IA** (Anthropic, OpenAI, Gemini etc.) está detalhado em `ai-vibe-coding.md` — ITEM 14. Este arquivo cobre custo de infraestrutura cloud; não duplicar aqui.

## O que procurar no código

**Tagging em IaC:**
- Terraform AWS: bloco `default_tags` no `provider "aws"`; `tags = {...}` nos recursos. Procurar chaves `Environment`, `Team`, `CostCenter`, `Service` (ou equivalentes consistentes)
- GCP: `labels = {...}`; Azure: `tags = {...}`
- Recursos sem `tags`/`labels` → contar proporção; nomes de tag inconsistentes (`env` vs `Environment` vs `environment`) → allocation quebrada
- Enforcement: `aws_organizations_policy` com `type = "TAG_POLICY"`, `azurerm_policy_assignment`, regras `checkov`/`tflint` para tags obrigatórias

**Budget e anomalia:**
- `aws_budgets_budget` (com `notification`), `aws_ce_anomaly_monitor` + `aws_ce_anomaly_subscription`
- GCP: `google_billing_budget`; Azure: `azurerm_consumption_budget_*`
- Ausência no repositório → **VALIDAÇÃO HUMANA** (pode estar configurado só no console)

**Egress e região:**
- Recursos de um mesmo fluxo em regiões diferentes (ex: app em `us-east-1`, banco em `sa-east-1`)
- `aws_nat_gateway` com tráfego pesado para S3/DynamoDB sem `aws_vpc_endpoint` (gateway endpoint)
- CDN ausente servindo arquivos grandes direto do bucket

**Storage e retenção:**
- `aws_s3_bucket_lifecycle_configuration` ausente em buckets de logs/uploads; GCS `lifecycle_rule`
- Retenção de logs infinita: `aws_cloudwatch_log_group` sem `retention_in_days`
- Snapshots: `aws_ebs_snapshot`/`aws_db_snapshot` manuais sem expiração; `aws_dlm_lifecycle_policy` ausente

**Recursos órfãos (sinais estáticos):**
- `aws_ebs_volume` não referenciado por `aws_volume_attachment`
- `aws_lb`/`aws_lb_target_group` sem `aws_lb_target_group_attachment` nem ASG associado
- `aws_eip` sem associação

**Compute e escala:**
- Instâncias grandes fixas (`instance_type = "*.4xlarge"`+) em ambiente `dev`/`staging`
- Kubernetes: `HorizontalPodAutoscaler`, `VerticalPodAutoscaler` ausentes; `resources.requests/limits` ausentes
- Workloads tolerantes a interrupção (batch, CI runners) sem Spot/Preemptible (`spot_price`, `capacity_type = "SPOT"`, `preemptible = true`)

**Custo de observabilidade:** cardinalidade alta e logs verbosos em produção também são custo — ver `observabilidade.md`.

## Checks com severidade

| Check | Severidade |
|---|---|
| Tagging inconsistente ou ausente em recursos cloud | MÉDIO |
| Budget alerts ausentes | MÉDIO |
| Anomaly detection ausente na conta cloud | MÉDIO |
| Egress costs não monitorados (tráfego entre regiões, NAT sem VPC endpoint) | MÉDIO |
| Tag policy sem enforcement | BAIXO |
| Dashboard de custo inacessível ao time de engenharia | BAIXO |
| Custo por feature/produto não rastreado (allocation) | BAIXO |
| Showback/chargeback ausente (quando há várias equipes) | BAIXO |
| Reserved Instances / Savings Plans não analisados | BAIXO (custo, não risco) |
| Spot/Preemptible não usado em workloads tolerantes | BAIXO |
| Right-sizing não roda regularmente | BAIXO |
| Storage tiering / lifecycle ausente; logs com retenção infinita | BAIXO |
| EBS órfãos, snapshots antigos, LBs sem target, EIPs soltos | BAIXO |
| K8s sem HPA/VPA ou sem requests/limits | BAIXO |
| Unit economics não calculados ($ por usuário ativo, $ por transação) | BAIXO |

FinOps quase nunca é CRÍTICO por si só. A exceção vem de custo **explorável por terceiros** (endpoint de LLM aberto, chave de API exposta) — esses são classificados pelo ITEM 14 de `ai-vibe-coding.md`.

## Padrão correto

Tags padrão + budget com alerta + detecção de anomalia (Terraform, AWS):
```hcl
provider "aws" {
  default_tags {
    tags = { Environment = "production", Team = "pagamentos", CostCenter = "produto-x", Service = "api-pedidos" }
  }
}

resource "aws_budgets_budget" "orcamento_mensal" {
  name         = "orcamento-mensal-producao"
  budget_type  = "COST"
  limit_amount = "500"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = ["financeiro@exemplo.com"]
  }
}

resource "aws_ce_anomaly_monitor" "monitor_servicos" {
  name              = "anomalia-por-servico"
  monitor_type      = "DIMENSIONAL"
  monitor_dimension = "SERVICE"
}
```

Retenção de logs com prazo:
```hcl
resource "aws_cloudwatch_log_group" "api" {
  name              = "/app/api"
  retention_in_days = 30
}
```

## Antipadrões

- Otimizar custo de produção em horário de pico (perde performance justamente quando importa)
- Cortar redundância para economizar — sai caro no próximo incidente (ver `disaster-recovery.md`)
- Bloquear inovação por custo — FinOps não é "budget cop"
- Descobrir o custo só quando chega a fatura (sem budget, sem anomalia)
- Tags livres, cada um escreve de um jeito — impossível saber quem gastou

## Como explicar ao usuário leigo

- **Budget alert e anomaly detection** [um aviso automático quando o gasto passa de um limite, e outro quando o gasto foge do padrão, mesmo abaixo do limite]. Analogia: o aviso do banco "sua fatura passou de R$ 2.000" e o alerta "compra estranha às 3h da manhã em outro país". O primeiro protege o orçamento; o segundo pega o problema enquanto ainda é pequeno.
- **Tagging** [colocar etiquetas em cada recurso da nuvem dizendo de qual produto e de qual equipe ele é]. Analogia: etiquetar as caixas numa mudança. Sem etiqueta, você sabe que pagou o caminhão inteiro, mas não sabe quanto foi da cozinha e quanto foi do quarto.
- **Egress** [o valor cobrado quando dados saem da nuvem ou passam de uma região para outra]. Analogia: pedágio — guardar na garagem é barato, mas cada viagem entre cidades paga taxa, e ninguém percebe até somar o mês.

## Fontes

- Estudo-base 02 — Família Operação & Confiabilidade (fonte primária desta referência)
- FinOps Foundation Framework (finops.org) — fases Inform, Optimize, Operate
- AWS Well-Architected Framework — pilar Cost Optimization (e Reliability, para o antipadrão "cortar redundância")
- AWS Tag Policies, AWS Budgets, AWS Cost Anomaly Detection; GCP Recommender; Azure Policy (citados no bundle como ferramentas de referência)
- Relacionado: `ai-vibe-coding.md` ITEM 14 (custo de API de IA), `observabilidade.md` (custo de cardinalidade e logs)

# Disaster Recovery (≠ Backup)

> Consultado por: auditor-operacao. Fonte: estudo-base 02 + AWS Well-Architected (pilar Reliability, whitepaper de estratégias de DR), Azure Architecture Center, GCP Cloud Architecture Center.

## Princípio operacional

**Backup é cópia. DR é a capacidade de voltar a operar.** Dá para ter backup perfeito e DR péssimo — por exemplo, backup guardado no mesmo data center (ou na mesma conta cloud) que caiu ou foi invadido.

Dois números governam tudo e devem ser definidos **por serviço** (triangulado: AWS WA, Azure, GCP — Ouro):
- **RTO** (Recovery Time Objective): quanto tempo o serviço pode ficar fora do ar.
- **RPO** (Recovery Point Objective): quanto de dados (medido em tempo) pode ser perdido.

A estratégia de DR deve ser escolhida a partir desses números, não por default:

| Estratégia | RTO | RPO | Custo |
|---|---|---|---|
| Backup & Restore | horas-dias | horas | $ |
| Pilot Light | minutos-horas | minutos | $$ |
| Warm Standby | minutos | segundos-minutos | $$$ |
| Multi-site Active/Active | segundos | quase zero | $$$$ |

Backup que nunca foi restaurado é **confiança falsa** — não conta como backup.

## O que procurar no código

**Documentação de DR (positivo se existir e tiver data recente):**
- Arquivos: `DR-PLAN.md`, `DISASTER-RECOVERY.md`, `docs/dr/`, `docs/runbooks/restore*.md`, `BACKUP.md`
- grep: `RTO|RPO|recovery time|recovery point|game ?day|failover`
- Registros de teste: `docs/gameday/`, `restore-test-*.md`, CI job de restore

**Backup em IaC (Terraform / CloudFormation / Pulumi / CDK):**
- AWS: `aws_backup_plan`, `aws_backup_vault`, `aws_backup_vault_lock_configuration`, `aws_db_instance.backup_retention_period`, `aws_s3_bucket_object_lock_configuration`, `aws_s3_bucket_replication_configuration`, `aws_rds_global_cluster`
- GCP: `google_sql_database_instance.settings.backup_configuration`, `google_storage_bucket.retention_policy`
- Azure: `azurerm_backup_policy_vm`, `azurerm_recovery_services_vault` com `immutability`
- `backup_retention_period = 0` ou ausente → sem backup automático
- Destino do backup: comparar `provider` / `account_id` / `assume_role` do vault de backup com o de produção. Mesmo account_id → backup na mesma conta.

**Restore automatizado:**
- Workflows de CI (`.github/workflows/*restore*`, `*dr-test*`), scripts `scripts/restore*.sh`, `pg_restore` / `mysql <` em job agendado (`schedule:` / `cron`)

**Failover de DNS e réplicas:**
- `aws_route53_health_check` + `failover_routing_policy`; Cloudflare `cloudflare_load_balancer` com `fallback_pool_id` / `cloudflare_load_balancer_monitor`
- Replicação de banco: `replicate_source_db`, `read_replica`, `aws_rds_global_cluster`, Supabase/Neon read replicas em outra região

**Dependências de terceiros:**
- `package.json` / `requirements.txt` com SDKs críticos (`stripe`, `@auth0/*`, `@clerk/*`, `@supabase/*`, `twilio`, `resend`, `@sendgrid/*`, SDKs de LLM) sem seção correspondente no DR plan ("o que fazer se X cair")

**Plataformas gerenciadas (Vercel, Supabase, Firebase, Railway, Render):** muito do backup fica no painel e não no repositório. Se não há evidência no código → **VALIDAÇÃO HUMANA** (ex: "plano do Supabase inclui PITR? Já foi testado restore?").

## Checks com severidade

| Check | Severidade |
|---|---|
| Backup nunca testado (sem registro de restore) | CRÍTICO |
| Backups na mesma conta cloud de produção | CRÍTICO |
| Banco de produção sem backup automático configurado | CRÍTICO |
| RTO/RPO não documentados | ALTO |
| DR plan inexistente | ALTO |
| Failover nunca exercitado (> 90 dias sem game day) | ALTO |
| Backup mutável (sem Object Lock / Vault Lock / imutabilidade) | ALTO |
| Chave de criptografia do backup sem plano de recovery separado (mesma KMS/conta) | ALTO |
| DR plan escrito, mas runbook nunca executado por alguém que não o escreveu | MÉDIO |
| RTO/RPO documentados, mas sem monitoramento/alerta quando excedidos | MÉDIO |
| DNS failover não configurado (quando há mais de uma região/origem) | MÉDIO |
| Dependência de terceiros não mapeada (Stripe, Auth0, provedor de e-mail, LLM) | MÉDIO |
| Plano de comunicação ausente (status page, e-mail, redes) | MÉDIO |
| Replicação cross-region de banco/storage ausente quando o RTO/RPO exigem | MÉDIO |
| Recovery test automatizado mensal ausente | BAIXO |
| Estratégia de DR sem justificativa (escolhida por default) | BAIXO |

Multi-region **só se aplica** quando RTO/RPO ou contrato exigem. Projeto pequeno em região única com Backup & Restore testado está OK — registrar em "Domínios não-aplicáveis", não como achado.

## Padrão correto

Backup imutável em conta separada (Terraform, AWS):
```hcl
# Provider apontando para a CONTA DE BACKUP, não a de produção
resource "aws_backup_vault" "cofre_backup" {
  provider = aws.conta_backup
  name     = "cofre-backup-producao"
}

resource "aws_backup_vault_lock_configuration" "trava" {
  provider            = aws.conta_backup
  backup_vault_name   = aws_backup_vault.cofre_backup.name
  min_retention_days  = 30
  changeable_for_days = 3   # depois disso, ninguém (nem admin) apaga
}
```

Esqueleto mínimo de `DR-PLAN.md`:
```markdown
| Serviço | RTO | RPO | Estratégia | Último teste | Responsável |
|---|---|---|---|---|---|
| API de pedidos | 4h | 1h | Backup & Restore | 2026-10-15 | fulano |
## Se o Stripe cair: ...
## Se a conta AWS for comprometida: restaurar a partir da conta de backup ...
## Comunicação: status page + e-mail para clientes em até 30 min
```

## Antipadrões

- "Temos backup" sem nunca ter restaurado — confiança falsa
- DR plan num wiki que nunca foi executado
- Backups na mesma conta cloud de produção (comprometeu a conta = perdeu tudo, inclusive o backup)
- Documentar RTO/RPO mas não monitorar nem alertar quando excede
- Cortar redundância para economizar (ver `finops.md`, antipadrões)
- Backup criptografado com chave que só existe no ambiente que pode ser perdido

## Como explicar ao usuário leigo

- **Backup imutável em conta separada** [uma cópia dos dados guardada em outro "cofre", que nem o dono consegue apagar durante um período]. Analogia: guardar a escritura da casa num cofre de banco, não na gaveta da própria casa. Se a casa pegar fogo — ou um ladrão entrar — a escritura continua segura.
- **RTO e RPO** [RTO = quanto tempo o sistema pode ficar parado; RPO = quanto trabalho recente você aceita perder]. Analogia: num documento de Word, o RPO é de quanto em quanto tempo ele salva automaticamente (perder 5 minutos ou um dia inteiro?); o RTO é quanto tempo você leva para abrir o computador reserva e continuar.
- **Backup nunca testado** — analogia: um extintor que ninguém nunca conferiu. Você só descobre que está vazio no dia do incêndio.

## Fontes

- Estudo-base 02 — Família Operação & Confiabilidade (fonte primária desta referência)
- AWS Well-Architected Framework — Reliability Pillar; whitepaper "Disaster Recovery of Workloads on AWS" (estratégias Backup & Restore, Pilot Light, Warm Standby, Multi-site)
- Azure Architecture Center e GCP Cloud Architecture Center — RTO/RPO por serviço (triangulação Ouro no bundle)
- Relacionado: `incident-response.md` (comunicação e status page), `observabilidade.md` (alertas de RPO/RTO)

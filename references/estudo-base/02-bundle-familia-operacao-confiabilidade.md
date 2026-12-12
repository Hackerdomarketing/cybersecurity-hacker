# Estudo-base 02: Família Operação & Confiabilidade

**Última verificação: 2026-12-12 (correções pontuais; o restante reflete pesquisa de 2026-05)**

**Domínios cobertos:** Observabilidade profunda, Disaster Recovery, Incident Response, FinOps
**Fontes consultadas:** AWS Well-Architected (pilar Reliability + Operational Excellence), Google SRE Book, OpenTelemetry spec, FinOps Foundation Framework
**Tier predominante:** Ouro (especificações oficiais) + Prata (livros canônicos)

---

## Domínio: OBSERVABILIDADE PROFUNDA (≠ logs)

### Distinção fundamental (conhecimento tácito)

**Logs ≠ Métricas ≠ Traces ≠ Eventos.** A maioria das equipes confunde — esta skill DEVE explicar:

- **Logs:** texto/structured-data, alto volume, alto custo, busca ad-hoc. Bons para investigação pós-fato.
- **Métricas:** números agregados (counter, gauge, histogram), baixo custo, alta cardinalidade controlada. Bons para alertas e dashboards.
- **Traces:** propagação de request_id através de N serviços, mostra timing por span. Bons para "onde está lento?"
- **Eventos:** mudanças de estado discretas (deploy, scaling, config-change). Bons para correlação.

### Checks da família

- [ ] **Métricas RED ou USE** definidas para serviços críticos (Rate, Errors, Duration / Utilization, Saturation, Errors)
- [ ] **Quatro Golden Signals** do Google SRE (Latency, Traffic, Errors, Saturation)
- [ ] **Distributed tracing** com OpenTelemetry — propagação `traceparent` header
- [ ] **Request_id** propagado de ponta a ponta em logs estruturados
- [ ] **APM tool** configurado (Datadog/New Relic/Grafana Tempo+Loki) — não só `console.log`
- [ ] **SLOs definidos** — não só SLA com cliente. Ex: 99.9% requests < 300ms em janela 30d
- [ ] **Error budgets** rastreados — guia decisão de quando pausar releases
- [ ] **Alertas baseados em sintoma, não causa** (alertar latência alta, não "CPU > 80%")
- [ ] **Runbook anexado a cada alerta** — link para resolução
- [ ] **Cardinalidade de métricas** controlada (não usar user_id como label)
- [ ] **Sampling de traces** configurado em alto volume
- [ ] **Dashboards versionados** (Grafana JSON em git, não cliques manuais)
- [ ] **Synthetic monitoring** ativo (testes sintéticos de jornadas críticas)
- [ ] **Real User Monitoring (RUM)** no frontend
- [ ] **Profiling contínuo** em produção (Pyroscope, pprof) para serviços críticos

### Antipadrões críticos

❌ Vanity dashboards (bonito mas não actionable)
❌ Alertas que ninguém atende (alert fatigue)
❌ Tracing sem context propagation entre serviços
❌ Métricas só de aplicação, sem infra (ou vice-versa)
❌ Logs em txt livre dentro de JSON (`{"msg": "Failed: SQLError: relation x..."}`) — vira string opaca

---

## Domínio: DISASTER RECOVERY (≠ Backup)

### Distinção fundamental

**Backup ≠ DR.** Backup é cópia. DR é a capacidade de retomar operação. Você pode ter backup perfeito e DR péssimo (ex: backup em mesmo data-center que caiu).

### Estratégias por custo/RTO/RPO

| Estratégia | RTO | RPO | Custo |
|---|---|---|---|
| Backup & Restore | horas-dias | horas | $ |
| Pilot Light | minutos-horas | minutos | $$ |
| Warm Standby | minutos | segundos-minutos | $$$ |
| Multi-site Active/Active | segundos | quase-zero | $$$$ |

### Checks

- [ ] **RTO documentado** por serviço (tempo máximo aceitável de indisponibilidade)
- [ ] **RPO documentado** por serviço (perda máxima aceitável de dados em tempo)
- [ ] **Estratégia de DR escolhida e justificada** (não default por desconhecimento)
- [ ] **Failover testado nos últimos 90 dias** (game day)
- [ ] **Multi-region** se aplicável (≥ 2 regiões geograficamente distantes)
- [ ] **DNS failover** configurado (Route 53 health checks, Cloudflare Load Balancing)
- [ ] **Database replication** cross-region
- [ ] **Storage replication** cross-region (S3 CRR, etc)
- [ ] **Runbook de DR** escrito e testado por humano que NÃO escreveu
- [ ] **Plano de comunicação** (status page, email, redes sociais)
- [ ] **Dependências de terceiros** mapeadas (o que fazer se Stripe cair? Se Auth0 cair?)
- [ ] **Backup imutável** (S3 Object Lock, etc) — anti-ransomware
- [ ] **Recovery test** automatizado mensalmente em ambiente isolado
- [ ] **Chave de criptografia** de backup com plano de recovery separado

### Antipadrões críticos

❌ "Temos backup" sem nunca ter restaurado — confiança falsa
❌ DR plan no Confluence sem nunca ter sido executado
❌ Backups na mesma conta cloud do prod (compromisso da conta = perda total)
❌ Documentar RTO/RPO mas não monitorar nem alertar quando excede

---

## Domínio: INCIDENT RESPONSE

### Maturidade por níveis

1. **Nível 0:** "Quem viu primeiro arruma" — caos
2. **Nível 1:** On-call rotation com alertas
3. **Nível 2:** + Severity levels + Runbooks
4. **Nível 3:** + Blameless postmortems + Status page
5. **Nível 4:** + Incident commander dedicado + Chaos engineering proativo

### Checks

- [ ] **On-call rotation** definida (PagerDuty, Opsgenie, Squadcast)
- [ ] **Severity levels (SEV1-4)** documentados com critérios objetivos
- [ ] **Tempo de resposta por severidade** definido (SEV1 = 15min ack)
- [ ] **Incident commander** designado em incidentes SEV1/SEV2
- [ ] **War room channel** (Slack/Discord) auto-criado em SEV1
- [ ] **Status page pública** existe (status.empresa.com) — Statuspage, Atlassian, ou self-hosted
- [ ] **Comunicação com clientes** em SEV1/SEV2 dentro de 30min
- [ ] **Postmortem obrigatório** para SEV1 — escrito em ≤ 5 dias úteis
- [ ] **Postmortem blameless** — cultura, não opcional
- [ ] **Action items dos postmortems** rastreados em backlog (com SLA)
- [ ] **Métricas de incidente** acompanhadas: MTTD, MTTR, MTBF
- [ ] **Chaos engineering / GameDays** (trimestrais): comece em ambiente de teste/staging para ganhar confiança, mas a prática de referência executa experimentos controlados **em produção**, com raio de explosão pequeno, hipótese de estado estável, abort automático e aprovação do dono do serviço — "amostrar tráfego real é a única forma de capturar o caminho real das requisições" (conferido em 2026-12-12: https://principlesofchaos.org/). Staging sozinho não valida a produção
- [ ] **Plano de comunicação à ANPD e aos titulares em até 3 dias úteis** a partir do conhecimento de incidente que possa acarretar risco ou dano relevante (LGPD art. 48 diz apenas "prazo razoável, conforme definido pela autoridade nacional"; o prazo numérico vem da Resolução CD/ANPD nº 15/2024, arts. 6 e 9; comunicação preliminar permite completar as informações em até 20 dias úteis) (conferido em 2026-12-12: https://www.gov.br/anpd/pt-br/assuntos/incidente-de-seguranca e https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm). Detalhes em `references/lgpd.md`

### Antipadrões críticos

❌ Postmortem que vira "quem errou" (cultura blame) — destrói transparência
❌ Status page que sempre mostra "All Systems Operational" mesmo em incidente
❌ On-call sem rotação justa (mesmo dev sempre acionado)
❌ Não rastrear action items — incidentes repetem

---

## Domínio: FinOps

### Princípio operacional

**Custo cloud é problema de engenharia, não só de finance.** FinOps Foundation define 3 fases: Inform → Optimize → Operate.

### Checks

- [ ] **Tagging consistente** em todos os recursos (Environment, Team, CostCenter, Service)
- [ ] **Tag policy enforcement** (AWS Tag Policies, Azure Policy)
- [ ] **Budget alerts** configurados por conta/projeto
- [ ] **Anomaly detection** ativo (AWS Cost Anomaly Detection, GCP Recommender)
- [ ] **Dashboard de custo** acessível ao time de eng (não só finance)
- [ ] **Custo por feature/produto** rastreado (allocation)
- [ ] **Showback ou chargeback** por equipe quando aplicável
- [ ] **Reserved Instances / Savings Plans** analisados anualmente
- [ ] **Spot/Preemptible** usado em workloads tolerantes
- [ ] **Right-sizing** rodando regularmente (recomendações automáticas)
- [ ] **Egress costs** monitorados (sai caro entre regiões)
- [ ] **Storage tiering** (S3 Lifecycle, GCS Storage Classes)
- [ ] **Unused resources cleanup** (EBS órfãos, snapshots antigos, LBs sem target)
- [ ] **K8s HPA + VPA** configurados se aplicável
- [ ] **Unit economics** calculados ($ por usuário ativo, $ por transação)

### Antipadrões críticos

❌ Otimizar custo de produção em horário de pico (perde performance)
❌ Cortar redundância pra economizar (custa caro depois)
❌ Bloquear inovação por custo (FinOps não é budget cop)

---

## Fontes consultadas

- **AWS Well-Architected Framework** — Reliability Pillar + Operational Excellence Pillar
- **Google SRE Book** (Beyer, Jones, Petoff, Murphy) — capítulos 4 (SLOs) e 5 (Eliminating Toil)
- **Google SRE Workbook** — capítulo de Incident Response
- **OpenTelemetry Specification** v1.0+ (spec oficial em opentelemetry.io)
- **FinOps Foundation Framework** (finops.org)
- **PagerDuty Incident Response** (response.pagerduty.com)
- **ITIL 4** para conceitos de incident management

## Triangulação (claims com 3+ fontes)

| Claim | Fontes | Nível de certeza |
|---|---|---|
| Postmortems devem ser blameless | Google SRE Book, PagerDuty, Etsy Code-as-Craft blog | Prata (livro canônico + docs/blog de vendor; sem norma formal) |
| RED/USE são frameworks de métricas válidos | Tom Wilkie (Weaveworks), Brendan Gregg (Netflix), Datadog blog | Prata (autores de referência + blog de vendor) |
| RTO/RPO devem ser definidos por serviço | AWS WA, Azure Architecture Center, GCP Cloud Architecture | Ouro |
| Alertas em sintoma > causa | Google SRE Book, Datadog blog, Grafana Labs | Prata (livro canônico + blogs de vendor) |
| Status page pública é obrigatória em SaaS sério | Statuspage, Atlassian, Heroku Status, AWS Status — todos têm | Bronze (prática de mercado observada; "obrigatória" é convenção, não norma) |

## Status

- [x] Nível 1-3 + Nível 6 (síntese) executados
- [x] Correções pontuais de 2026-12-12 (prazo ANPD, chaos engineering, rótulos de tier) conferidas em fonte primária
- [ ] Nível 4 (escavação sistêmica em material de cada vendor) — deferido para `references/` da skill

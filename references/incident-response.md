# Incident Response

> Consultado por: auditor-operacao. Fonte: estudo-base 02 + Google SRE Book / SRE Workbook (Incident Response, Postmortem Culture), PagerDuty Incident Response (response.pagerduty.com), ITIL 4.

## Princípio operacional

Incidente sempre vai acontecer; o que muda é **quão rápido se percebe, quão organizado se responde e se a mesma falha volta**. Maturidade por níveis:

0. "Quem viu primeiro arruma" — caos
1. On-call rotation com alertas
2. + Severity levels + Runbooks
3. + Blameless postmortems + Status page
4. + Incident commander dedicado + Chaos engineering proativo

O auditor deve dizer em qual nível o projeto está e qual o próximo passo — não exigir nível 4 de um projeto solo.

Postmortem **blameless** (sem culpado) é triangulado como Ouro (Google SRE Book, PagerDuty, Etsy). Status page pública em SaaS é prática consolidada (bundle marca como "Ouro — prática consolidada", baseado em observação de mercado, não em norma).

## O que procurar no código

**Runbooks e processo:**
- Arquivos: `RUNBOOK.md`, `docs/runbooks/`, `docs/incident/`, `INCIDENT-RESPONSE.md`, `SEVERITY.md`, `ON-CALL.md`
- grep: `SEV ?[1-4]|severity level|incident commander|on-?call|escalation`

**On-call / paging:**
- Integrações: `pagerduty` (Terraform provider `PagerDuty/pagerduty`, `pagerduty_schedule`, `pagerduty_escalation_policy`), `opsgenie_schedule`, Squadcast, Grafana OnCall, `incident.io`, Better Stack on-call
- Alertmanager `receivers:` apontando só para e-mail ou canal de Slack sem ninguém de plantão → sinal de nível 0-1

**Postmortems:**
- `docs/postmortems/`, `postmortems/`, `docs/incidents/YYYY-MM-DD-*.md`
- Template com seções "Linha do tempo", "Causa raiz / fatores contribuintes", "Action items"
- Linguagem de culpa no texto: grep `-i "culpa|erro do (dev|fulano)|negligência|falha humana de"` → sinal de cultura blame
- Action items: links para issues/tickets (`#123`, `JIRA-`, `linear.app`) — ausência = itens não rastreados
- Commits/CHANGELOG mencionando `hotfix|incident|outage|rollback` sem postmortem correspondente → postmortem ausente após incidente conhecido

**Status page:**
- Config/links: `statuspage.io`, `status.` em README/footers, `instatus`, `betteruptime`/Better Stack status, `upptime` (`.upptimerc.yml`), Cachet, Uptime Kuma

**War room / automação:**
- Bots ou workflows que criam canal em SEV1 (`incident.io`, `rootly`, `FireHydrant`, Slack workflow)

**Métricas de incidente:**
- grep: `MTTD|MTTR|MTBF|time to (detect|resolve)`

**Chaos / game days:**
- `chaos-mesh`, `litmus`, `gremlin`, `toxiproxy`, AWS FIS (`aws_fis_experiment_template`), `docs/gameday/`

## Checks com severidade

| Check | Severidade |
|---|---|
| Sem on-call rotation (nenhuma ferramenta tipo PagerDuty/Opsgenie ou equivalente) — SaaS com clientes pagantes | ALTO |
| Sem on-call rotation — projeto interno/pessoal | MÉDIO |
| Cultura de blame em postmortems (texto aponta culpados) | ALTO |
| Action items de postmortem não rastreados | ALTO |
| Severity levels (SEV1-4) não documentados com critérios objetivos | MÉDIO |
| Tempo de resposta por severidade não definido (ex: SEV1 = ack em 15 min) | MÉDIO |
| Postmortem ausente após incidente conhecido | MÉDIO |
| Status page inexistente em SaaS B2B | MÉDIO |
| Sem plano de comunicação com clientes em SEV1/SEV2 (bundle: até 30 min) | MÉDIO |
| Alertas sem runbook (ver `observabilidade.md`) | MÉDIO |
| Incident commander não designado em SEV1/SEV2 | BAIXO (time pequeno) / MÉDIO (time > ~5 pessoas) |
| Postmortem de SEV1 sem prazo (bundle: ≤ 5 dias úteis) | BAIXO |
| MTTD/MTTR/MTBF não acompanhados | BAIXO |
| War room não criado automaticamente em SEV1 | BAIXO |
| Sem chaos engineering / game days trimestrais em ambiente ≠ prod | BAIXO |
| On-call sem rotação justa (mesma pessoa sempre) | VALIDAÇÃO HUMANA (raramente visível no código) |
| Incidente com dados pessoais sem plano de comunicação à ANPD | Não auditar aqui — mencionar e deixar para o `auditor-conformidade` (bundle cita LGPD art. 48, prazo "48-72h"; o prazo exato deve ser confirmado por aquele auditor) |

## Padrão correto

Tabela de severidade mínima (`SEVERITY.md`):
```markdown
| Nível | Critério objetivo | Ack | Quem age | Comunicação |
|---|---|---|---|---|
| SEV1 | Serviço fora do ar ou perda de dados para todos | 15 min | on-call + incident commander | status page + e-mail em até 30 min |
| SEV2 | Funcionalidade crítica degradada (ex: checkout lento) | 30 min | on-call | status page em até 30 min |
| SEV3 | Funcionalidade secundária quebrada, com contorno | 1 dia útil | time dono | interna |
| SEV4 | Cosmético / sem impacto ao cliente | backlog | time dono | — |
```

Template de postmortem blameless (`docs/postmortems/AAAA-MM-DD-titulo.md`):
```markdown
## Resumo / Impacto (quem foi afetado, por quanto tempo)
## Linha do tempo (detecção → mitigação → resolução)
## Fatores contribuintes (sistemas e processos — não pessoas)
## O que funcionou / o que não funcionou
## Action items
- [ ] Adicionar alerta de latência no checkout — dono: @time-pagamentos — issue #412 — prazo: 2026-12-15
```

## Antipadrões

- Postmortem que vira "quem errou" — destrói transparência; as pessoas passam a esconder falhas
- Status page que sempre mostra "All Systems Operational" mesmo durante incidente
- On-call sem rotação justa (o mesmo dev sempre acionado → esgotamento)
- Não rastrear action items — o mesmo incidente se repete
- Alerta indo para canal que ninguém lê (ver alert fatigue em `observabilidade.md`)

## Como explicar ao usuário leigo

- **Postmortem blameless** [um relatório escrito depois de um problema, que procura o que no processo deixou o erro passar, sem apontar culpados]. Analogia: investigação de acidente aéreo — o objetivo não é punir o piloto, é descobrir o que fazer para nenhum avião cair do mesmo jeito. Se as pessoas têm medo de punição, escondem os erros e eles se repetem.
- **On-call / plantão** [uma escala de quem atende o alarme do sistema em cada dia e horário]. Analogia: plantão de farmácia — sempre tem uma aberta e todo mundo sabe qual é. Sem escala, quando o site cai às 3h da manhã, ninguém é acordado.
- **Status page** [uma página pública que mostra se o serviço está funcionando ou com problema]. Analogia: o painel de voos do aeroporto — avisar "atrasado" evita que cada passageiro vá perguntar no balcão.

## Fontes

- Estudo-base 02 — Família Operação & Confiabilidade (fonte primária desta referência)
- Google SRE Book — capítulos de Managing Incidents e Postmortem Culture; SRE Workbook — Incident Response
- PagerDuty Incident Response Documentation (response.pagerduty.com) — severidades, incident commander
- ITIL 4 — conceitos de incident management
- Etsy Code as Craft — blameless postmortems (citado na triangulação do bundle)
- Relacionado: `disaster-recovery.md` (plano de comunicação e failover), `observabilidade.md` (alertas e runbooks)

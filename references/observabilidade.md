# Observabilidade profunda (≠ logs)

> Consultado por: auditor-operacao. Fonte: estudo-base 02 + Google SRE Book (cap. 4 SLOs, Monitoring Distributed Systems), OpenTelemetry Specification, AWS Well-Architected (Operational Excellence), RED (Tom Wilkie) / USE (Brendan Gregg).

## Princípio operacional

Observabilidade é conseguir responder "o que está acontecendo e por quê" sem precisar subir código novo. Ter log não é ter observabilidade. São quatro sinais diferentes, cada um com uma função:

| Sinal | O que é | Custo | Bom para |
|---|---|---|---|
| **Logs** | texto ou dados estruturados por evento | alto volume, alto custo | investigação depois do fato, busca ad-hoc |
| **Métricas** | números agregados (counter, gauge, histogram) | baixo, se cardinalidade controlada | alertas e dashboards |
| **Traces** | caminho de um request por N serviços, com tempo por etapa (span) | médio, controlado por sampling | "onde está lento?" |
| **Eventos** | mudanças discretas de estado (deploy, scaling, config) | baixo | correlacionar "começou a piorar depois do deploy X" |

Regra de ouro (Google SRE, triangulado com Datadog e Grafana Labs — nível Ouro): **alertar sobre sintoma (o usuário está sofrendo: latência, erro), não sobre causa (CPU > 80%)**.

## O que procurar no código

**Logging não estruturado (sinal negativo):**
- grep: `console\.(log|error|warn)\(` em `src/`, `app/`, `api/`, `server/` (excluir `*.test.*`, `scripts/`)
- grep: `^\s*print\(` em Python de produção; `fmt\.Println` em Go; `System\.out\.println` em Java
- Mensagens de erro concatenadas em string: `"Failed: " \+ err` ou `` `Failed: ${err}` `` dentro de log JSON

**Logging estruturado (sinal positivo):**
- Node: `pino`, `winston`, `bunyan`, `@logtape/logtape`; Python: `structlog`, `python-json-logger`, `loguru` com `serialize=True`; Go: `log/slog`, `zap`, `zerolog`

**Correlação de request:**
- grep: `request_id|requestId|correlation_id|x-request-id|traceparent`
- Middleware que gera/propaga ID (ex: `pino-http` com `genReqId`, `asgi-correlation-id`)

**Tracing / APM:**
- Pacotes: `@opentelemetry/*`, `opentelemetry-sdk`, `dd-trace`, `newrelic`, `@sentry/node` com tracing, `@vercel/otel`
- Arquivos: `otel-config.yaml`, `otel-collector*.yaml`, `instrumentation.ts` (Next.js), `tracing.ts`
- Sampling: `OTEL_TRACES_SAMPLER`, `TraceIdRatioBasedSampler`, `sampleRate`, `tracesSampleRate`

**Métricas:**
- `prom-client`, `prometheus_client`, `micrometer`, `statsd`, `@opentelemetry/sdk-metrics`
- Cardinalidade: grep por labels de métrica contendo `user_id|userId|email|session_id|request_id|ip` → perigo
- Regex útil: `labelNames:\s*\[[^\]]*(user|email|session|ip)`

**SLO / alertas / dashboards:**
- Arquivos: `slo.yaml`, `service.yaml`, `sloth*.yaml`, `openslo*.yaml`, `alerts.yml`, `prometheus-rules*.yaml`, `grafana/**/*.json`, `monitoring/`, `dashboards/`
- Regras de alerta: `expr:.*cpu.*> ?0?\.8` ou `node_cpu` sem alerta correspondente de latência/erro = alerta por causa
- Campo `runbook_url` ou `annotations.runbook` nas regras de alerta

**Frontend / jornada:**
- RUM: `@datadog/browser-rum`, `@sentry/browser` / `@sentry/react` com `browserTracingIntegration`, `web-vitals`, `@vercel/speed-insights`
- Synthetic: `checkly`, arquivos `*.check.ts`, Datadog Synthetics, Grafana k6 cloud, Uptime Kuma, Better Stack monitors

**Profiling contínuo:**
- `@pyroscope/nodejs`, `pyroscope-io`, `net/http/pprof`, Datadog Continuous Profiler (`DD_PROFILING_ENABLED`)

## Checks com severidade

| Check | Severidade |
|---|---|
| `console.log`/`print` como único logging em código de produção (sem logger estruturado) | ALTO |
| `request_id`/`correlation_id` ausente nos logs — monolito | MÉDIO |
| `request_id`/`correlation_id` ausente nos logs — microservices / várias funções encadeadas | ALTO |
| Tracing entre serviços sem propagação de contexto (`traceparent`) | ALTO (se microservices) / MÉDIO |
| Cardinalidade descontrolada (user_id, email, IP como label de métrica) | ALTO |
| Métricas RED/USE ou Golden Signals não definidas para serviços críticos | MÉDIO |
| Alertas baseados em causa (CPU, memória) sem alerta de sintoma (latência, taxa de erro) | MÉDIO |
| Sem SLO definido (só SLA contratual ou nada) | MÉDIO |
| Error budget não rastreado quando há SLO | BAIXO |
| Alerta sem runbook anexado | MÉDIO |
| Sampling de traces ausente em alto volume | MÉDIO |
| Nenhum APM/coletor de erros configurado (só log local) | ALTO |
| Synthetic monitoring ausente nas jornadas críticas (login, checkout) | MÉDIO |
| RUM ausente no frontend | BAIXO |
| Dashboards manuais, sem JSON versionado em git | BAIXO |
| Profiling contínuo ausente em serviço crítico | BAIXO |
| Erro serializado como string opaca dentro do JSON de log | BAIXO |

Quando a ferramenta é externa (ex: alertas configurados só no painel do Datadog), e não aparece no repositório → **VALIDAÇÃO HUMANA**, nunca achado.

## Padrão correto

Logger estruturado com request_id (Node + pino):
```ts
import pino from "pino";
import pinoHttp from "pino-http";
import { randomUUID } from "node:crypto";

export const logger = pino({ level: process.env.LOG_LEVEL ?? "info" });
app.use(pinoHttp({
  logger,
  genReqId: (req) => req.headers["x-request-id"] ?? randomUUID(),
}));
// uso: req.log.error({ err, orderId }, "falha ao cobrar pedido");
```

Alerta por sintoma com runbook (Prometheus):
```yaml
- alert: CheckoutLatenciaAlta
  expr: histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{route="/checkout"}[5m]))) > 0.3
  for: 10m
  labels: { severity: page }
  annotations:
    summary: "p99 do checkout acima de 300ms"
    runbook_url: "https://github.com/org/repo/blob/main/docs/runbooks/checkout-latencia.md"
```

SLO em texto (exemplo do bundle): 99,9% dos requests abaixo de 300ms numa janela de 30 dias.

## Antipadrões

- Vanity dashboards: bonitos, mas ninguém toma decisão olhando para eles
- Alert fatigue: alertas que disparam toda hora e ninguém atende
- Tracing sem propagação de contexto entre serviços (cada serviço vira uma ilha)
- Métricas só de aplicação sem infra, ou só de infra sem aplicação
- Log em texto livre dentro de JSON: `{"msg": "Failed: SQLError: relation x..."}` — vira string opaca, impossível filtrar
- user_id/email como label de métrica (explode o número de séries e a fatura)

## Como explicar ao usuário leigo

- **Log estruturado** [cada anotação do sistema sai em formato de ficha com campos fixos — quem, o quê, quando, qual pedido — em vez de uma frase solta]. Analogia: é a diferença entre um caderno de recados escrito à mão e uma planilha. No caderno você lê página por página; na planilha você filtra "todos os erros do pedido 123" em um segundo.
- **Alerta por sintoma, não por causa** [o alarme toca quando o cliente sente o problema — site lento, compra falhando — e não quando uma peça interna está "quente"]. Analogia: o alarme do carro deveria avisar "o freio não está freando", não "o motor está a 3.000 giros". Giro alto às vezes é normal; freio falhando nunca é.
- **Trace / request_id** [um número de protocolo que acompanha cada pedido do cliente por todas as partes do sistema]. Analogia: o código de rastreio dos Correios — você vê em qual agência o pacote travou.

## Fontes

- Estudo-base 02 — Família Operação & Confiabilidade (fonte primária desta referência)
- Google SRE Book — cap. 4 (Service Level Objectives) e Monitoring Distributed Systems (Four Golden Signals, sintoma vs causa)
- OpenTelemetry Specification (opentelemetry.io) — propagação W3C `traceparent`, sampling
- AWS Well-Architected Framework — pilar Operational Excellence
- RED method (Tom Wilkie) e USE method (Brendan Gregg) — triangulados no bundle como Ouro
- Relacionado: `finops.md` (custo de logs/métricas), `incident-response.md` (runbooks e on-call)

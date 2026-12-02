# Filas e Jobs (workers, cron, retries, idempotência, DLQ)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio Filas e Jobs) + AWS SQS docs, RabbitMQ docs, Kafka docs, BullMQ docs, Celery docs, Sidekiq wiki, Stripe Idempotent Requests, Kleppmann *Designing Data-Intensive Applications*. Separação staging/prod de filas: `ai-vibe-coding.md` itens 23 e 24.

## Princípio operacional

**Sistemas distribuídos confiáveis assumem que tudo falha e re-tenta — logo, todo consumidor de mensagem PRECISA ser idempotente.** SQS, RabbitMQ, Kafka, Pub/Sub, BullMQ, Celery e Sidekiq entregam **pelo menos uma vez** (at-least-once). "Exactly-once delivery" é impossível ponta a ponta; o que se consegue é **exactly-once processing** com consumidor idempotente + deduplicação. O "exactly-once" do Kafka vale dentro do cluster Kafka, não para o seu banco ou para a API do Stripe.

## Exemplo concreto: por que idempotência não é opcional

1. Webhook `payment_intent.succeeded` do Stripe (ou notificação `payment` do Mercado Pago) chega; o handler enfileira o job `liberar-acesso-e-cobrar-comissao(pedido 123)`.
2. O worker cria a matrícula, envia o email e começa a registrar a comissão… e o pod é reiniciado no deploy antes do `ack`.
3. A mensagem volta a ficar visível (visibility timeout expirou) → outro worker processa **de novo**: segunda matrícula, segundo email, comissão paga duas vezes.
4. Em paralelo, o Stripe não recebeu 2xx a tempo e **reenvia o mesmo evento** (mesmo `event.id`) → terceiro job.

Com idempotência: o job grava `idempotency_keys('pedido-123:liberar')` na mesma transação do efeito; nas execuções 2 e 3 a chave já existe → o job sai sem fazer nada. Chamadas externas que cobram dinheiro levam `Idempotency-Key` estável (`charge-pedido-123`), e o Stripe devolve o resultado da primeira em vez de cobrar de novo.

## O que procurar no código

```bash
# Detectar o sistema de fila
grep -nE '"(bullmq|bull|bee-queue|amqplib|@aws-sdk/client-sqs|kafkajs|@google-cloud/pubsub|inngest|@trigger.dev)' package.json
grep -nE '^(celery|rq|dramatiq|kombu|pika|aiokafka|boto3)' requirements.txt pyproject.toml 2>/dev/null
grep -nE "gem ['\"](sidekiq|resque|good_job|solid_queue)" Gemfile 2>/dev/null
# DLQ / tentativas / backoff
grep -rnE 'RedrivePolicy|deadLetterTargetArn|maxReceiveCount|x-dead-letter-exchange|dead_letter' . 2>/dev/null
grep -rnE 'attempts:|backoff:|retry_backoff|autoretry_for|max_retries|sidekiq_options.*retry' src/ app/ 2>/dev/null
# Idempotência
grep -rnE 'idempotenc|Idempotency-Key|idempotencyKey|jobId:|unique_job|processed_events' src/ app/ 2>/dev/null
# Visibility / ack
grep -rnE 'VisibilityTimeout|ackDeadline|acks_late|lockDuration|prefetch' . 2>/dev/null
# Cron distribuído sem lock
grep -rnE 'node-cron|cron\.schedule|setInterval\(|@Cron\(|APScheduler|whenever' src/ app/ 2>/dev/null
grep -rnE 'SET .* NX|SETNX|pg_try_advisory_lock|redlock|leader' src/ app/ 2>/dev/null   # presença = bom
# Payload sensível
grep -rnE '\.add\(|send_message|sendMessage|\.delay\(|perform_async' src/ app/ 2>/dev/null | grep -iE 'cpf|card|token|password|senha'
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| F1 | Sem idempotency key em job que cria efeito externo (cobrança, email, matrícula, comissão, nota fiscal) | **CRÍTICO** (cobra/entrega 2x) |
| F2 | Sem DLQ (fila de quarentena) em fila de produção | **ALTO** — mensagem ruim trava o worker ou some em silêncio |
| F3 | Sem rate limiting para a API externa chamada pelo worker | **ALTO** — derruba/é bloqueado pelo provedor |
| F4 | Payload sensível (CPF, token, cartão) em texto puro na fila | **ALTO** — mandar só o ID e buscar no banco |
| F5 | Fila/Redis compartilhado entre staging e prod (ITEM 23/24) | **CRÍTICO** |
| F6 | Dual-write sem outbox (grava no banco e publica no broker separados) em fluxo crítico | **ALTO** — crash no meio perde evento |
| F7 | Cron em múltiplas instâncias sem lock distribuído (roda N vezes) | **ALTO** se o job tem efeito externo; senão MÉDIO |
| F8 | Retry sem backoff exponencial + jitter | **MÉDIO** |
| F9 | Visibility timeout / ack deadline não calibrado (regra: ≥ 2× o P99 do processamento) | **MÉDIO** |
| F10 | Sem monitoramento de fila (profundidade, idade da mais antiga, DLQ > 0 com alerta) | **MÉDIO** |
| F11 | Poison message derruba o worker em vez de ir para DLQ | **MÉDIO** |
| F12 | Sem graceful shutdown (SIGTERM mata job em voo) | **MÉDIO** |
| F13 | Idempotency key gerada no servidor a cada tentativa (muda no retry = inútil) | **MÉDIO** |
| F14 | Mensagens sem versão de schema | **BAIXO** |
| F15 | Permissão ampla: produtor e consumidor com `sqs:*` / usuário admin no broker | **BAIXO** (ALTO se credencial exposta) |

## Padrão correto

```ts
// BullMQ: jobId estável deduplica; tentativas com backoff; falhas finais ficam no "failed" (DLQ)
await fila.add('liberar-acesso', { pedidoId }, {
  jobId: `liberar-acesso:${pedidoId}`, attempts: 5, backoff: { type: 'exponential', delay: 2000 },
})
// Worker idempotente: efeito + marcação na MESMA transação
new Worker('liberar-acesso', async (job) => {
  await db.$transaction(async (tx) => {
    const ja = await tx.idempotencyKey.findUnique({ where: { key: job.id } })
    if (ja) return                                                  // reentrega: não faz nada
    await tx.matricula.create({ data: { pedidoId: job.data.pedidoId } })
    await tx.idempotencyKey.create({ data: { key: job.id } })       // UNIQUE no banco
  })
  await stripe.transfers.create({ /* comissão */ }, { idempotencyKey: `comissao:${job.data.pedidoId}` })
}, { limiter: { max: 10, duration: 1000 } })                        // rate limit downstream
```
Celery: `acks_late=True` + tarefa idempotente + `autoretry_for`/`retry_backoff=True`. SQS: `RedrivePolicy` com `maxReceiveCount` 3–5 + alarme em `ApproximateNumberOfMessagesVisible` da DLQ > 0.

## Antipadrões

- "O broker garante exactly-once" — nenhum garante ponta a ponta (bundle: SQS FIFO deduplica numa janela de 5 min no broker; não substitui idempotência)
- DLQ tratada como lixeira — vira cemitério sem investigação; precisa de alerta + runbook de reprocessamento
- Retry imediato sem backoff — "manada" que derruba o serviço já sofrendo
- Cron rodando dentro do app com 3 réplicas — roda 3 vezes
- Colocar o objeto inteiro do cliente (com CPF/cartão) na mensagem
- Reprocessar a DLQ inteira de uma vez sem checar idempotência

## Como explicar ao usuário leigo

- **Fila / job** [lista de tarefas que o sistema faz "nos bastidores", uma por vez, como mandar email ou liberar acesso depois da compra]. É a fila de pedidos na cozinha do restaurante.
- **Idempotência** [fazer a mesma tarefa duas vezes dá o mesmo resultado que fazer uma]. Apertar o botão do elevador cinco vezes não chama cinco elevadores. Sem isso, um pedido repetido cobra o cliente duas vezes.
- **DLQ (fila de quarentena)** [lugar para onde vão as tarefas que falharam várias vezes]. É a bandeja de "pedidos com problema" que alguém precisa olhar — se não existe, o pedido some ou trava a cozinha.
- **Retry com backoff** [tentar de novo esperando cada vez mais]. Como ligar para alguém ocupado: você espera 1, depois 5, depois 30 minutos — não liga 100 vezes seguidas.

## Fontes

- Estudo-base 04 — Domínio Filas e Jobs (checks, antipadrões, triangulação exactly-once e DLQ, alerta sobre SQS FIFO)
- AWS SQS Developer Guide (visibility timeout, DLQ/redrive, FIFO deduplication)
- RabbitMQ docs (manual ack, prefetch, dead letter exchanges); Kafka docs (delivery semantics)
- BullMQ docs (jobId, attempts/backoff, rate limiter); Celery docs (acks_late, retries); Sidekiq wiki (retries, dead set)
- Stripe API — Idempotent Requests; Martin Kleppmann, *Designing Data-Intensive Applications*
- `references/webhooks.md`; `references/ai-vibe-coding.md` itens 23 e 24

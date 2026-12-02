# Logs (estruturados, vazamento de PII, retenção, integridade, audit log)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (checks de logs nos domínios Webhooks, Search e ETL) + OWASP Logging Cheat Sheet, OWASP Top 10:2021 A09 (Security Logging and Monitoring Failures), CWE-532 (dado sensível em log) e CWE-117 (log injection), NIST SP 800-92, docs pino/winston/structlog/Sentry, Marco Civil da Internet (Lei 12.965/2014, art. 15). Complementa `ai-vibe-coding.md` item 10 (console.log — fonte canônica, do `auditor-seguranca`) e item 20 (log de ações críticas). Violação de LGPD por PII em log é reportada pelo `auditor-conformidade`; aqui é reportada como vazamento.

## Princípio operacional

**Log tem dois deveres opostos: registrar o suficiente para investigar um incidente e NÃO virar ele mesmo o vazamento.** Logs costumam ter mais leitores (time, ferramentas SaaS de observabilidade, suporte) e menos proteção que o banco. Portanto: log **estruturado** (JSON com campos), **sem segredos nem PII** (mascarados na origem), **com retenção definida**, transportado com **TLS**, e — para o audit log de ações críticas — **append-only** (ninguém edita nem apaga).

## O que procurar no código

```bash
grep -nE '"(winston|pino|bunyan|log4js|@sentry/[a-z]+|@logtail|@axiomhq|dd-trace)' package.json
grep -nE '^(loguru|structlog|python-json-logger|sentry-sdk)' requirements.txt pyproject.toml 2>/dev/null
# Objetos inteiros / dados sensíveis indo para o log
grep -rnE '(console\.(log|info|error)|logger\.(info|debug|warn|error)|log\.(info|debug))\(.*(req\.body|req\.headers|user\b|password|senha|token|authorization|cookie|cpf|cardNumber|email)' src/ app/
grep -rnE 'print\(.*(password|token|request\.(json|data|headers))' --include=*.py . 2>/dev/null
grep -rnE 'morgan\(.*(combined|dev)|app\.use\(.*logger' src/                     # loga query string com tokens?
# Redação/mascaramento configurado?
grep -rnE 'redact:|redact\(|beforeSend|sendDefaultPii|scrub|mask' src/ app/ 2>/dev/null
grep -rnE 'sendDefaultPii:\s*true|send_default_pii\s*=\s*True' . 2>/dev/null
# Log injection (CRLF) — input cru concatenado em log de texto
grep -rnE 'log.*\+\s*req\.(query|body|params)' src/
# Rotação / retenção / transporte
grep -rnE 'max-size|max-file|logrotate|maxFiles|maxsize|retention|retentionInDays|RetentionInDays' . 2>/dev/null
grep -rnE 'http://[^"'"'"' ]*(logs|loki|elastic|logstash|syslog)' . 2>/dev/null                 # envio sem TLS
# Audit log mutável
grep -rnE 'audit_?log' supabase/migrations/ migrations/ prisma/schema.prisma 2>/dev/null
grep -rnE '(UPDATE|DELETE FROM) audit_?log|auditLog\.(update|delete)' src/ migrations/ 2>/dev/null
```

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| L1 | PII ou segredo em log (email, CPF, telefone, senha, token, `Authorization`, cookie, número de cartão) | **CRÍTICO** |
| L2 | Audit log mutável (app pode `UPDATE`/`DELETE`; sem append-only, sem WORM/hash) em sistema que depende de auditoria | **CRÍTICO** |
| L3 | Ações privilegiadas sem audit log (deleção, mudança de papel, pagamento, exportação — ITEM 20 / A09) | **ALTO** |
| L4 | Retenção abaixo do exigido (provedor de aplicação no Brasil deve guardar registros de acesso por 6 meses — Marco Civil art. 15; contratos/normas setoriais podem exigir mais) | **ALTO** |
| L5 | Sentry/APM com `sendDefaultPii: true` ou sem `beforeSend` filtrando body/headers | **ALTO** |
| L6 | Payload de webhook/request logado inteiro | **ALTO** (ver `webhooks.md` W7) |
| L7 | Sem structured logging (texto livre, impossível filtrar e mascarar) | **MÉDIO** |
| L8 | Sem rotação (disco enche e derruba o servidor) | **MÉDIO** |
| L9 | Envio para agregador sem TLS (`http://`, syslog UDP em rede pública) | **MÉDIO** |
| L10 | Log injection: input do usuário com `\r\n` gravado cru em log de texto (CWE-117) | **MÉDIO** |
| L11 | Retenção indefinida de logs com dados pessoais | **MÉDIO** |
| L12 | Logs sem correlação (`request_id`/`trace_id`) e sem horário em UTC | **BAIXO** |
| L13 | `console.log` de debug em produção (ITEM 10 — detalhe no `auditor-seguranca`) | conforme ITEM 10 |

## Padrão correto

```ts
import pino from 'pino'
export const logger = pino({
  level: process.env.LOG_LEVEL ?? 'info',
  redact: { paths: ['req.headers.authorization', 'req.headers.cookie', '*.password', '*.senha',
                    '*.token', '*.cpf', '*.email', '*.cardNumber'], censor: '[MASCARADO]' },
})
logger.info({ requestId, userId, acao: 'pedido.pago', pedidoId }, 'pedido pago')   // IDs, nunca o objeto inteiro
```
```sql
-- Audit log append-only (Postgres/Supabase): app só insere
create table audit_log (id bigserial primary key, ts timestamptz default now(), ator uuid, acao text,
                        alvo text, detalhes jsonb, hash_anterior text);
revoke update, delete, truncate on audit_log from authenticated, anon, service_role_app;
```
Para trilha à prova de adulteração: exportar periodicamente para bucket com Object Lock (Compliance) e/ou encadear hash de cada linha com a anterior. Sentry: `sendDefaultPii: false` + `beforeSend` removendo `request.data` e cookies. Docker: `--log-opt max-size=10m --log-opt max-file=5`.

## Antipadrões

- `logger.info(req.body)` / `console.log(user)` "só para debugar" e esquecer em produção
- Logar a URL completa com `?token=...` ou link mágico de login
- Tabela de auditoria que o próprio usuário admin consegue editar pela aplicação
- Guardar log para sempre "porque disco é barato" (vira acervo de PII)
- Desligar log de erro para "não poluir" — perde a investigação do incidente
- Mandar logs para SaaS externo sem saber que dados pessoais vão junto

## Como explicar ao usuário leigo

- **Log** [diário automático onde o sistema anota tudo o que acontece]. É a câmera de segurança da loja: essencial para descobrir o que aconteceu, mas não pode filmar a senha que o cliente digita no caixa.
- **PII em log** [dados pessoais anotados no diário]. É o porteiro anotar no caderno da portaria o CPF e a senha do cartão de cada visitante — e o caderno fica numa mesa que muita gente lê.
- **Log estruturado** [anotar em campos fixos (quem, o quê, quando) em vez de frases soltas]. É ficha preenchida versus bilhete à mão: dá para pesquisar e esconder campos sensíveis.
- **Audit log append-only** [registro onde só se acrescenta, nunca se apaga nem se edita]. É o livro-caixa de páginas numeradas: rasurar ou arrancar página fica evidente.
- **Retenção** [por quanto tempo o diário é guardado]. A lei brasileira manda guardar registros de acesso por pelo menos 6 meses; guardar para sempre também é risco.

## Fontes

- OWASP Logging Cheat Sheet; OWASP Top 10:2021 A09 Security Logging and Monitoring Failures
- MITRE CWE-532 (Insertion of Sensitive Information into Log File) e CWE-117 (Improper Output Neutralization for Logs)
- NIST SP 800-92 — Guide to Computer Security Log Management
- Lei 12.965/2014 (Marco Civil da Internet), art. 15 — guarda de registros de acesso a aplicações por 6 meses
- Docs: pino (`redact`), winston, structlog, Sentry (`sendDefaultPii`, `beforeSend`), Docker logging drivers
- Estudo-base 04 (logs de webhooks, auditoria de query em search e DW); `references/ai-vibe-coding.md` itens 10 e 20

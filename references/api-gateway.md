# API Gateway (rate limit, autenticação, schema, CORS, versionamento)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + OWASP REST Security Cheat Sheet, OWASP API Security Top 10 (API4 Unrestricted Resource Consumption, API6 Unrestricted Access to Sensitive Business Flows), RFC 8594 (Sunset), RFC 6585 (HTTP 429), W3C Trace Context, docs Kong / AWS API Gateway / Apigee / Cloudflare.

## Princípio operacional

**O gateway (ou a borda da API, em apps sem gateway dedicado) é o ponto único de controle de identidade, throttling, contrato e observabilidade.** Sem ele, autenticação vira boilerplate repetido em cada rota e rate limit vira sugestão. O auditor cobre o GATEWAY em si (rate limit, schema, CORS, auth na borda, versionamento, logs). WAF detalhado é do `auditor-seguranca`; injeção no backend é do `auditor-dados`. CORS no nível de app é reportado pelo `auditor-seguranca` — cruzar referência.

## O que procurar no código

- Gateways: `kong.yml`/`kong.yaml`, `apigateway.tf` (`aws_api_gateway_*`, `aws_apigatewayv2_*`, `aws_api_gateway_usage_plan`), `wrangler.toml` + Workers, Apigee proxies, `envoy.yaml`, `nginx.conf` (`limit_req_zone`)
- Rate limit em app: `express-rate-limit`, `rate-limiter-flexible`, `@upstash/ratelimit`, `slowapi`, `django-ratelimit`, `rack-attack`, `@nestjs/throttler`
- Schema: `zod`, `joi`, `ajv`, `pydantic`, `class-validator`, OpenAPI + validador
- CORS: `cors()`, `Access-Control-Allow-Origin`, `CORSMiddleware`, `headers` em `vercel.json`/`next.config.js`

```bash
grep -rnE "Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*" .
grep -rnE "cors\(\s*\)|origin:\s*(true|['\"]\*['\"])" .
grep -rnE "allow_origins=\[\s*['\"]\*" .
grep -rnE "credentials:\s*true" .              # combinado com origin refletido = grave
grep -rnE "rateLimit|RateLimiter|limit_req|throttle|usage_plan" .
grep -rnE "/(login|signin|otp|verify|sms|send-code|reset|coupon|cupom|apply-coupon)" .
grep -rnE "console\.log\(.*(headers|authorization)|log.*req\.headers" -i .
grep -rnE "['\"]/v[0-9]+/" .                   # versionamento
```

## Checks com severidade

| Check | Severidade |
|---|---|
| Sem rate limiting por chave/usuário (e por IP + por endpoint) | ALTO |
| Endpoint sensível sem limite próprio: login, OTP/SMS, reset de senha, cupom, checkout | ALTO (CRÍTICO se dispara custo: SMS) |
| CORS ausente de política ou `*` em endpoint autenticado; origin refletido + `credentials: true` | ALTO |
| Logs do gateway sem mascarar `Authorization`, cookies ou API keys | ALTO |
| Sem schema validation (request malformado chega ao backend) | MÉDIO |
| Sem authn no gateway (delegação total ao backend, sem defesa em profundidade) | MÉDIO |
| Sem WAF na frente | MÉDIO (detalhe com `auditor-seguranca`, anotar cruzando) |
| Sem versionamento (`/v1/`, header de versão) | MÉDIO |
| Endpoint obsoleto sem `Deprecation`/`Sunset` (RFC 8594) e sem migration path | MÉDIO |
| Sem limite de tamanho de body | MÉDIO |
| Erros 5xx devolvendo stack trace/SQL | MÉDIO |
| 429 sem `Retry-After`; sem headers `X-RateLimit-*` | BAIXO |
| Sem `request_id` propagado (W3C `traceparent`) | BAIXO |

## Rate limiting: o abuso de "envio repetido rápido"

Rate limit não é só contra DDoS. O ataque mais comum em app pequeno é **mandar o mesmo pedido muitas vezes em sequência rápida** contra um endpoint que tem valor:

| Endpoint | O que o atacante faz | Dano |
|---|---|---|
| `POST /login` | testa milhares de senhas por minuto contra um email (ou uma senha comum contra milhares de emails) | invasão de contas (credential stuffing / força bruta) |
| `POST /send-sms` / `/otp` | dispara código SMS em loop, muitas vezes para números de tarifa premium | conta da Twilio/Zenvia estourada (SMS pumping); custo real em dinheiro |
| `POST /verify-otp` | tenta os 1.000.000 de códigos de 6 dígitos | burla o 2FA |
| `POST /apply-coupon` | testa códigos de cupom em sequência, ou aplica o mesmo cupom em requisições paralelas | descobre cupons válidos; usa cupom "uso único" várias vezes (race condition) |
| `POST /forgot-password` | dispara reset em massa | spam com seu domínio, reputação de email destruída |

**Defesas em camadas:**
1. Limite por **identidade alvo** (email, telefone, código de cupom), não só por IP: atacante troca de IP fácil (proxies), mas o alvo é o mesmo.
2. Limite por IP + por usuário autenticado + global por endpoint.
3. Contador atômico no servidor (Redis `INCR` + `EXPIRE`, ou `@upstash/ratelimit`), nunca em memória de uma instância só nem no frontend.
4. Para cupom uso-único: transação/lock no banco (`UPDATE ... WHERE usado = false RETURNING`) além do rate limit.
5. Atrito progressivo: CAPTCHA após N falhas, backoff, bloqueio temporário.
6. Responder 429 + `Retry-After`.

## Padrão correto

```ts
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

const limiteLogin = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(5, "15 m"), // 5 tentativas por 15 min
});

export async function POST(req: Request) {
  const { email } = await req.json();
  const ip = req.headers.get("x-forwarded-for") ?? "desconhecido";
  const [porEmail, porIp] = await Promise.all([
    limiteLogin.limit(`login:email:${email.toLowerCase()}`),
    limiteLogin.limit(`login:ip:${ip}`),
  ]);
  if (!porEmail.success || !porIp.success) {
    return new Response("Muitas tentativas", {
      status: 429,
      headers: { "Retry-After": "900" },
    });
  }
  // ... autenticação
}
```

```ts
// CORS restrito em endpoint autenticado
app.use(cors({
  origin: ["https://app.dominio.com"], // allowlist explícita, nunca "*" nem refletir Origin
  credentials: true,
}));
```

## Antipadrões

- Rate limit só por IP (quebra com NAT corporativo e é contornado por proxies)
- Rate limit em memória do processo em ambiente serverless/multi-instância (cada instância conta separado)
- Rate limit "no frontend" (botão desabilitado) — o atacante chama a API direto
- `cors({ origin: true, credentials: true })` = qualquer site lê respostas autenticadas
- Quebrar contrato sem aviso (campo muda de tipo em `/v1/`)
- Documentação OpenAPI desatualizada em relação à implementação
- Sunset sem migration path; "deprecação soft" que dura anos
- Logar `req.headers` inteiro (vaza tokens)

## Como explicar ao usuário leigo

- **Rate limit** [limite de quantas vezes alguém pode apertar o mesmo botão em pouco tempo]. Analogia: o caixa eletrônico bloqueia o cartão depois de 3 senhas erradas. Sem isso, um robô tenta milhões de senhas, gasta seus créditos de SMS ou testa todos os cupons possíveis.
- **SMS pumping** [robô manda seu site disparar milhares de SMS para números que pagam comissão a golpistas]. Quem paga a conta é você.
- **CORS** [lista de quais sites podem conversar com a sua API pelo navegador do cliente]. `*` = "qualquer site do mundo", como deixar qualquer pessoa pegar recado no seu nome.
- **Schema validation** [conferir se o formulário veio preenchido do jeito certo antes de mandar para o setor responsável].
- **Versionamento** [manter a "versão 1" funcionando enquanto lança a "versão 2"], para não quebrar o app de quem ainda não atualizou.

## Fontes

- OWASP REST Security Cheat Sheet; OWASP API Security Top 10 (2023) — API4, API6
- OWASP Authentication Cheat Sheet (proteção contra força bruta)
- RFC 6585 (status 429), RFC 8594 (Sunset header), W3C Trace Context
- MDN Web Docs — CORS
- Docs Kong (rate-limiting plugin), AWS API Gateway (usage plans/throttling), Apigee, Upstash Ratelimit
- Twilio Anti-Fraud (SMS pumping)
- Estudo-base 05, domínio "API Gateway, Versionamento e Deprecação"

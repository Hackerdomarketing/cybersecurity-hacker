# API Gateway (rate limit, autenticação, schema, CORS, versionamento)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + OWASP REST Security Cheat Sheet, OWASP API Security Top 10 (API4 Unrestricted Resource Consumption, API6 Unrestricted Access to Sensitive Business Flows), RFC 8594 (Sunset), RFC 9745 (Deprecation), RFC 6585 (HTTP 429), W3C Trace Context, docs Kong / AWS API Gateway / Apigee / Cloudflare.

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
| IP do cliente lido de `X-Forwarded-For` **fora de uma plataforma que o sobrescreva** (ou de qualquer cabeçalho que o cliente consiga forjar), ou a lista inteira usada como chave: o atacante troca o valor a cada requisição e **zera o rate limit** | ALTO |
| Bloqueio de conta **por usuário-alvo** sem proteção contra uso malicioso (qualquer um trava o login da vítima: *account lockout DoS*) | MÉDIO (ALTO se a conta é admin/atendimento crítico) |
| Endpoint sensível sem limite próprio: login, OTP/SMS, reset de senha, cupom, checkout | ALTO (CRÍTICO se dispara custo: SMS) |
| CORS ausente de política ou `*` em endpoint autenticado; origin refletido + `credentials: true` | ALTO |
| Logs do gateway sem mascarar `Authorization`, cookies ou API keys | ALTO |
| Sem schema validation (request malformado chega ao backend) | MÉDIO |
| Sem authn no gateway (delegação total ao backend, sem defesa em profundidade) | MÉDIO |
| Sem WAF na frente | MÉDIO (detalhe com `auditor-seguranca`, anotar cruzando) |
| Sem versionamento (`/v1/`, header de versão) | MÉDIO |
| Endpoint obsoleto sem header `Deprecation` (RFC 9745) / `Sunset` (RFC 8594) e sem migration path | MÉDIO |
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
1. Limite por **identidade alvo** (email, telefone, código de cupom), não só por IP: atacante troca de IP fácil (proxies), mas o alvo é o mesmo. **Cuidado — o contador por alvo é uma arma contra a vítima:** se 5 erros no e-mail da Maria **bloqueiam o login da Maria**, qualquer pessoa digita 5 senhas erradas com o e-mail dela e a tira do ar (*account lockout DoS*). A OWASP avisa que o bloqueio de conta deve ser protegido para não ser usado para negar serviço a outros usuários. Como fazer certo:
   - limite **duro** na chave composta **alvo + IP** (`login:email+ip`): o atacante só consegue bloquear a **si mesmo**;
   - limite **por IP** (e global do endpoint) para força bruta distribuída por e-mail;
   - o contador **só por alvo** (sem IP) deve **degradar, não bloquear**: atraso progressivo (backoff), CAPTCHA/desafio após N falhas, alerta ao dono da conta; nunca "conta bloqueada por 24h";
   - manter uma saída para o dono real (fluxo de recuperação de senha, ou login com link/código por e-mail) mesmo sob ataque.
   (fonte oficial conferida em 2026-12-12: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
2. Limite por IP + por usuário autenticado + global por endpoint — **com o IP lido da fonte confiável** (ver seção "IP real do cliente" abaixo).
3. Contador atômico no servidor (Redis `INCR` + `EXPIRE`, ou `@upstash/ratelimit`), nunca em memória de uma instância só nem no frontend.
4. Para cupom uso-único: transação/lock no banco (`UPDATE ... WHERE usado = false RETURNING`) além do rate limit.
5. Atrito progressivo: CAPTCHA após N falhas, backoff, bloqueio temporário.
6. Responder 429 + `Retry-After`.

## IP real do cliente — de onde ler (e por que não ler `x-forwarded-for` direto)

`X-Forwarded-For` é uma **lista** (`cliente, proxy1, proxy2`) que cada proxy acrescenta ao final; o primeiro valor é o que o **próprio cliente** mandou e pode ser inventado. Usar o cabeçalho inteiro (ou o primeiro item) como chave do rate limit permite ao atacante trocar o valor a cada requisição e nunca bater no limite — e ainda polui a chave com texto livre. Regra: **leia o IP da fonte que a sua plataforma garante e só confie no que os seus próprios proxies escreveram**.

| Onde roda | Fonte confiável do IP | Observações (conferidas na documentação oficial em 2026-12-12) |
|---|---|---|
| **Vercel** | `ipAddress(request)` de `@vercel/functions`; ou o header `x-real-ip` (idêntico ao `x-forwarded-for` da Vercel) | A Vercel **sobrescreve** `X-Forwarded-For` ("para evitar IP spoofing") e não repassa IPs externos; se houver outro proxy na frente da Vercel, o IP visto será o do proxy (repassar IP customizado exige "Trusted Proxy", plano Enterprise). No Next.js 15 as propriedades `ip`/`geo` de `NextRequest` foram **removidas** — usar `ipAddress` de `@vercel/functions`. Fontes: https://vercel.com/docs/headers/request-headers , https://vercel.com/docs/functions/functions-api-reference/vercel-functions-package , https://nextjs.org/docs/app/guides/upgrading/version-15 |
| **Cloudflare** na frente | `CF-Connecting-IP` (a Cloudflare recomenda esse ou `True-Client-IP` em vez de `X-Forwarded-For`) | A documentação diz que esses cabeçalhos "não são credenciais de autenticação": só confie se a **origem aceita tráfego apenas da Cloudflare** (mTLS/Authenticated Origin Pulls ou Cloudflare Tunnel; senão qualquer um bate na origem com `CF-Connecting-IP` falso). Fonte: https://developers.cloudflare.com/fundamentals/reference/http-headers/ |
| **Express/Node atrás de proxy** | `req.ip` com `app.set('trust proxy', ...)` **configurado com os saltos reais** (número de proxies, sub-redes ou função) | Padrão é `false` (usa o endereço do socket). `trust proxy = true` confia no item **mais à esquerda** do `X-Forwarded-For` — só é seguro se o último proxy confiável **remove/sobrescreve** o cabeçalho; com número de saltos (`1`, `2`) o Express lê da direita para a esquerda e **não pode haver caminhos com número de saltos diferente** até a aplicação. Config mais larga que a cadeia real = IP forjável. Fonte: https://expressjs.com/en/guide/behind-proxies.html |
| **Sem proxy** | endereço do socket (`req.socket.remoteAddress`) | Ignore `X-Forwarded-For` por completo. |

Se não houver IP confiável, não use `"desconhecido"` como chave compartilhada sem pensar: todos os sem-IP cairiam no mesmo balde (vira bloqueio em massa) — use um limite global conservador para esse balde e alerte.

## Padrão correto

```ts
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";
import { ipAddress } from "@vercel/functions";   // Vercel. Cloudflare: req.headers.get("cf-connecting-ip") (origem só aceita a Cloudflare). Express: req.ip com 'trust proxy' correto.

const redis = Redis.fromEnv();
const limiteDuroAlvoMaisIp = new Ratelimit({ redis, limiter: Ratelimit.slidingWindow(5, "15 m"),  prefix: "login:par" });
const limitePorIp          = new Ratelimit({ redis, limiter: Ratelimit.slidingWindow(30, "15 m"), prefix: "login:ip"  });
const limitePorAlvo        = new Ratelimit({ redis, limiter: Ratelimit.slidingWindow(20, "15 m"), prefix: "login:alvo" });

export async function POST(req: Request) {
  const { email } = await req.json();
  const alvo = String(email).trim().toLowerCase();
  const ip = ipAddress(req) ?? "sem-ip";           // IP da fonte confiável da plataforma, nunca o x-forwarded-for cru

  const [par, porIp, porAlvo] = await Promise.all([
    limiteDuroAlvoMaisIp.limit(`${alvo}|${ip}`),    // bloqueia SÓ quem está atacando (esse IP contra esse alvo)
    limitePorIp.limit(ip),                           // força bruta espalhada por vários e-mails
    limitePorAlvo.limit(alvo),                       // ataque distribuído contra um e-mail
  ]);
  if (!par.success || !porIp.success) {
    return new Response("Muitas tentativas", { status: 429, headers: { "Retry-After": "900" } });
  }
  // Por alvo (sem IP): NÃO bloqueia o dono da conta — degrada: exige CAPTCHA/atraso progressivo e avisa o dono.
  const exigirDesafio = !porAlvo.success;
  // ... autenticação (se exigirDesafio, validar o token do CAPTCHA antes de checar a senha)
}
```

```ts
// CORS restrito em endpoint autenticado
app.use(cors({
  origin: ["https://app.dominio.com"], // allowlist explícita, nunca "*" nem refletir Origin
  credentials: true,
}));
```
Regras de CORS (MDN): com cookies/credenciais o servidor **não pode** responder `Access-Control-Allow-Origin: *` (o navegador bloqueia a resposta) — tem de ser uma origem explícita; `Access-Control-Allow-Headers/Methods/Expose-Headers` também não aceitam `*` nesse caso; se a origem permitida varia por requisição (lista de permitidos), enviar `Vary: Origin`. **Refletir o `Origin` recebido sem comparar com a lista** reabre exatamente a brecha que o `*` fechava. (fonte oficial conferida em 2026-12-12: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)

## Antipadrões

- Rate limit só por IP (quebra com NAT corporativo e é contornado por proxies)
- Usar `req.headers.get("x-forwarded-for")` direto como identidade do cliente (forjável e pode ser uma lista)
- Bloquear a conta inteira após N erros **só por e-mail** (a vítima é trancada pelo atacante)
- Rate limit em memória do processo em ambiente serverless/multi-instância (cada instância conta separado)
- Rate limit "no frontend" (botão desabilitado) — o atacante chama a API direto
- `cors({ origin: true, credentials: true })` = qualquer site lê respostas autenticadas
- Quebrar contrato sem aviso (campo muda de tipo em `/v1/`)
- Documentação OpenAPI desatualizada em relação à implementação
- Sunset sem migration path; "deprecação soft" que dura anos
- Chamar de "RFC 8594" o header `Deprecation`: a RFC 8594 define **`Sunset`** (data em que o recurso deve parar de responder); o header **`Deprecation`** é da **RFC 9745** (março/2025). Os dois se complementam: a data do `Sunset` não pode ser anterior à do `Deprecation`. (fonte oficial conferida em 2026-12-12: https://www.rfc-editor.org/rfc/rfc9745.html e https://www.rfc-editor.org/rfc/rfc8594.html)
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
- RFC 6585 (status 429), RFC 8594 (Sunset header), RFC 9745 (Deprecation header), W3C Trace Context
- MDN Web Docs — CORS (https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)
- Docs de IP do cliente: Vercel (request headers, `@vercel/functions`), Cloudflare (HTTP headers), Express (behind proxies) — links na seção "IP real do cliente"
- Docs Kong (rate-limiting plugin), AWS API Gateway (usage plans/throttling), Apigee, Upstash Ratelimit
- Twilio Anti-Fraud (SMS pumping)
- Estudo-base 05, domínio "API Gateway, Versionamento e Deprecação"

# WAF / DDoS / Bots / Rate limiting / Headers de segurança
> Consultado por: auditor-seguranca. Fonte: estudo-base 03 + OWASP Core Rule Set v4, AWS WAF/Shield docs, Cloudflare WAF/Bot Management/Turnstile docs, OWASP Secure Headers Project, OWASP CSRF Prevention Cheat Sheet, NIST SP 800-63B.

Relacionado em `ai-vibe-coding.md`: ITEM 13 (auth + rate limit em todo endpoint), ITEM 14 (capar custo de API de IA — auditor-operacao), ITEM 15 (DDoS via Cloudflare/Vercel edge — auditor-operacao). Aqui fica a visão de segurança; não duplicar.

## Princípio operacional

**Defesa em camadas, do lado de fora para dentro:**
1. DNS/Anycast + proteção DDoS L3/L4 (Cloudflare, AWS Shield, GCP Cloud Armor)
2. WAF L7 com regras gerenciadas (OWASP CRS / managed rules) + regras próprias
3. Bot management (desafio JS invisível, comportamento)
4. Rate limiting por IP, por usuário e por API key — **no edge E na aplicação**
5. Origin shielding: a origem só aceita tráfego vindo do CDN

O WAF reduz ruído, não corrige código: injeção, XSS e BOLA têm de ser corrigidos na aplicação. Este auditor roda 100% local — avaliar por configuração (IaC, `vercel.json`, middleware, headers no código), nunca disparando tráfego contra o alvo.

### Distinção de vetores

| Vetor | Característica | Mitigação |
|---|---|---|
| DDoS volumétrico (L3/L4) | Inundar link/CPU | Anycast scrubbing (Cloudflare, Shield Advanced) |
| DDoS de aplicação (L7) | Muitas requisições HTTP "legítimas" | Rate limit + desafio JS no WAF |
| Scraping | Coleta de preço/conteúdo | Rate limit + bot management |
| Credential stuffing | Login com senhas vazadas de outros sites | MFA + rate limit por usuário + checagem de senha vazada |
| Carding / fraude | Testar cartões roubados no checkout | Stripe Radar/Sift + 3DS + rate limit no checkout |
| Account takeover | Sessão roubada, troca de senha | Alerta de novo dispositivo, step-up auth |

## O que procurar no código

```bash
# WAF / CDN na frente?
rg -n 'aws_wafv2|aws_shield|google_compute_security_policy|cloudflare_ruleset|cloudflare_zone_settings' -g '*.tf'
ls vercel.json netlify.toml wrangler.toml 2>/dev/null
rg -n '"firewall"|"attackChallengeMode"|DefaultAction.*Count|override_action.*count' .

# Rate limiting na aplicação
rg -l 'express-rate-limit|@upstash/ratelimit|rate-limiter-flexible|slowapi|django-ratelimit|throttle|@nestjs/throttler'
rg -n 'export (async )?function (GET|POST)|app\.(get|post)\(' src app | rg -i 'search|busca|export|relatorio|login|signup|reset|ai|gerar'

# Bots em formulários públicos
rg -l 'turnstile|hcaptcha|recaptcha|botid|bot-fight'

# Headers de segurança
rg -n 'Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|frame-ancestors|X-Content-Type-Options|Referrer-Policy|Permissions-Policy' next.config.* middleware.* vercel.json netlify.toml nginx*.conf _headers 2>/dev/null
rg -l 'helmet\(' .

# CSRF em forms tradicionais (server-rendered, sessão por cookie)
rg -l 'csurf|csrf_token|csrfToken|@csrf|CsrfViewMiddleware|SameSite'

# Métodos HTTP desnecessários
rg -n 'TRACE|app\.all\(' .
```

Origem exposta: registro DNS apontando direto para IP da origem, ou security group/firewall da origem aberto a `0.0.0.0/0` quando há CDN na frente — atacante descobre o IP pelo histórico de DNS e pula o WAF.

## Checks com severidade

| Check | Severidade |
|---|---|
| Endpoints caros (busca, export, geração com IA, upload) sem rate limit específico | ALTO |
| Login/signup/reset sem rate limit (ver `iam-authz.md`) | ALTO |
| CSRF token ausente em forms tradicionais com sessão por cookie (não-SPA) | ALTO |
| Origem com IP público aceitando tráfego de qualquer lugar mesmo com CDN na frente | ALTO |
| Aplicação exposta direto na internet sem WAF quando a plataforma oferece (AWS sem CloudFront/WAF, GCP sem Cloud Armor) | MÉDIO |
| WAF em modo "count/detect" permanente em produção | MÉDIO |
| Rate limiting só no WAF, não na aplicação (sem defesa em profundidade) | MÉDIO |
| Rate limit só por IP em API autenticada (NAT e botnets contornam) — adicionar por usuário/chave | MÉDIO |
| Formulário público (contato, cadastro, lead) sem proteção de bot (Turnstile, hCaptcha, Bot Fight Mode) | MÉDIO |
| CSP ausente | MÉDIO |
| HSTS ausente (detalhe em `tls-certificados.md`) | MÉDIO |
| X-Frame-Options / `frame-ancestors` ausente (clickjacking) | MÉDIO |
| X-Content-Type-Options: nosniff ausente | MÉDIO |
| Referrer-Policy ausente | MÉDIO |
| Permissions-Policy ausente | MÉDIO |
| Checkout sem fraud scoring/3DS em produto com cartão | MÉDIO (detalhe Stripe: auditor-produto) |
| WAF logs sem alerta de pico de bloqueios | BAIXO |
| Métodos HTTP desnecessários aceitos (TRACE, `app.all`) | BAIXO |
| OWASP CRS em paranoia alta sem tuning (quebra uso legítimo) | BAIXO |

Se o projeto é CLI local, extensão ou script sem servidor público: marcar domínio como **não-aplicável**.

## Padrão correto

```ts
// middleware.ts (Next.js) — rate limit por IP e por usuário com Upstash
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';
const limiteLogin = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(5, '1 m') });
const chave = usuarioId ?? req.headers.get('x-forwarded-for') ?? 'anonimo';
const { success } = await limiteLogin.limit(`login:${chave}`);
if (!success) return new Response('Muitas tentativas', { status: 429 });
```
```js
// next.config.js — headers de segurança
headers: async () => [{ source: '/(.*)', headers: [
  { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
]}]
```
CSP precisa ser ajustada aos scripts reais (pixels, checkout, analytics); começar em `Content-Security-Policy-Report-Only` e só então bloquear.

## Antipadrões

- WAF em "count mode" eterno: nunca bloqueia, vira teatro.
- Rate limit só por IP.
- Captcha visível em tudo: derruba conversão; usar desafio invisível só em fluxos de risco.
- Origem com IP público sem allowlist do CDN.
- Detectar bot só por User-Agent (trivial de forjar).
- MFA opcional em conta administrativa; SMS como único segundo fator.
- Fraud score do Stripe ignorado ("aprova tudo da fila de revisão").
- Copiar CSP com `'unsafe-inline' 'unsafe-eval' *` — equivale a não ter.

## Como explicar ao usuário leigo

- **WAF** [um filtro na frente do site que barra pedidos com cara de ataque] — é o segurança da porta da loja revistando quem parece suspeito antes de entrar.
- **DDoS** [milhares de computadores acessando ao mesmo tempo para derrubar o site] — é uma multidão falsa bloqueando a porta para o cliente real não entrar.
- **Rate limiting** [limite de quantas vezes alguém pode tentar algo por minuto] — é o caixa eletrônico que trava o cartão depois de 3 senhas erradas.
- **Bot** [programa que finge ser pessoa] — Turnstile/hCaptcha é o "prove que você é humano", de preferência invisível para não atrapalhar a venda.
- **Headers de segurança** [instruções que o site manda ao navegador sobre o que é permitido] — são as regras da casa coladas na porta: "não abra este site dentro de outro", "só carregue scripts daqui".
- **CSRF** [um site malicioso que faz seu navegador enviar um formulário no seu site sem você saber] — é alguém assinando um cheque em seu nome usando sua caneta enquanto você está distraído.

## Fontes

- Estudo-base 03, domínio WAF/DDoS/Anti-bot/Fraud (camadas, vetores, checks, antipadrões)
- OWASP Core Rule Set v4 (github.com/coreruleset)
- AWS WAF e AWS Shield docs; GCP Cloud Armor docs
- Cloudflare WAF, Bot Management, Turnstile e Learning Center
- OWASP Secure Headers Project; MDN (CSP, Permissions-Policy, Referrer-Policy)
- OWASP CSRF Prevention Cheat Sheet
- NIST SP 800-63B (MFA, SMS restrito)
- `references/ai-vibe-coding.md` itens 13, 14, 15

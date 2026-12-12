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
rg -n 'Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|frame-ancestors|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|Cross-Origin-(Opener|Embedder|Resource)-Policy' next.config.* middleware.* vercel.json netlify.toml nginx*.conf _headers 2>/dev/null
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
| `Cross-Origin-Opener-Policy` ausente em páginas sensíveis (admin, pagamento, dados pessoais) — janelas abertas por outro site mantêm referência à sua (XS-Leaks) | BAIXO (defesa em profundidade) |
| `Cross-Origin-Resource-Policy` ausente em respostas privadas que podem ser carregadas por `<img>/<script>/<link>` de outro site (imagens/arquivos de usuário, JSON autenticado) | BAIXO (MÉDIO se o recurso é sensível e autenticado por cookie) |
| `Cross-Origin-Embedder-Policy: require-corp` ligado **sem** revisar terceiros (pixels, analytics, checkout, fontes, vídeo) — quebra o carregamento do que não tem CORP/CORS | MÉDIO (falha de disponibilidade/conversão, não de segurança) |
| COOP `same-origin` em página que abre popup de OAuth/pagamento e depende do `window.opener` — o popup perde a referência | MÉDIO (testar o fluxo; usar `same-origin-allow-popups` se necessário) |
| CORS permissivo: `Access-Control-Allow-Origin: *` com cookies/credenciais, origem refletida sem comparar com lista, `null` permitido | ALTO (detalhe e código em `api-gateway.md`, seção CORS) |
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
import { ipAddress } from '@vercel/functions';
const limiteLogin = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(5, '1 m') });
// IP do cliente: NÃO ler 'x-forwarded-for' cru (forjável/lista). Usar a fonte confiável da plataforma:
// Vercel -> ipAddress(req) de '@vercel/functions'; Cloudflare -> CF-Connecting-IP (origem só aceita a Cloudflare);
// Express -> req.ip com 'trust proxy' configurado com os saltos reais. Detalhes e fontes: references/api-gateway.md ("IP real do cliente").
const chave = usuarioId ?? ipAddress(req) ?? 'sem-ip';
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
  // COOP/COEP/CORP NÃO entram no bloco global por padrão: ver "Isolamento de origem cruzada" abaixo. Ex. só nas rotas sensíveis
  // (admin/pagamento) e depois de testar OAuth/checkout: { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' }
]}]
```
CSP precisa ser ajustada aos scripts reais (pixels, checkout, analytics); começar em `Content-Security-Policy-Report-Only` e só então bloquear.

## Isolamento de origem cruzada (COOP, COEP, CORP) e CORS

Três cabeçalhos diferentes, que se confundem com o CORS. São **defesa em profundidade para navegador** (não se aplicam a clientes que não são navegador, como uma API consumida só por servidor); ligue com teste, porque COEP e COOP podem quebrar integrações.

| Cabeçalho | O que faz | Valores | Quando usar |
|---|---|---|---|
| **`Cross-Origin-Opener-Policy` (COOP)** | Decide se a página compartilha o "grupo de navegação" com a janela que a abriu; `same-origin` corta a referência entre janelas de origens diferentes (bloqueia vazamentos que usam `window.open`/`opener`) | `unsafe-none` (padrão), `same-origin-allow-popups`, `same-origin`, `noopener-allow-popups` | Páginas sensíveis: `same-origin` (valor recomendado pela OWASP). Se a página abre popup de OAuth/pagamento e precisa guardar a referência, `same-origin-allow-popups` — e **teste o fluxo de login** (o provedor precisa estar com COOP `unsafe-none`/ausente) |
| **`Cross-Origin-Embedder-Policy` (COEP)** | Controla quais recursos de outras origens a página pode embutir no modo `no-cors`; exige que cada recurso de terceiro permita explicitamente (via CORP ou CORS) | `unsafe-none` (padrão), `require-corp`, `credentialless` | **Só** quando precisa do *isolamento de origem cruzada* (`SharedArrayBuffer`, `performance.now()` preciso): exige COOP `same-origin` **+** COEP `require-corp` ou `credentialless`. Com `require-corp`, pixels, CDNs, vídeo e iframes de terceiros sem CORP/CORS **deixam de carregar**; `credentialless` carrega sem cookies. Para site comum de marketing/checkout, **não ligue sem necessidade** |
| **`Cross-Origin-Resource-Policy` (CORP)** | Dono do recurso diz quem pode carregá-lo em `no-cors` (`<img>`, `<script>`, `<link>`); defende contra leituras tipo Spectre antes que a resposta chegue ao processo do atacante | `same-origin`, `same-site`, `cross-origin` | Em respostas **privadas** (arquivos/imagens de usuário, JSON autenticado): `same-origin` ou `same-site` (a OWASP lista `same-site` como valor recomendado). Em ativos **públicos** que outros sites devem embutir (CDN de fonte/imagem): `cross-origin` |

CORP e COEP são complementares: o COEP da página embutidora exige que o recurso tenha **CORP ou CORS** que o autorize; o `crossorigin` no HTML sozinho não concede permissão.

**CORS não é isso.** CORS é o mecanismo que deixa uma página de **outra origem ler** a resposta da sua API; o erro clássico é abrir demais. Regras mínimas (código e checks em `references/api-gateway.md`, seção CORS — manter as duas referências consistentes): nunca `Access-Control-Allow-Origin: *` junto com cookies/credenciais (o navegador bloqueia e, pior, quem "corrige" refletindo o `Origin` reabre a brecha); usar lista exata de origens permitidas; **nunca permitir a origem `null`**; enviar `Vary: Origin` quando a resposta muda conforme a origem; `*` só em API pública sem credenciais. Não confundir com `frame-ancestors` (quem pode **enquadrar** sua página).

(fonte oficial conferida em 2026-12-12: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy , https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS , https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

## Antipadrões

- Ligar `Cross-Origin-Embedder-Policy: require-corp` num site com pixels/checkout de terceiros sem testar (some conteúdo e conversão)
- Copiar COOP/COEP/CORP de um guia sem entender o que cada um protege; confundir CORP/COEP com CORS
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
- **COOP / COEP / CORP** [três regras sobre quem pode abrir, embutir ou carregar o seu conteúdo a partir de outros sites] — são as regras de visita do prédio: quem pode ficar com a chave da sua sala (COOP), que tipo de visitante de fora você aceita no seu escritório (COEP) e quem pode levar cópia dos seus papéis (CORP). Apertar demais impede até o entregador legítimo (um pixel ou checkout de terceiro) de entrar.
- **CORS** [lista de quais outros sites podem ler as respostas da sua API pelo navegador do cliente] — `*` é deixar qualquer pessoa pegar recado em seu nome.

## Fontes

- Estudo-base 03, domínio WAF/DDoS/Anti-bot/Fraud (camadas, vetores, checks, antipadrões)
- OWASP Core Rule Set v4 (github.com/coreruleset)
- AWS WAF e AWS Shield docs; GCP Cloud Armor docs
- Cloudflare WAF, Bot Management, Turnstile e Learning Center
- OWASP Secure Headers Project; MDN (CSP, Permissions-Policy, Referrer-Policy)
- OWASP CSRF Prevention Cheat Sheet; OWASP HTTP Headers Cheat Sheet (COOP/COEP/CORP/CORS)
- MDN: Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, Cross-Origin-Resource-Policy, CORS
- `references/api-gateway.md` (IP real do cliente, CORS, bloqueio de conta)
- NIST SP 800-63B (MFA, SMS restrito)
- `references/ai-vibe-coding.md` itens 13, 14, 15

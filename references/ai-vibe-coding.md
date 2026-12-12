# AI Vibe Coding — Referência de Segurança

> Esta referência cobre o playbook de segurança específico para apps construídos com assistência de IA (Claude Code, Cursor, v0, Bolt, Lovable, Replit Agent). Foco no perfil "vibe coder" — pessoa que descreve o que quer e a IA escreve o código. Os 24 itens estão organizados em 5 famílias.

## Quem usa este documento

- **Auditor de Segurança Avançada (`auditor-seguranca`)** → itens 1, 2, 3, 4, 10, 11, 12, 13, 19
- **Auditor de Dados & Integrações (`auditor-dados`)** → itens 5, 6, 7, 8, 9, 16, 17, 18, 20, 22, 24
- **Auditor de Operação (`auditor-operacao`)** → itens 14, 15, 22, 23
- **Auditor de Produto (`auditor-produto`)** → itens 21
- **MODO A do SKILL.md** → consultar como checklist no planejamento

---

## Os 24 Checks (índice rápido)

### Authentication & Sessions
1. Session lifetime ≤ 7 dias com refresh token rotation
2. **Nunca usar auth feita pela IA — usar Clerk / Supabase / Auth0**
3. API keys em `process.env`, nunca no cliente

### Secure API Development
4. Rotacionar secrets a cada 90 dias mínimo
5. **IA deve verificar pacotes sugeridos antes de instalar**
6. Sempre versões mais novas e seguras
7. `npm audit fix` (ou equivalente) após cada build
8. Sanitizar inputs com parameterized queries SEMPRE

### API & Access Control
9. Row-Level Security no banco desde o dia 1
10. **Remover todos os console.log antes do deploy**
11. CORS com allow-list explícito
12. **Validar URLs de redirect com allow-list (Open Redirect)**
13. Auth + rate limit em todo endpoint

### Data & Infrastructure
14. **Capar custo de API de IA — no código E no dashboard**
15. DDoS protection via Cloudflare ou Vercel edge
16. Storage com isolamento por usuário
17. **Validar uploads por magic bytes, não por extensão**
18. Verificar assinatura de webhook antes de processar

### Other Rules
19. Permissões SEMPRE no servidor (UI não é segurança)
20. Log de ações críticas (deleções, role, payments, exports)
21. Fluxo real de deleção de conta (LGPD)
22. Backup automatizado + testado de verdade
23. Test e prod completamente separados
24. **Webhooks nunca tocam sistemas reais em test**

> **Em negrito:** os 7 itens que foram MAL ou NÃO cobertos pelos auditores base — esta referência é a fonte canônica deles. Os demais estão aprofundados nos manuais de domínio de cada família.

---

## ITEM 2 — Nunca usar auth feita pela IA. Usar Clerk, Supabase Auth ou Auth0.

### O quê

Login/cadastro/recuperação de senha é o subsistema mais crítico do app inteiro. **Nunca** deixar a IA escrever isso do zero. Sempre usar provedor estabelecido: Clerk, Supabase Auth, Auth0, NextAuth (com provider, não JWT manual), Firebase Auth, AWS Cognito.

### Por quê

A IA gera código de auth que **parece funcionar** em testes felizes, mas vaza de formas silenciosas:
- Comparação de senha com `==` em vez de `crypto.timingSafeEqual` → timing attack
- JWT secret hardcoded ou previsível
- Sem proteção contra brute force (rate limit em login ausente)
- Sem MFA, sem device fingerprint, sem detecção de comportamento anômalo
- Tokens sem rotação, sessão sem expiração
- Recuperação de senha com URL previsível (UUIDv1) ou token sem expiração
- `password reset` que não invalida sessões antigas
- OAuth implementado com bugs sutis (state parameter ausente, redirect_uri não validado)

Provedores especializados resolvem isso há anos, com pentest contínuo, bug bounty e compliance (SOC2/HIPAA/PCI). Para usuário leigo: **autenticação é como segurança de prédio — você contrata uma empresa especializada com porteiro treinado, câmeras, controle de acesso. Você não tenta fazer cadeado caseiro.**

### Como verificar (estaticamente)

Sinais de auth caseiro (CRÍTICO):
- Arquivo `auth.ts` / `auth.js` / `users.controller.*` que faz `bcrypt.compare` ou pior `===` em hash
- `jwt.sign` chamado diretamente com `process.env.JWT_SECRET` no código de aplicação (sem provider intermediário)
- Rota `/api/login` que retorna JWT manualmente sem passar por Clerk/Supabase/Auth0
- Rota `/api/reset-password` que gera token próprio
- Função `verifyPassword` ou `hashPassword` escrita manualmente
- `localStorage.setItem('token', ...)` (token em local storage para SPA = vulnerável a XSS)
- `req.session.user = user` salvo direto sem middleware de provider

Sinais de auth correto (OK):
- `@clerk/nextjs`, `@supabase/auth-helpers-*`, `@auth0/nextjs-auth0`, `next-auth` com provider
- Middleware fornecido pelo provider em vez de `if (req.headers.authorization)` manual
- Senhas/MFA gerenciadas no dashboard do provider, não em tabela local

### Como corrigir

Migração faseada:
1. Escolher provider (recomendação leiga: **Clerk** se Next.js, **Supabase Auth** se já usa Supabase como banco, **Auth0** se enterprise/B2B)
2. Provisionar conta + criar app no provider
3. Migrar usuários existentes (cada provider tem import de bcrypt hash — Clerk e Supabase aceitam hash bcrypt na importação)
4. Trocar middleware/rotas para usar SDK do provider
5. Manter rota antiga durante janela de transição (1-2 semanas) para usuários relogarem
6. Remover código de auth caseiro depois que telemetria mostrar zero uso

**Analogia leiga:** [autenticação caseira é como tentar fazer fechadura biométrica em casa com Arduino — vai funcionar 90% do tempo, mas o ladrão exploit 10% restante e perde TUDO. Clerk/Supabase/Auth0 são empresas que vivem só de fazer essas fechaduras para milhões de apps, com time inteiro de segurança 24h.]

### Severidade

- Auth caseira em produção com dado real de usuário: **CRÍTICO** (resolver antes de qualquer outra coisa)
- Auth caseira em MVP sem usuários reais: **ALTO** (resolver antes de lançar)
- Auth com provider mas mal configurado (ex: sem MFA opcional para admin): **MÉDIO**

---

## ITEM 5 — IA deve verificar pacotes sugeridos antes de instalar

### O quê

Quando a IA sugere `npm install algum-pacote`, ela deve verificar antes:
- Pacote existe no registro oficial?
- Quantos downloads/semana? (menos de 1000 = suspeito para pacote utilitário comum)
- Última atualização? (sem commit há 3+ anos = manutenção morta)
- GitHub stars + número de mantenedores?
- Sem CVEs abertos no Snyk/GitHub Advisory?
- Nome não é typosquat de pacote popular? (ex: `expres` em vez de `express`, `lodahs` em vez de `lodash`)

### Por quê

Em 2024-2025 atacantes começaram a publicar pacotes maliciosos com nomes parecidos a pacotes populares **apontando para sugestões frequentes de LLMs**. A IA "imagina" um pacote (alucinação) que parece razoável, sugere o nome — o atacante já publicou esse nome no registro com malware. Isso se chama **slopsquatting**.

Evidência (pesquisa revisada por pares): o estudo "We Have a Package for You!" (USENIX Security 2025) gerou 576.000 amostras de código com 16 LLMs e mediu que, em média, **pelo menos 5,2% dos pacotes sugeridos por modelos comerciais e 21,7% dos sugeridos por modelos de código aberto não existiam**, somando 205.474 nomes alucinados distintos — o fenômeno é "persistente e sistêmico", o que é o que torna o ataque viável (o atacante registra o nome que os modelos costumam inventar). (fonte oficial conferida em 2026-12-12: https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)

Nomes **ilustrativos** (inventados para este documento, NÃO são pacotes maliciosos reais catalogados): `express-json-helper-pro`, `react-form-validator-utils`, `lodash-deep-merge-safe` — parecem plausíveis, mas se não aparecem no registro oficial com histórico, downloads e repositório verificáveis, são exatamente o formato que um slopsquatter registraria. Uma versão anterior deste texto citava três nomes específicos como "detectados pelo Socket.dev"; essa atribuição não pôde ser verificada em fonte primária e foi removida [conferir na fonte oficial caso queira recolocar casos reais — ex.: o blog da Socket sobre slopsquatting (https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks), que não pôde ser lido em 2026-12-12 (HTTP 403)].

Também há **supply chain attacks** clássicos: pacote legítimo é comprado/comprometido, atacante publica versão maliciosa em patch (de `1.2.3` para `1.2.4`).

### Como verificar (no momento da instalação)

Antes de `npm install X` ou `pip install X`, a IA (ou o vibe coder) deve checar:
- `npm view <pacote>` ou `pip show <pacote>` → idade, mantenedores, links
- Acessar `npmjs.com/package/<pacote>` → checar README, downloads, manutenção
- Buscar `<pacote> CVE` no Snyk
- Se o pacote tem menos de 100 estrelas no GitHub e a IA está sugerindo confiantemente, **suspeita máxima** — confirmar com humano

### Como corrigir um app já comprometido

- Auditar `package-lock.json` / `requirements.txt` com `socket.dev`, `snyk test`, `npm audit`
- Lista de pacotes recém-adicionados nas últimas 30 dias merece revisão manual
- Configurar **Socket** ou **Snyk** no CI para bloquear pacote suspeito no PR
- Rodar `npm audit --omit=dev --audit-level=high` no CI (a flag `--audit-level` define a partir de que gravidade o `npm audit` sai com código de erro; ela pertence ao `npm audit`, não ao `npm install`). O `npm audit` precisa de rede: envia a lista de dependências ao registro. (fonte oficial conferida em 2026-12-12: https://docs.npmjs.com/cli/v10/commands/npm-audit)

**Analogia leiga:** [a IA é como um amigo entusiasmado que diz "use esse aplicativo, baixei sem ler nada, parece bom" — mas pode estar baixando um vírus disfarçado de calculadora. Você sempre verifica de quem é, há quanto tempo existe, e se outros confiam.]

### Severidade

- Pacote suspeito instalado em produção: **CRÍTICO** (potencial RCE)
- Pacote abandonado com CVE conhecido em path crítico: **ALTO**
- Sem processo de revisão de pacote novo: **MÉDIO**

---

## ITEM 10 — Remover todos os console.log antes do deploy

### O quê

`console.log`, `console.debug`, `console.info`, `console.error` (com payload), `print` (Python), `dump`, `var_dump` (PHP), `puts` (Ruby) — qualquer instrução de log de debug — **NUNCA** vão pra produção.

### Por quê

Três motivos sérios:
1. **Vazamento de PII e secrets:** vibe coder colocou `console.log("user logged in:", user)` para debugar, esqueceu, foi pro deploy. Logs do provedor (Vercel, Cloudflare, AWS) ficam vazados se conta for comprometida, e MOSTRAM emails, senhas em request, JWT tokens, API keys.
2. **Performance:** `console.log` é síncrono em Node, e em frontend o objeto fica retido em memória pelo DevTools.
3. **Revelação de implementação:** atacante abre DevTools, vê seu console contando "encrypting with key XYZ", "querying users table", "checking admin role" — descobre estrutura interna e vetores de ataque.

### Como verificar (estaticamente)

```bash
# JavaScript/TypeScript
grep -rE 'console\.(log|debug|info|warn|error)' src/ --include='*.ts' --include='*.tsx' --include='*.js' --include='*.jsx'

# Python
grep -rE '^\s*print\(' src/ --include='*.py'

# PHP
grep -rE 'var_dump|print_r|dd\(' src/ --include='*.php'
```

Se aparecer em arquivos que vão pro bundle de produção (não em testes ou seeds), é violação.

### Como corrigir

Três níveis:
1. **Quick fix:** rodar `npx eslint --rule 'no-console:error' --fix src/` para deletar
2. **Permanente:** adicionar `no-console: 'error'` no `.eslintrc` + lint no CI bloqueando PR
3. **Logger estruturado:** substituir todos os debug logs por logger real (`pino`, `winston`, `loguru`) que vai pra serviço de log central com mascaramento automático de PII

Build configs também podem ajudar:
- Next.js: usar `compiler.removeConsole` em `next.config.js` para produção
- Vite: usar `esbuild.drop: ['console', 'debugger']` em build
- Webpack: `terser-webpack-plugin` com `compress.drop_console: true`

**Analogia leiga:** [`console.log` é como anotar a senha do seu cofre num post-it na geladeira "só pra lembrar enquanto monto a senha". Funciona enquanto você está testando, mas quando vier visita você esqueceu de tirar — e qualquer um vê.]

### Severidade

- `console.log` com token, senha, email, CPF, dado de pagamento: **CRÍTICO**
- `console.log` revelando lógica interna em código sensível: **ALTO**
- `console.log` benigno (`console.log('clicked')`) em produção: **MÉDIO** (limpa por princípio)

---

## ITEM 12 — Validar URLs de redirect contra allow-list (Open Redirect)

### O quê

Toda funcionalidade que pega URL externa e redireciona o usuário precisa validar essa URL contra uma allow-list de domínios permitidos. Casos típicos:
- `/auth/callback?redirect=...` (depois de login, manda usuário pra onde ele estava)
- `/share?url=...` (compartilhar link)
- OAuth `redirect_uri`
- Webhook handler que faz `fetch(req.body.callback_url)`
- Link de email de boas-vindas com `?next=...`

### Por quê

**Open Redirect** é um vetor que parece inofensivo mas habilita phishing escalado:

1. Atacante manda email/SMS: "Sua conta foi bloqueada, clique aqui: `https://seu-site-confiavel.com/auth/login?redirect=https://atacante-falso.com/seu-site-confiavel`"
2. Vítima vê o domínio real (seu-site-confiavel.com), confia
3. Após login, é redirecionada para o domínio do atacante (que copiou seu visual)
4. Atacante captura sessão / cobra cartão / coleta CPF

Também é base para **SSRF** quando a URL é consumida pelo servidor (não só redirect): atacante envia `redirect_uri=http://169.254.169.254/latest/meta-data/iam/security-credentials/` (endpoint metadata da AWS) e exfiltra credenciais do servidor.

### Como verificar (estaticamente)

Procurar padrões:
```bash
# Node/Next.js
grep -rE 'res\.redirect\([^)]*req\.(query|body|params)' src/

# Backend Python
grep -rE 'redirect\([^)]*request\.(args|GET|POST)' src/

# Frontend (também vulnerável se usa window.location)
grep -rE 'window\.location\s*=\s*[a-z]+' src/
```

Se a URL vem da request sem validação, é vulnerável.

### Como corrigir

Sempre validar contra allow-list explícita:

```typescript
const ALLOWED_REDIRECT_HOSTS = new Set([
  'app.meusite.com',
  'admin.meusite.com',
  'www.meusite.com',
])

function safeRedirect(rawUrl: string, fallback = '/'): string {
  try {
    const url = new URL(rawUrl, 'https://app.meusite.com')   // caminho relativo ("/painel") herda https + host próprio
    if (url.protocol !== 'https:') return fallback           // rejeita javascript:, data:, http:, file: ...
    if (!ALLOWED_REDIRECT_HOSTS.has(url.host)) return fallback
    const destino = url.pathname + url.search + url.hash
    // devolve só caminho relativo; "//evil.com" ou "/\evil.com" viram redirect para outro domínio
    if (!destino.startsWith('/') || destino.startsWith('//')) return fallback
    return destino
  } catch {
    return fallback
  }
}
```

(Testado em 2026-12-12 com Node: `/dashboard?a=1` e `https://www.meusite.com/x` passam (viram caminho relativo); `http://...`, `javascript:alert(1)`, `data:...`, `//evil.com`, `https://evil.com`, `https://evil.com?app.meusite.com`, `https://app.meusite.com//evil.com`, `/\evil.com` e porta diferente caem no `fallback`. A versão anterior deste exemplo não checava o protocolo e devolvia `pathname + search`, o que aceitava `https://app.meusite.com//evil.com` e devolvia `//evil.com`.)

Regras:
- Comparar `url.host` (não `url.hostname`, não substring) — substring permite `evil.com?meusite.com`
- Validar protocolo (`https:` apenas — o código acima faz `url.protocol !== 'https:'`) e devolver somente **caminho relativo** (`/...` e nunca `//...`)
- Para OAuth: `redirect_uri` deve estar pré-cadastrado no provider, nunca aceito dinamicamente
- Se a URL precisa ser externa (compartilhamento), redirecionar para página intermediária `/redirect?url=...` que mostra warning "você está saindo do site"

**Analogia leiga:** [um redirect sem allow-list é como um portal mágico que leva pra onde o estranho mandou um bilhete dizendo. Você precisa ter uma lista do que é "casa" — endereços onde é seguro mandar gente.]

### Severidade

- Open redirect em fluxo de auth (login callback): **CRÍTICO**
- Open redirect em fluxo de pagamento: **CRÍTICO**
- Open redirect que vira SSRF (server-side fetch): **CRÍTICO**
- Open redirect em link de "compartilhamento" público com mitigação parcial: **MÉDIO**

---

## ITEM 14 — Capar custo de API de IA no código E no dashboard

### O quê

Apps com IA (Claude, OpenAI, Anthropic, Gemini, Mistral, Groq, ElevenLabs, Replicate, Fal) podem custar centenas/milhares de reais por hora se: (a) loop infinito, (b) usuário malicioso faz requests em massa, (c) bug que reprocessa o mesmo prompt N vezes, (d) viral inesperado.

Capar significa duas camadas:
1. **Código:** rate limit por usuário (ex: 50 requests/dia para free, 500/dia para pago), timeout máximo por request, tamanho máximo de prompt
2. **Dashboard do provider:** Anthropic Console, OpenAI Platform, Google Cloud têm "spending limit" / "budget alert" / "hard cap" — configurar para R$X por dia, com hard stop

### Por quê

Casos reais documentados:
- Dev colocou OpenAI key no frontend "só pra testar" → bot encontrou em 3h, US$ 5000 em 12h
- App viralizou no Twitter → spike de 10000x no uso, fatura US$ 30000
- Bug em retry policy → mesmo prompt re-enviado 50000x em 6h
- Atacante criou conta gratuita, scriptou requests pesadas em loop → drenou créditos

Sem cap, vibe coder não dorme — porque a IA é generosa quando funciona, mas é um cofre aberto quando algo dá errado.

### Como verificar (estaticamente)

Procurar:
- Chamada a SDK de LLM (`anthropic.messages.create`, `openai.chat.completions.create`) sem middleware de rate limit antes
- `max_tokens` ausente ou muito alto (ex: 8000 quando 500 basta)
- Sem timeout no fetch para API externa
- Loop com chamada de LLM dentro sem guard de iteração máxima
- Endpoint público (`/chat`, `/ai`, `/generate`) sem auth + rate limit

Verificar configuração externa:
- Dashboard do provedor tem hard limit configurado?
- Tem alerta de spend acima de threshold?

### Como corrigir

Camada 1 (código):
```typescript
// Rate limit por user (usar Upstash Ratelimit, ou similar)
const ratelimit = new Ratelimit({
  redis,
  limiter: Ratelimit.fixedWindow(50, '1 d'), // 50 requests/dia
})

const { success } = await ratelimit.limit(`ai:${userId}`)
if (!success) throw new Error('Daily AI quota exceeded')

// Caps em cada chamada
await anthropic.messages.create({
  model: process.env.AI_MODEL!, // nome do modelo vem da configuração; consulte a lista atual do provedor (ex.: https://platform.claude.com/docs/en/about-claude/models/overview) e NÃO fixe nome de modelo no código
  max_tokens: 1024, // não passar de 1024 pra response
  messages: truncate(messages, 4000), // não mandar prompt gigante
})
```

Camada 2 (dashboard):
- Anthropic Console → Settings → Limits → "Monthly spend limit"
- OpenAI Platform → Billing → "Usage limits" → "Hard limit"
- Google Cloud → Billing → "Budget alerts" + Pub/Sub para auto-shutdown

Camada 3 (monitoramento):
- Dashboard interno mostrando custo/dia em tempo real
- Alerta no Slack/Telegram se custo do dia > 2x média

**Analogia leiga:** [usar API de IA sem cap é como dar cartão de crédito sem limite para um robô que toma decisão por você. Pode dar tudo certo... ou você acorda com R$ 30 mil de fatura porque ele entrou num loop apertando "enviar" a noite inteira.]

### Severidade

- Endpoint público de IA sem rate limit + sem cap no provider: **CRÍTICO** (financeiro)
- App com cap no código mas sem cap no provider (defesa única): **ALTO**
- Cap só por mês no provider, sem alerta de spike diário: **MÉDIO**

---

## ITEM 17 — Validar uploads por magic bytes, não por extensão

### O quê

Quando o app aceita upload (avatar, documento, vídeo, comprovante), validar o tipo real do arquivo lendo os **primeiros bytes** (magic bytes / file signature), nunca confiar em `.png` no nome do arquivo ou no `Content-Type` enviado pelo cliente.

### Por quê

Extensão é só texto. Atacante envia `payload.exe` renomeado para `payload.png` — se o servidor só checa a extensão, aceita. Pior: se o app abre/processa esse arquivo (com ImageMagick, ffmpeg, sharp), pode triggar uma vulnerabilidade conhecida desses processadores (CVE histórico Imagetragick, ffmpeg CVEs).

Content-Type também é controlado pelo cliente — atacante manda `Content-Type: image/png` para um `.php` real.

Exemplos de ataque real:
- **Polyglot files:** arquivo que é PNG válido E HTML/JS válido — sobe como avatar, é servido com `Content-Type: image/png`, mas browser interpreta como HTML se vier sem `X-Content-Type-Options: nosniff` → XSS armazenado
- **Web shell:** atacante sobe `shell.php.png` em servidor mal configurado que executa PHP por extensão alternativa
- **Decompression bomb:** PNG "bomba" que descomprime para 50GB → DoS no servidor

### Como verificar

Procurar:
```bash
# Validação só por extensão (vulnerável)
grep -rE '(\.endsWith|extension|fileExtension|path\.extname).*(png|jpg|pdf)' src/

# Confia no mimetype do cliente (vulnerável)
grep -rE 'file\.mimetype|req\.file\.type' src/
```

Se não há nenhum read dos primeiros bytes, é violação.

### Como corrigir

Usar biblioteca que lê magic bytes:

```typescript
// Node.js
import { fileTypeFromBuffer } from 'file-type'

const buffer = await req.file.buffer
const type = await fileTypeFromBuffer(buffer)
const ALLOWED = new Set(['image/jpeg', 'image/png', 'image/webp'])

if (!type || !ALLOWED.has(type.mime)) {
  throw new Error('Invalid file type')
}

// Tamanho
if (buffer.length > 5 * 1024 * 1024) throw new Error('Too big')

// Re-encode para sanitizar polyglot
const sanitized = await sharp(buffer).rotate().jpeg({ quality: 85 }).toBuffer()
```

Camadas defensivas:
1. Magic bytes (file-type, python-magic, mimemagic)
2. Tamanho máximo
3. Re-encoding (passar por sharp/ImageMagick com formato de saída controlado — elimina polyglot e metadata sensível)
4. Servir do CDN com `Content-Type` correto + `X-Content-Type-Options: nosniff` + `Content-Disposition: attachment` se for download
5. Storage isolado (S3 com bucket dedicado, sem permissão de execução)

**Analogia leiga:** [validar arquivo só pelo nome é como deixar entrar no prédio quem disser "sou o entregador" — sem olhar uniforme, sem crachá, sem cara. Magic bytes é olhar o conteúdo real: o crachá interno do arquivo que não dá pra trocar só renomeando.]

### Severidade

- Upload sem conferir o tipo real (magic bytes): **ALTO, CRÍTICO quando o arquivo é servido na mesma origem ou executado** (ex.: servido sem `nosniff` no mesmo domínio → XSS armazenado; incluído/executado pelo servidor → RCE). Mesma regra de `midia.md` e `storage-objetos.md`.
- Validação só por extensão em path que processa o arquivo: **ALTO**
- Validação por magic bytes mas sem re-encoding (polyglot ainda passa): **MÉDIO**

---

## ITEM 24 — Webhooks nunca tocam sistemas reais em ambiente de teste

### O quê

Em ambiente de teste/staging/dev, webhooks de provedores externos (Stripe, Twilio, SendGrid, Resend, Mailgun, Discord, Slack, GitHub) devem ser **isoladas** de sistemas reais. Significa:
- Webhook de pagamento de teste não cobra cartão real
- Webhook de email não dispara para inbox real de cliente
- Webhook de notificação não posta no Slack de produção
- Webhook de sync não escreve em banco de prod

### Por quê

Cenário real: dev configura Stripe em modo teste, coloca URL `https://staging.app.com/webhook/stripe` na conta Stripe. Tudo certo. Mas se o ambiente staging compartilha database com produção (ou usa as MESMAS credenciais Stripe live por engano), uma transação de teste no Stripe vira cobrança real no cartão.

Mais comum ainda: webhook handler em staging chama serviço de notificação que aponta para Slack workspace real → time de produção recebe alertas falsos de "venda fechada R$10.000" porque dev tava brincando.

Pior caso documentado: webhook de teste do GitHub configurado para deploy automático apontou para servidor de prod por engano.

### Como verificar

- Variáveis de ambiente: staging deve ter `STRIPE_KEY=sk_test_*`, prod deve ter `STRIPE_KEY=sk_live_*` — nunca trocados
- Slack/Discord webhook URL em staging deve apontar para canal `#staging-alerts`, não `#vendas`
- Email enviado em staging deve usar `Mailtrap`, `Ethereal`, ou domínio de teste (não a conta SendGrid de prod)
- Banco usado por staging deve ser réplica anonimizada, nunca DB live
- Filas (SQS, BullMQ) em staging não compartilham nomes com prod

Procurar:
```bash
# Mesma key entre envs (ruim)
grep -rE 'STRIPE.*sk_live' .env.staging .env.test
grep -rE 'STRIPE.*sk_live' src/  # nunca hardcoded

# Pontos para canais reais em staging
grep -rE 'slack.com/services/.*' .env.staging
```

### Como corrigir

Separação rígida:
1. **Credenciais distintas por ambiente** — provider tem conceito de "test mode" (Stripe sk_test_*, Twilio test creds, SendGrid sandbox)
2. **Webhook URLs específicas** — cada ambiente tem URL própria registrada no provider
3. **Banco de dados separado** — staging usa DB com dados sintéticos ou réplica anonimizada
4. **Channel de teste** — Slack/Discord apontam para canal `#staging-only` com tag visual `[STAGING]`
5. **Sandbox de email** — Mailtrap ou Ethereal em staging; nada chega em inbox de cliente real
6. **Feature flag de "live mode"** — código checa `if (env !== 'production') skipChargeCard()`

Pattern de proteção em código:
```typescript
async function sendWebhookSideEffect(event: WebhookEvent) {
  if (process.env.NODE_ENV !== 'production') {
    return logOnly(event)  // não chama serviço real
  }
  await realService.process(event)
}
```

**Analogia leiga:** [misturar webhook de teste com sistema real é como o piloto de simulador apertar o botão "decolar" achando que tá no Flight Simulator — mas tava conectado no avião real. Tem que ter parede física: o simulador NUNCA toca no avião.]

### Severidade

- Webhook de pagamento de teste cobrando cartão real: **CRÍTICO** (financeiro + reputação)
- Webhook de teste mandando email pra usuário real: **CRÍTICO** (LGPD + reputação)
- Webhook de teste posta em Slack de prod: **MÉDIO** (ruído operacional)
- Mesma DB entre staging e prod: **CRÍTICO** (transcende webhook, mas é o sintoma comum)

---

## Reforços de itens parcialmente cobertos

### Reforço item 1 — JWT sessions ≤ 7 dias com refresh token rotation

JWT sem refresh rotation: atacante que roube o token tem acesso até expirar (7 dias é janela aceitável). Com refresh rotation: cada uso do refresh emite par novo (access + refresh), o anterior fica inválido. Se atacante usar um refresh expirado/usado, **detecta uso indevido** (replay) e revoga sessão inteira.

Padrão recomendado:
- Access token: 15-60 minutos
- Refresh token: 7 dias, rotação obrigatória a cada uso
- Refresh token armazenado em cookie `httpOnly; Secure; SameSite=Strict`
- Backend mantém lista de refresh tokens válidos (Redis com TTL) — replay = revoga

Ver `references/iam-authz.md` para o padrão completo.

### Reforço item 6 — Sempre versões mais novas e seguras

Não basta `npm audit fix`. Habilitar Dependabot/Renovate com auto-merge para patches:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: 'npm'
    directory: '/'
    schedule: { interval: 'weekly' }
    groups:
      production-patches:
        update-types: ['patch']
      development-minor:
        dependency-type: 'development'
        update-types: ['patch', 'minor']
```

Critério: dependências em path crítico (auth, payments, crypto) sempre na major mais recente com >6 meses de estabilidade.

### Reforço item 11 — CORS com allow-list explícito

Errado: `Access-Control-Allow-Origin: *` em API com cookie de sessão
Errado: `Access-Control-Allow-Origin: <echo do origin>` sem validar contra lista
Certo: lista fixa de hosts permitidos, comparação exata, `credentials: true` apenas se necessário.

Ver a seção de CORS de `references/api-gateway.md` (fonte única: sem `*` com credenciais, sem refletir a origem, sem `null`, `Vary: Origin`). Em projeto Next.js, configurar em `next.config.js` ou middleware.

---

## Checklist consolidado (para MODO A — Planejamento)

Antes de codar feature nova, perguntar:

- [ ] Que auth está em uso? Se "vou fazer no zero" → **PARAR**, escolher Clerk/Supabase/Auth0
- [ ] Sessões ≤ 7 dias com refresh rotation?
- [ ] Algum pacote sendo adicionado? Verificado em npmjs/Snyk?
- [ ] Algum `console.log` que vai pra produção? Logger estruturado configurado?
- [ ] Algum redirect com URL do usuário? Allow-list montada?
- [ ] Algum input de busca/filtro chega no banco? Parameterized?
- [ ] RLS habilitado no banco desde a migração inicial?
- [ ] CORS com allow-list (não `*`)?
- [ ] Endpoints novos têm auth + rate limit?
- [ ] Chamada nova a API de IA? Rate limit por user + cap no dashboard?
- [ ] Upload aceito? Magic bytes + tamanho + re-encoding?
- [ ] Webhook novo? Assinatura HMAC validada + timestamp + idempotency?
- [ ] Webhook em staging não toca dado/serviço real?
- [ ] Permissões verificadas no servidor (não só na UI)?
- [ ] Ações críticas (delete, role change, payment, export) vão pro audit log?
- [ ] Fluxo de deleção de conta implementado (não só "desativa")?
- [ ] Backup automatizado E testado em sandbox de restore?

---

## Origens e créditos

- Playbook visual "AI Vibe Coding — Security Playbook" (24 regras em 5 seções) — fonte que motivou esta referência
- Anthropic Trust Center, OpenAI Safety Best Practices, OWASP Top 10 (2021; edição vigente 2025 em `references/codigo-owasp.md`), OWASP API Top 10 2023, OWASP LLM Top 10 (edição vigente 2025 em `references/ml-ai-infra.md`)
- Spracklen et al., "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs", USENIX Security 2025 (slopsquatting) — https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen
- Stripe Webhook Best Practices, Clerk + Supabase auth docs
- RFC 8252 (OAuth para apps nativos), RFC 6750 (Bearer Token)
- Caso Imagetragick (CVE-2016-3714), ffmpeg CVEs

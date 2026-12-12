# Secrets — chaves, senhas e tokens expostos
> Consultado por: auditor-seguranca. Fonte: estudo-base 03 + OWASP Secrets Management Cheat Sheet, OWASP ASVS V14, docs oficiais dos provedores (OpenAI, Anthropic, Stripe, AWS, Google Cloud, GitHub, Slack, Supabase, Mercado Pago, Twilio, SendGrid), gitleaks/trufflehog.

Escopo: achar segredo onde ele não deveria estar. Como guardar e rotacionar direito fica em `secret-management.md`. Itens relacionados em `ai-vibe-coding.md`: ITEM 3 (API keys em `process.env`, nunca no cliente), ITEM 4 (rotação 90 dias), ITEM 10 (console.log vazando).

## Princípio operacional

1. **Segredo que tocou o git, um bundle público, um log ou um print já está comprometido.** Apagar do código não basta: rotacionar.
2. **Tudo que vai pro navegador é público.** Variável com prefixo `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_` (SvelteKit/Astro), `EXPO_PUBLIC_` é embutida no JavaScript que qualquer visitante baixa.
3. **Nunca repetir o segredo achado.** Relatório, log interno e conversa mostram só a versão mascarada (`sk-proj-****a1b2`).
4. Existe chave **feita para ser pública** (Stripe `pk_live_`, Supabase anon/publishable). Não alarmar à toa: classificar antes de gritar.

## O que procurar no código

### Tabela de padrões de chaves reais conhecidas

> **Fonte única:** a lista completa que a skill usa é `PADROES` em `scripts/procurar-chaves-expostas.py` (inclui também npm, GitLab, Asaas, Brevo, Telegram, Discord, Azure, conta de serviço Google e variáveis com nome de segredo em formato `.env`, com ou sem aspas). Esta tabela resume os casos mais comuns e explica quais chaves são públicas por natureza. Formato novo de chave: acrescente no script, não aqui.

Ordem importa: testar `sk-ant-` antes de `sk-`, e `sk-proj-` antes de `sk-` genérico.

| Provedor | Tipo | Regex (aproximado) | Público? |
|---|---|---|---|
| Anthropic | API key / admin key | `sk-ant-(api03\|admin01)-[A-Za-z0-9_\-]{80,}` (genérico: `sk-ant-[A-Za-z0-9_\-]{20,}`) | NÃO |
| OpenAI | Project key | `sk-proj-[A-Za-z0-9_\-]{20,}` | NÃO |
| OpenAI | Service account / admin | `sk-(svcacct\|admin)-[A-Za-z0-9_\-]{20,}` | NÃO |
| OpenAI | Chave legada | `sk-[A-Za-z0-9]{40,}` (sem `ant-`/`proj-`) | NÃO |
| Stripe | Secret key | `sk_live_[A-Za-z0-9]{24,}` | NÃO |
| Stripe | Restricted key | `rk_live_[A-Za-z0-9]{24,}` | NÃO |
| Stripe | Webhook signing secret | `whsec_[A-Za-z0-9]{24,}` | NÃO |
| Stripe | Publishable key | `pk_live_[A-Za-z0-9]{24,}` | **SIM** (ver nota) |
| Stripe | Chaves de teste | `(sk\|rk)_test_[A-Za-z0-9]{24,}` | NÃO (risco menor) |
| AWS | Access Key ID longa duração | `AKIA[0-9A-Z]{16}` | NÃO |
| AWS | Access Key ID temporária (STS) | `ASIA[0-9A-Z]{16}` | NÃO |
| AWS | Secret Access Key | `(?i)aws.{0,20}secret.{0,20}['"][A-Za-z0-9/+=]{40}['"]` (precisa de contexto) | NÃO |
| Google | API key (Maps, Firebase, Gemini) | `AIza[0-9A-Za-z_\-]{35}` | DEPENDE (ver nota) |
| Google | Service account JSON | `"type":\s*"service_account"` + `"private_key"` | NÃO |
| GitHub | Classic PAT | `ghp_[A-Za-z0-9]{36}` | NÃO |
| GitHub | Fine-grained PAT | `github_pat_[A-Za-z0-9_]{82}` | NÃO |
| GitHub | OAuth/app tokens | `gh[ousr]_[A-Za-z0-9]{36}` | NÃO |
| Slack | Bot/user/app/refresh token | `xox[bpas]-[A-Za-z0-9\-]{10,}` | NÃO |
| Slack | Incoming webhook | `https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+` | NÃO |
| Supabase | service_role (JWT) | `eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+` cujo payload decodificado tem `"role":"service_role"` | NÃO |
| Supabase | Secret key (formato novo) | `sb_secret_[A-Za-z0-9_\-]{20,}` | NÃO |
| Supabase | anon (JWT) / publishable | JWT com `"role":"anon"` ou `sb_publishable_[A-Za-z0-9_\-]{20,}` | **SIM** (ver nota) |
| Mercado Pago | Access token produção | `APP_USR-\d{10,}-\d{6}-[a-f0-9]{32}-\d{6,}` | NÃO |
| Mercado Pago | Public key | `APP_USR-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}` (formato UUID) | SIM |
| SendGrid | API key | `SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}` | NÃO |
| Twilio | API Key SID | `SK[0-9a-fA-F]{32}` | identificador; o par secreto é o perigo |
| Twilio | Account SID | `AC[0-9a-fA-F]{32}` | identificador; procurar Auth Token (32 hex) perto |
| Genérico | Chave privada | `-----BEGIN ((RSA\|EC\|DSA\|OPENSSH\|PGP) )?PRIVATE KEY( BLOCK)?-----` | NÃO |
| Genérico | URL de banco com senha | `(postgres\|postgresql\|mysql\|mongodb(\+srv)?\|redis)://[^:\s]+:[^@\s]+@` | NÃO |
| Genérico | Atribuição suspeita | `(?i)(api[_-]?key\|secret\|password\|token)\s*[=:]\s*["'][^"']{16,}["']` | investigar |

**Notas de classificação (evitar falso alarme):**
- **Stripe `pk_live_`** é a chave publicável: foi feita para ir no navegador (Stripe.js/Checkout). Sozinha não cobra nem lê dados. Não é achado. Achado é `sk_live_`/`rk_live_`/`whsec_` em qualquer lugar fora do servidor.
- **Supabase anon / publishable** também é pública por design: ela só faz o que as regras de Row-Level Security (RLS) permitem. O risco real com anon key exposta é **RLS desligada ou permissiva** (ITEM 9, auditor-dados). Já a `service_role` / `sb_secret_` **ignora o RLS inteiro**: se vazou, o banco está aberto. Para distinguir JWTs: decodificar só o payload (base64 do meio) e ler o campo `role`, sem imprimir o token.
- **Google `AIza`** de Maps/Firebase costuma ir no navegador; exigir restrição por domínio/app e por API no Google Cloud Console (sem restrição = MÉDIO, abuso de cota). Se a mesma chave habilita Gemini ou outra API paga sem restrição = ALTO/CRÍTICO.
- **Twilio SID** sozinho não autentica; combinado com o Auth Token ou com o segredo do API Key, sim.

### Onde procurar (todos os lugares)

```bash
# 1. Código-fonte atual
rg -n --hidden -g '!node_modules' -g '!.git' -e 'sk-ant-|sk-proj-|sk_live_|rk_live_|whsec_|AKIA|ASIA|AIza|ghp_|github_pat_|xox[bpas]-|sb_secret_|APP_USR-|SG\.|BEGIN .*PRIVATE KEY'

# 2. .env versionado
git ls-files | grep -E '(^|/)\.env' | grep -v '\.example$'

# 3. Histórico git (segredo apagado continua lá)
git log --all --full-history -- '.env*' '*.pem' '*.key' 'credentials.json'
git log -p --all -S 'sk_live_'          # repetir para cada prefixo
git log -p --all -G 'AKIA[0-9A-Z]{16}'  # -G aceita regex

# 4. Bundle JS público (o que o navegador baixa)
rg -n -e 'sk-|sk_live_|AKIA|service_role|sb_secret_' .next/static dist build out public

# 5. Sourcemaps publicados (expõem o código-fonte original)
find .next dist build out -name '*.map' 2>/dev/null
grep -rn 'productionBrowserSourceMaps\|sourcemap:\s*true' next.config.* vite.config.* 2>/dev/null

# 6. Variáveis que vazam pro navegador com nome de segredo
rg -n '(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_)[A-Z_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|SK|TOKEN)'

# 7. Logs e CI
rg -n 'console\.(log|info|debug)\(.*(token|password|secret|key|authorization)' -i
rg -n 'echo .*\$\{\{ *secrets\.|set -x|printenv|env\b' .github/workflows
```

Outros lugares: Dockerfile (`ENV`/`ARG` com valor), `docker-compose.yml`, arquivos de teste/fixtures, notebooks `.ipynb` (saídas salvas), README e docs, capturas de tela no repo, `vercel.json`/`netlify.toml`, arquivos `*.tfstate` (Terraform guarda segredo em claro), páginas publicadas (HTML/JS servido).

**Automação:** a skill tem `scripts/procurar-chaves-expostas.py`, que roda a lista `PADROES` sobre a pasta local (código, arquivos `.env` de exemplo ou enviados ao git, histórico git, pasta pública, bundle, sourcemaps) e sobre o site publicado (HTML, JS carregados pela página e pelos próprios JS, `.map` e arquivos sensíveis esquecidos como `/.env`, `/.git/HEAD` e `backup.sql`), já mascarando o resultado. O `.env` local fora do git é o lugar certo dos segredos: o script só o conta, não alarma. Ele avisa quando o histórico git é maior que o limite lido. Usar o script primeiro e o grep manual para confirmar e dar contexto. Complemento: `gitleaks detect --source . --log-opts="--all"` e `trufflehog git file://. --only-verified`.

## Checks com severidade

| Check | Severidade |
|---|---|
| Chave secreta (tabela acima, "Público? NÃO") no bundle JS público, sourcemap publicado ou variável `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` | CRÍTICO |
| Supabase `service_role`/`sb_secret_` em qualquer código cliente | CRÍTICO |
| Segredo hardcoded no código-fonte do servidor | CRÍTICO |
| `.env` com valores reais versionado, agora ou no histórico | CRÍTICO (rotacionar) |
| Chave privada (`BEGIN PRIVATE KEY`) ou `*.tfstate` no repo | CRÍTICO |
| Segredo impresso em log de aplicação ou de build/CI | ALTO (CRÍTICO se log é acessível a terceiros) |
| `.gitignore` ausente ou sem `.env*`, `*.pem`, `*.key`, `credentials.json` | ALTO |
| Sourcemaps de produção publicados (mesmo sem segredo) | MÉDIO |
| Google `AIza` sem restrição de domínio/API | MÉDIO (ALTO se habilita API paga) |
| Sem pre-commit de detecção (gitleaks, trufflehog, detect-secrets) | MÉDIO |
| Sem scanner de segredo no CI / GitHub push protection desligado | MÉDIO |
| `.env.example` com valor real em vez de só nomes | ALTO |
| Chave de teste (`sk_test_`) commitada | BAIXO |

## Procedimento quando achar

1. **Mascarar sempre**: mostrar só prefixo + 4 últimos (`AKIA****WXYZ`, `sk_live_****abcd`). Nunca colar o valor inteiro em relatório, commit, issue ou chat.
2. **Considerar comprometida**: se esteve em git (mesmo repo privado), bundle, log ou sourcemap, assumir que alguém já copiou. Bots varrem o GitHub público continuamente.
3. **Rotacionar primeiro, limpar depois**: gerar chave nova no painel do provedor, trocar no secret manager/variável do servidor, fazer deploy, só então revogar a antiga.
4. **Checar uso indevido**: logs/faturamento do provedor (cobranças de OpenAI/Anthropic, CloudTrail na AWS, eventos no Stripe) no período de exposição.
5. **Limpar o histórico só depois de rotacionar** (`git filter-repo` ou BFG). Limpar sem rotacionar é teatro.
6. **Prevenir recorrência**: `.gitignore`, pre-commit com gitleaks, push protection do GitHub, mover segredo para servidor.

Frase obrigatória no relatório: "**ROTACIONE imediatamente — considere comprometido, não apenas remova do código.**"

## Padrão correto

```ts
// app/api/gerar-texto/route.ts  (roda só no servidor)
const resposta = await fetch('https://api.openai.com/v1/responses', {
  headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` }, // sem NEXT_PUBLIC_
  ...
});
// O navegador chama /api/gerar-texto; a chave nunca desce.
```
```gitignore
.env
.env.*
!.env.example
*.pem
*.key
credentials.json
*.tfstate*
```

## Antipadrões

- `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_STRIPE_SECRET_KEY`, `REACT_APP_SUPABASE_SERVICE_ROLE` — o prefixo publica.
- Chamar OpenAI/Anthropic direto do navegador "porque é mais fácil".
- "Apaguei do código, tá resolvido" — continua no histórico e já foi copiado.
- Repo privado como desculpa: fork, colaborador, integração de CI e vazamento de token de GitHub expõem.
- `productionBrowserSourceMaps: true` sem necessidade.
- Colar chave em print, issue ou mensagem para "pedir ajuda".

## Como explicar ao usuário leigo

- **Chave de API** [uma senha que um programa usa para falar com outro serviço, como OpenAI ou Stripe] — é como o cartão de crédito da sua empresa: quem tiver o número, gasta na sua conta.
- **Bundle público** [o pacote de arquivos que o site manda para o navegador de cada visitante] — é como uma vitrine: tudo que está lá, qualquer um que passa vê. Chave secreta na vitrine é chave roubada.
- **Histórico do git** [o registro de todas as versões antigas do código] — apagar a chave hoje é como rasgar a última página de um caderno: as páginas anteriores continuam com ela escrita.
- **Rotacionar** [criar uma chave nova e cancelar a antiga] — é trocar a fechadura depois de perder a chave, não só procurar a chave perdida.
- **Chave pública (Stripe pk, Supabase anon)** — é como o número do seu CNPJ: pode estar no site, sozinho não dá acesso ao dinheiro.

## Fontes

- Estudo-base 03 (Secret Management: checks de gitleaks/trufflehog, `.env` fora do git, secret no log)
- OWASP Secrets Management Cheat Sheet; OWASP ASVS 4.0 V14 (Configuration)
- Docs oficiais: Stripe (API keys, publishable vs secret), Supabase (API keys, anon vs service_role, RLS), AWS IAM (formatos de access key), Google Cloud (restrição de API keys), GitHub (token formats, secret scanning, push protection), Slack, Twilio, SendGrid, Mercado Pago, OpenAI, Anthropic
- Next.js e Vite docs (variáveis de ambiente expostas ao cliente)
- gitleaks e trufflehog (regras de detecção)
- `references/ai-vibe-coding.md` itens 3, 4, 10

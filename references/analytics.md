# Analytics e Session Replay

> Consultado por: auditor-produto. Fonte: estudo-base 06 + PostHog Privacy Docs, Mixpanel GDPR Guide, Amplitude GDPR/CCPA, docs de privacidade de FullStory e Hotjar, PCI-DSS v4.0, LGPD (Lei 13.709/2018) e orientações da ANPD sobre cookies.

## Princípio operacional

**Analytics é coleta sistemática de comportamento — e isso é dado pessoal sob a LGPD.** O risco não é a ferramenta, é o que se manda para ela: email, CPF, telefone, número de cartão digitado, token de admin. Session replay é o caso mais perigoso porque grava o que o usuário digita se o mascaramento não estiver ligado.

| Tipo | Ferramentas típicas | Sensibilidade |
|---|---|---|
| Web analytics | GA4, Plausible, Fathom | Alta (IP, fingerprint) |
| Product analytics | PostHog, Mixpanel, Amplitude | Média-alta (user_id, props) |
| Session replay | FullStory, Hotjar, PostHog, LogRocket, Clarity | **Crítica** (captura input) |
| A/B data | LaunchDarkly, Optimizely, GrowthBook | Média |
| Pixels de marketing | Meta Pixel, Google Ads, TikTok | Alta (envio a terceiros) |

Escopo deste auditor: o **sintoma concreto no produto** (PII no evento, replay sem máscara, SDK antes do consentimento). Base legal, RIPD, ROPA e DPA são do auditor-conformidade.

## O que procurar no código

**Pacotes:** `posthog-js`, `posthog-node`, `@mixpanel/browser`, `mixpanel-browser`, `@amplitude/analytics-browser`, `@amplitude/session-replay-browser`, `react-fullstory`, `@fullstory/browser`, `@hotjar/browser`, `logrocket`, `@microsoft/clarity`, `react-ga4`, `gtag`, `fbq(`.

**PII em eventos:**
- grep: `(track|capture|logEvent|identify|people\.set|setUserProperties)\(` e olhar as propriedades
- regex dentro das chamadas: `email|cpf|phone|telefone|celular|endereco|address|nome|full_name|birth|nascimento|rg\b`
- `identify\((user\.)?email\)` ou `distinct_id: email` (user ID = email)
- props com `token|apiKey|authorization|session|password|secret` (vazamento de credencial)

**Session replay:**
- PostHog: `session_recording`, `disable_session_recording`, `maskAllInputs`, classe `ph-no-capture`
- FullStory: classes `fs-exclude`, `fs-mask`, `fs-unmask`; Hotjar: atributo `data-hj-suppress` / `data-hj-allow`; LogRocket: `data-private`, `inputSanitizer`; Amplitude/Mixpanel replay: opções de mask (conferir nomes na doc oficial da versão)
- grep: `maskAllInputs:\s*false|maskAllText:\s*false|recordCrossOriginIframes|unmask` (mascaramento desligado)
- Inputs de senha, CPF, cartão, CVV sem classe/atributo de exclusão

**Consentimento:**
- SDK inicializado em `_app`, `layout.tsx`, `main.ts`, `<head>` sem condicional de consentimento
- grep: `posthog\.init|mixpanel\.init|amplitude\.init|gtag\('config'` antes de qualquer `consent|cookieConsent|opt_in|hasConsent`
- PostHog: `opt_out_capturing_by_default`; GA4: `gtag('consent','default', ...)` (Consent Mode)
- Presença de CMP: `cookiebot`, `onetrust`, `iubenda`, `klaro`, `vanilla-cookieconsent`

**Pagamento:** página de checkout com replay/autocapture ativo e campo de cartão próprio (não iframe do PSP).

**Volume:** eventos em `scroll`, `mousemove`, `onChange` de cada tecla sem throttle/sampling.

## Checks com severidade

| Check | Severidade |
|---|---|
| PII em event payload (email, CPF, telefone, endereço) | CRÍTICO se LGPD aplica |
| Session replay capturando input de senha/CPF/cartão | CRÍTICO |
| Token de admin / API key em event property | CRÍTICO |
| Analytics/replay em formulário de pagamento capturando número de cartão | CRÍTICO + violação PCI |
| Replay sem opt-out documentado para o usuário | ALTO |
| SDK carregado antes do banner de consentimento | ALTO |
| Banner que aceita por scroll / sem botão "recusar" equivalente | ALTO |
| "Recusar tudo" não bloqueia requests (DevTools mostra chamadas aos vendors) | ALTO |
| User ID = email ou CPF (não deletável, vaza em todos os vendors) | ALTO |
| Deleção de conta não dispara delete nos vendors de analytics | ALTO (cruza com ai-vibe-coding item 21) |
| IP não anonimizado / retenção no default eterno | MÉDIO |
| Eventos de dev/teste indo para o projeto de produção | MÉDIO |
| Mesmo evento enviado para 5 ferramentas (multiplica risco) | MÉDIO |
| Eventos sem schema/versionamento (`purchase` mudando de formato) | BAIXO |
| Sem amostragem em evento de alto tráfego | BAIXO (custo) |

## Padrão correto

```ts
// 1) só inicia após consentimento; 2) ID interno; 3) replay com máscara total
if (consentimento.analytics) {
  posthog.init(CHAVE, {
    api_host: HOST,
    opt_out_capturing_by_default: true,
    session_recording: { maskAllInputs: true },   // conferir opções na versão em uso
  });
  posthog.opt_in_capturing();
  posthog.identify(usuario.uuidInterno);           // nunca email/CPF
}
posthog.capture('compra_concluida_v2', { produto_id, valor_centavos }); // sem PII
```
```html
<input type="password" class="ph-no-capture fs-exclude" data-hj-suppress data-private>
```
Cartão: usar o iframe do PSP (Stripe Elements, Checkout do MP/Hotmart) — o replay não enxerga dentro dele.

## Antipadrões

- "Coletar tudo e decidir depois"
- Replay sem máscara em senha/cartão; `maskAllInputs: false` "para ver melhor o bug"
- Banner que aceita por scroll ou só tem "Aceitar"
- `identify(email)`; nome completo em `people.set`
- Autocapture ligado na página de checkout
- Mandar o mesmo evento para vários vendors sem necessidade

## Como explicar ao usuário leigo

- **Analytics** [ferramenta que registra o que as pessoas fazem no seu site] — como uma câmera que conta quem entrou em cada sala da loja.
- **Session replay** [gravação em vídeo da tela do visitante] — é uma câmera apontada para a mão do cliente enquanto ele digita; se não tiver tarja, grava a senha e o cartão.
- **Mascaramento** [tarja preta automática nos campos sensíveis] — como borrar a placa do carro no vídeo.
- **PII** [dado que identifica a pessoa: email, CPF, telefone] — o nome e o RG do cliente; não vai no relatório de visitas.
- **Consentimento antes do SDK** [só ligar as ferramentas depois que a pessoa clicar "aceito"] — pedir licença antes de ligar a câmera.
- **ID interno** [um código aleatório no lugar do email] — chamar o cliente pela comanda nº 4821, não pelo nome.

## Fontes

- PostHog Docs — Privacy, Session replay privacy controls, Opt-out
- Mixpanel — GDPR/Privacy guide; Amplitude — GDPR/CCPA docs
- FullStory e Hotjar — documentação de privacidade/supressão de elementos
- Google Analytics 4 — Consent Mode
- PCI SSC — PCI-DSS v4.0
- LGPD (Lei 13.709/2018); ANPD — Guia orientativo sobre cookies
- Estudo-base 06 — seção Analytics

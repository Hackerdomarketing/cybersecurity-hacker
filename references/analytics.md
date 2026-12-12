# Analytics e Session Replay

> Consultado por: auditor-produto. Fonte: estudo-base 06 + PostHog Privacy Docs, Mixpanel Session Replay (web), Amplitude Session Replay (privacidade/SDK), Microsoft Clarity (masking), LogRocket (DOM), docs de privacidade de FullStory e Hotjar, PCI-DSS v4.0, LGPD (Lei 13.709/2018) e orientações da ANPD sobre cookies.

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

**Session replay (nomes de opção conferidos nas documentações oficiais em 2026-12-12; a data de conferência vale para a versão atual das docs — confirmar a versão do SDK em uso):**

| Ferramenta | Padrão de mascaramento | Opções/atributos oficiais para endurecer ou liberar | Fonte oficial |
|---|---|---|---|
| **PostHog** | Inputs mascarados por padrão; **texto não** | Config `session_recording`: `maskAllInputs`, `maskInputOptions`, `maskInputFn`, `maskTextSelector`, `maskTextFn`, `maskCapturedNetworkRequestFn` (corpo/headers de requests); classe `ph-no-capture` (bloqueia o elemento na gravação e também no autocapture); `ph-no-mask` libera | https://posthog.com/docs/session-replay/privacy |
| **Mixpanel** | `record_sessions_percent` default **0** (replay só roda se você ligar); `record_mask_all_text` e `record_mask_all_inputs` default **true** | `record_block_class`, `record_block_selector`, `record_mask_text_selector`, `record_unmask_text_selector`, `record_mask_text_class`, `record_mask_input_selector`, `record_unmask_input_selector`, `record_heatmap_data`; as classes padrão reconhecem os de outros vendors (`mp-block`/`fs-exclude`/`amp-block`/`rr-block`/`ph-no-capture` e `mp-mask`/`fs-mask`/`amp-mask`/`rr-mask`/`ph-mask`) | https://docs.mixpanel.com/docs/session-replay/session-replay-web |
| **Amplitude** | Níveis **Light / Medium (padrão) / Conservative**; falha ao carregar a config remota = **não captura** | Classes `amp-mask`, `amp-unmask`, `amp-block` e atributos `data-amp-mask`/`data-amp-unmask`/`data-amp-block`; SDK `privacyConfig { defaultMaskLevel, maskSelector, unmaskSelector, blockSelector, urlMaskLevels }`; se a UI e o SDK conflitam, **a configuração da UI vence** | https://amplitude.com/docs/sdks/session-replay/browser/instrument-and-configure e https://amplitude.com/docs/session-replay/manage-privacy-settings-for-session-replay |
| **Microsoft Clarity** | Modos **Strict / Balanced (padrão) / Relaxed**; campos de input e dropdowns **sempre** mascarados | `data-clarity-mask="True"` e `data-clarity-unmask="true"`; folhas de estilo não são mascaradas; mudança leva até 1 h e **não é retroativa** | https://learn.microsoft.com/en-us/clarity/setup-and-installation/clarity-masking |
| **FullStory** | Classe/atributo por elemento | `fs-exclude` (não captura), `fs-mask`, `fs-unmask` (+ variantes de consentimento `*-without-consent`/`fs-unmask-with-consent`); **imagens não podem ser mascaradas na web: excluir** | https://help.fullstory.com/hc/en-us/articles/360020623574 |
| **LogRocket** | — | `data-private` (e `data-private="delete"`), `data-public`; configuração `inputSanitizer`, `textSanitizer`, `hideSelectors`; dados de rede são sanitizados à parte (`network.requestSanitizer`/`responseSanitizer` `[conferir na documentação oficial da LogRocket]`); `_lr-hide` é legado | https://docs.logrocket.com/reference/dom |
| **Hotjar** | Teclas digitadas e campos de senha suprimidos por padrão; **nem todo input** é suprimido | `data-hj-suppress` (atributo ou classe; suprime texto e imagem/vídeo do elemento e filhos; **SVG inline não** é suprimido); `data-hj-allow` (libera um campo `<input>`/`<textarea>`, **não** é recursivo); o antigo `data-hj-whitelist` foi substituído por `data-hj-allow`; há ajuste de site "suprimir todos os inputs de texto"; mudanças **não são retroativas** | https://help.hotjar.com/hc/en-us/articles/36819956605329 (o servidor do help center recusa busca automatizada — HTTP 403 —; os nomes acima foram conferidos pelo resumo da própria página oficial em busca; **reconferir no painel do Hotjar** `[conferir na documentação oficial do Hotjar]`) |

- **Padrão seguro para checkout/área logada:** replay **desligado** nessas rotas, ou máscara total (`maskAllInputs: true` + `maskTextSelector: '*'` no PostHog; `Conservative` no Amplitude; `Strict` no Clarity; `record_mask_all_text` mantido em `true` no Mixpanel). Mascarar só input não protege dado exibido na tela (nome, CPF em texto, endereço, saldo).
- grep: `maskAllInputs:\s*false|maskAllText:\s*false|record_mask_all_(text|inputs)\s*:\s*false|defaultMaskLevel|data-clarity-unmask|fs-unmask|ph-no-mask|data-amp-unmask|data-hj-allow|recordCrossOriginIframes|unmask` (mascaramento desligado ou liberado — olhar cada ocorrência)
- grep: `record_sessions_percent|session_recording|disable_session_recording|sessionReplayPlugin|LogRocket\.init|clarity\(` (onde o replay é ligado)
- Inputs de senha, CPF, cartão, CVV, e-mail e telefone sem classe/atributo de exclusão/máscara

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
    session_recording: {
      maskAllInputs: true,                         // padrão já mascara inputs; deixar explícito
      maskTextSelector: '*',                       // texto na tela também (nome, CPF exibido, saldo)
      maskCapturedNetworkRequestFn: (req) => ({ ...req, requestBody: undefined, responseBody: undefined }),  // sem corpo de requests
    },                                             // nomes conferidos em posthog.com/docs/session-replay/privacy (2026-12-12)
  });
  posthog.opt_in_capturing();
  posthog.identify(usuario.uuidInterno);           // nunca email/CPF
}
posthog.capture('compra_concluida_v2', { produto_id, valor_centavos }); // sem PII
```
```html
<!-- campo sensível: um marcador por ferramenta em uso (não precisa de todos) -->
<input name="cpf" class="ph-no-capture fs-exclude amp-block" data-hj-suppress data-private data-clarity-mask="True">
```
Mixpanel: configure em `mixpanel.init(..., { record_block_selector: '.dado-sensivel', record_mask_text_selector: '*' })`; Amplitude: `privacyConfig: { defaultMaskLevel: 'conservative', blockSelector: ['.dado-sensivel'] }` `[conferir os valores aceitos em amplitude.com/docs/sdks/session-replay/browser]`.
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

- PostHog Docs — Session replay privacy: https://posthog.com/docs/session-replay/privacy (fonte oficial conferida em 2026-12-12)
- Mixpanel — Session Replay (web): https://docs.mixpanel.com/docs/session-replay/session-replay-web (conferida em 2026-12-12); Amplitude — Session Replay SDK e privacidade: https://amplitude.com/docs/sdks/session-replay/browser/instrument-and-configure · https://amplitude.com/docs/session-replay/manage-privacy-settings-for-session-replay (conferidas em 2026-12-12)
- Microsoft Clarity — Masking: https://learn.microsoft.com/en-us/clarity/setup-and-installation/clarity-masking (conferida em 2026-12-12); LogRocket — DOM: https://docs.logrocket.com/reference/dom; FullStory — Excluir/mascarar: https://help.fullstory.com/hc/en-us/articles/360020623574; Hotjar — suprimir elementos: https://help.hotjar.com/hc/en-us/articles/36819956605329 (bloqueia busca automatizada; ver `[conferir]` na tabela)
- Google Analytics 4 — Consent Mode
- PCI SSC — PCI-DSS v4.0
- LGPD (Lei 13.709/2018); ANPD — Guia orientativo sobre cookies
- Estudo-base 06 — seção Analytics

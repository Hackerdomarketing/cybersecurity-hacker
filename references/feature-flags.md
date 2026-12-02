# Feature flags e A/B testing

> Consultado por: auditor-produto. Fonte: estudo-base 06 + Martin Fowler — Feature Toggles (Pete Hodgson), LaunchDarkly best practices, Unleash docs, GrowthBook docs, Flagsmith docs, OWASP Top 10 (A01 Broken Access Control).

## Princípio operacional

**Feature flag é um interruptor que vive em produção. Tratar como dívida técnica desde o dia 1.** E, do ponto de vista de segurança: **uma flag lida no navegador é uma sugestão, não uma regra.** O usuário pode editar o valor no DevTools, no localStorage ou na resposta da API. Toda decisão de permissão, preço ou acesso precisa ser revalidada no servidor.

| Tipo | TTL esperado | Quem decide | Risco |
|---|---|---|---|
| Release | dias-semanas | Dev | Médio |
| Experimento (A/B) | 2-8 semanas | Produto | Médio |
| Operacional (kill switch) | permanente | DevOps | Alto |
| Permissão/Entitlement | permanente | Negócio | Alto (receita) |

Stack-aware: em projeto sem orçamento, não recomendar LaunchDarkly — sugerir Flagsmith, Unleash ou GrowthBook (open-source, self-host).

## O que procurar no código

**Pacotes:** `launchdarkly-js-client-sdk`, `@launchdarkly/node-server-sdk`, `launchdarkly-react-client-sdk`, `statsig-js`, `@statsig/js-client`, `flagsmith`, `unleash-client`, `@unleash/proxy-client-react`, `@growthbook/growthbook`, `configcat-js`, `posthog.isFeatureEnabled`; custom: tabela `flags`/`feature_flags`, `process.env.FEATURE_`, `NEXT_PUBLIC_FEATURE_`.

**Flag de segurança só no front:**
- grep: `(flags?|features?|variation|useFlag|isEnabled|isFeatureEnabled)\(?.*(admin|delete|canDelete|refund|export|beta|premium|pro|paid|unlock|bypass)`
- `if (flag.canDelete)` / `{flags.premium && <Download/>}` em componente, e a rota de API correspondente sem checagem de permissão
- `NEXT_PUBLIC_FEATURE_*` controlando acesso a recurso pago

**Flags expostas:**
- `window.__FLAGS`, `window.__INITIAL_STATE__.flags`, JSON de bootstrap com todas as flags (`allFlags()`, `getAllFeatures`) no HTML
- nomes de flags reveladores no bundle: `grep -o "flag_[a-z_]*" .next/static -r` ou `dist/`

**Default e kill switch:**
- `variation('nova_cobranca', true)` — default `true` em fluxo de risco
- ausência de flag operacional para integrações críticas (pagamento, envio de email em massa)
- SDK sem modo offline/cache: o que acontece se o serviço cair?

**Targeting interno:**
- regra "internal users" baseada em `email.includes('@empresa')` ou `endsWith` sem email verificado
- grep: `includes\(['"]@|endsWith\(['"]@`

**A/B em UI sensível:** experimentos que mudam checkbox de consentimento, texto de cobrança recorrente, botão de cancelar, preço exibido x preço cobrado.

**Auditoria:** flags custom sem tabela de histórico (`flag_changes`, `audit_log`); variáveis de ambiente como flags (mudança sem registro).

## Checks com severidade

| Check | Severidade |
|---|---|
| Flag de segurança/permissão lida no frontend sem backend revalidar | CRÍTICO |
| Flag de entitlement (pago/free) só no front liberando recurso pago | CRÍTICO |
| A/B testando UI sensível (omitir checkbox de consentimento, esconder recorrência) | ALTO |
| Sem kill switch para feature crítica (precisa de deploy para desligar) | ALTO |
| Flag default `ON` em fluxo de risco (deveria ser opt-in) | ALTO |
| Default inseguro quando o serviço de flags cai | ALTO |
| Targeting rule vazando feature paga para free | ALTO |
| Flag exposta no bundle público listando produtos não lançados | MÉDIO (vazamento de roadmap) |
| Sem audit log de quem mudou flag em produção | MÉDIO |
| Flag "internal only" sem validar domínio/email verificado | MÉDIO |
| Mesma flag/ambiente para dev e prod | MÉDIO |
| Flags zumbi (>60 dias com 100% rollout) | BAIXO |
| A/B decidido sem poder estatístico / sem monitorar SRM / >2 variantes sem correção | BAIXO (qualidade de decisão) |
| Versões diferentes do SDK em front e back | BAIXO |

## Padrão correto

```ts
// Front: flag só decide o que MOSTRAR
{flags.exportarCsv && <BotaoExportar/>}

// Back: a mesma decisão é refeita no servidor, com o usuário da sessão
app.post('/api/exportar', autenticado, async (req, res) => {
  const ligado = await flagsServer.isEnabled('exportar_csv', { userId: req.user.id, plano: req.user.plano });
  if (!ligado || !pode(req.user, 'exportar')) return res.sendStatus(403);
  ...
});

// Default seguro e kill switch
const novaCobranca = await ld.variation('nova_cobranca', ctx, false); // cai = OFF
```
Para avaliação no cliente, usar SDKs/proxies que só entregam as flags **daquele usuário** (ex: Unleash proxy/Frontend API, LaunchDarkly client-side com flags marcadas como client-side), nunca a lista completa.

## Antipadrões

- Usar flag como sistema de permissão
- Expor `allFlags()` inteiro no HTML
- Variáveis de ambiente como flags (sem audit, sem kill switch sem deploy)
- Flag que virou código permanente sem documentação ("código morto vivo")
- Experimento na tela de consentimento ou de cobrança recorrente
- Decidir A/B por métrica de vaidade (cliques) sem ligar a receita/retenção

## Como explicar ao usuário leigo

- **Feature flag** [interruptor que liga/desliga uma função do sistema sem publicar código novo] — o disjuntor de cada cômodo da casa.
- **Flag só no front** [a decisão fica no navegador da pessoa] — é deixar o interruptor da sala do cofre do lado de fora, ao alcance de qualquer visitante.
- **Kill switch** [botão de desligar de emergência] — o registro geral da água para quando um cano estoura.
- **Default seguro** [o que acontece quando o sistema de flags cai] — se a luz acabar, a porta do cofre fica trancada, não aberta.
- **A/B test** [mostrar duas versões para grupos diferentes e ver qual vende mais] — dois cartazes na vitrine; mas não se testa esconder o preço real.

## Fontes

- Martin Fowler / Pete Hodgson — Feature Toggles (aka Feature Flags)
- LaunchDarkly Docs — best practices, client-side vs server-side flags
- Unleash Docs — Frontend API / proxy, activation strategies
- GrowthBook Docs; Flagsmith Docs (open-source)
- OWASP Top 10 2021 — A01 Broken Access Control
- Estudo-base 06 — seção Feature Flags & A/B

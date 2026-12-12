# Estudo-base 06: Família Produto

**Última verificação: 2026-12-12 (correções pontuais; o restante reflete pesquisa de 2026-05)**

**Domínios cobertos:** Analytics (produto+web), Feature flags & A/B testing, Pagamentos + tax + reconciliação, i18n/l10n/a11y, Admin panel / back-office, Multi-tenancy
**Fontes consultadas:** PostHog/Mixpanel/Amplitude docs, LaunchDarkly/Unleash/GrowthBook docs, Stripe Docs (canônica), W3C WCAG 2.2, OWASP API Top 10, AWS SaaS Lens
**Tier predominante:** Ouro (specs oficiais: WCAG, PCI SSC, legislação, resoluções da ANPD) + Prata (docs de vendor como Stripe, PostHog, LaunchDarkly — referência de mercado, mas vendor não é norma)

---

## Domínio: ANALYTICS (produto + web)

### Princípio operacional

**Analytics é coleta sistemática de comportamento — e isso é dado pessoal sob LGPD.** A maioria dos times implementa analytics sem pensar em consentimento, anonimização, retenção. Resultado: passivo regulatório acumulado.

### Distinção fundamental

| Tipo | O que mede | Ferramentas típicas | Sensibilidade LGPD |
|---|---|---|---|
| **Web analytics** | Pageviews, sessions, referrers | GA4, Plausible, Fathom | Alta (IP, fingerprint) |
| **Product analytics** | Eventos in-app, funnels, retention | PostHog, Mixpanel, Amplitude | Média-alta (user_id, props) |
| **Session replay** | Vídeo da sessão do usuário | FullStory, Hotjar, PostHog | **Crítica** (captura input) |
| **A/B testing data** | Atribuição de variante por user | LaunchDarkly, Optimizely | Média |
| **Feature usage** | Métricas operacionais agregadas | Self-built, OTel events | Baixa (se agregado) |

### Checks operacionais

- [ ] **Inventário de tudo que coleta dados** — incluir tags de marketing (pixel FB, GA, etc) — auditoria via DevTools Network ou OneTrust
- [ ] **Consent management platform (CMP)** ativo (Cookiebot, OneTrust, Iubenda) — banner de consentimento real, não dark pattern
- [ ] **Modo "deny all"** funciona — testar (DevTools mostra ZERO requests pra analytics quando recusa)
- [ ] **Session replay com masking** ativado por default em campos `input`, `textarea`, qualquer elemento marcado `data-private`
- [ ] **PII em event properties** evitada — não enviar email, CPF, nome em propriedades de eventos
- [ ] **User ID** é UUID interno, não email/CPF
- [ ] **IP anonimização** ativada (GA4: anonymize_ip; Plausible: nativo)
- [ ] **Retenção configurada** — não usar default eterno
- [ ] **Sub-processadores listados** na política de privacidade (cada vendor de analytics é sub-operador LGPD)
- [ ] **DPA assinado** com cada vendor (Mixpanel, Amplitude, PostHog Cloud, GA)
- [ ] **Transferência internacional** documentada (Mixpanel, GA e outros vendors com servidores nos EUA = transferência internacional → exige um dos mecanismos do art. 33 da LGPD, regulamentados pela **Resolução CD/ANPD nº 19/2024** [datada de 23/08/2024]: decisão de adequação, **cláusulas-padrão contratuais** [Anexo II, incorporadas sem alteração], cláusulas equivalentes, cláusulas específicas ou normas corporativas globais; o regulamento prevê prazo de 12 meses para adequação dos contratos já existentes) (conferido em 2026-12-12: https://www.gov.br/anpd/pt-br/assuntos/assuntos-internacionais/transferencia-internacional-de-dados e https://www.in.gov.br/en/web/dou/-/resolucao-cd/anpd-n-19-de-23-de-agosto-de-2024-580095396). Detalhes em `references/lgpd.md`
- [ ] **Direito ao esquecimento implementado** — endpoint admin que dispara delete em todos os vendors
- [ ] **PostHog/Mixpanel sandbox em dev** — não enviar evento de teste pra produção
- [ ] **Eventos versionados** — `purchase_v2` quando schema mudar (não quebrar histórico)
- [ ] **Schema validation** dos eventos antes de enviar (evitar typos viralizando)

### Antipadrões críticos

❌ "Coletar tudo e decidir depois" — multa LGPD certa
❌ Session replay sem masking em campos de senha/cartão (vazamento direto)
❌ Banner de cookies que aceita por scroll ou por "continuar navegando" — consentimento implícito não é válido segundo o Guia Orientativo de Cookies da ANPD (a leitura vem de resumos de escritórios e consultorias; o trecho exato no PDF oficial não foi extraído em 2026-12-12: https://www.gov.br/anpd/pt-br/centrais-de-conteudo/materiais-educativos-e-publicacoes/processo-guia-orientativo-cookies-e-protecao-de-dados-pessoais.pdf). Usar "proibido pela ANPD" seria exagero: o guia é orientativo
❌ User ID = email — não deletável sem perder rastro
❌ Mandar mesmo evento pra 5 ferramentas (duplica risco LGPD e custo)

---

## Domínio: FEATURE FLAGS & A/B TESTING

### Princípio operacional

**Feature flags são interruptores que vivem em prod. Tratar como dívida técnica desde o dia 1.** A maioria dos sistemas tem flags zumbi (criadas pra rollout, nunca limpas) que viram bombas-relógio.

### Tipos de flags (cada um com regras próprias)

| Tipo | TTL esperado | Quem decide | Risco |
|---|---|---|---|
| **Release** | Dias-semanas | Dev | Médio (rollback) |
| **Experimento (A/B)** | 2-8 semanas | Product | Médio (resultado afeta produto) |
| **Operational** | Permanente | DevOps | Alto (kill switch) |
| **Permission/Entitlement** | Permanente | Business | Alto (revenue) |

### Checks operacionais

- [ ] **Plataforma de feature flags** centralizada (LaunchDarkly, Unleash, GrowthBook, ConfigCat) — não usar variáveis de ambiente como flags
- [ ] **TTL por tipo de flag** documentado e enforced (release flags removidas em 30 dias após 100% rollout)
- [ ] **Cleanup automation** — alerta para flags > 60 dias com 100% rollout
- [ ] **Audit log** das mudanças de flag (quem, quando, valor anterior)
- [ ] **Default seguro** se flag-service cair (ex: feature nova = OFF; kill switch = ON ativo)
- [ ] **Targeting rules** revisadas — não vazar feature paga pra free
- [ ] **A/B testing com p-value e poder estatístico** — não decidir com 100 usuários
- [ ] **Sample ratio mismatch (SRM)** monitorado com **teste estatístico (qui-quadrado) sobre as contagens reais, não por regra fixa de percentual**: o desvio 48/52 só indica bug quando a amostra é grande (com 10.000 usuários, 48/52 tem p ≈ 6e-5; com 100 usuários é ruído normal). Limiares usados na prática: p < 0,001 (Spotify Confidence, Harness, Kameleoon) e p < 0,0005 (Microsoft ExP), propositalmente baixos para evitar falso alarme; "a razão sozinha não traz informação sobre o tamanho da amostra" (conferido em 2026-12-12: https://www.microsoft.com/en-us/research/articles/diagnosing-sample-ratio-mismatch-in-a-b-testing/ e https://confidence.spotify.com/glossary/sample-ratio-mismatch)
- [ ] **Holdout group** mantido (5-10% sem nenhum experimento, para medir efeitos cumulativos)
- [ ] **Eventos de exposição** disparados quando user vê variante (não quando entrou no experimento)
- [ ] **Multi-armed bandit** considerado quando custo de variante ruim é alto
- [ ] **Flag dependencies** mapeadas (flag A depende de flag B = ordem importa)
- [ ] **SDK em modo offline** funciona (cache local quando flag-service indisponível)
- [ ] **Diferentes contextos** isolados (não usar mesma flag pra dev e prod)

### Antipadrões críticos

❌ Flag virou parte permanente do código sem documentar — vira "código morto vivo"
❌ Decidir A/B test em métrica vanity (cliques) sem ligar a métrica de negócio (revenue, retention)
❌ Multivariate test (>2 variantes) sem ajuste de Bonferroni — false positive garantido
❌ Flag aplicada por user_id mas user_id muda (logout/login) → split de identidade
❌ Frontend e backend com versões diferentes do SDK = decisões inconsistentes

---

## Domínio: PAGAMENTOS + TAX + RECONCILIAÇÃO

### Princípio operacional

**Pagamento mal feito vira processo. Tax errado vira passivo. Reconciliação ausente vira buraco invisível.** Stripe é a referência (10+ anos de battle-test); copiar o que faz sentido, não reinventar.

### Camadas (nem todas são óbvias)

1. **Aceitação:** card data, 3DS, fingerprinting
2. **Tax:** cálculo na origem (Stripe Tax, Avalara, TaxJar)
3. **Compliance:** PCI-DSS scope, SAQ A/A-EP/D
4. **Reconciliação:** o que cobrou vs o que recebeu vs o que contabilizou
5. **Subscription lifecycle:** trial → ativo → churn → recovery
6. **Refund/dispute/chargeback:** flow obrigatório
7. **Fiscal:** nota fiscal eletrônica (Brasil: NF-e para mercadorias; NFS-e para serviços, hoje no **padrão nacional** — Emissor Nacional/Ambiente de Dados Nacional, gerido pelo Comitê Gestor da NFS-e (CGNFS-e), com cronograma de obrigatoriedade por porte/regime e município que mudou em 2026 e diverge entre fontes: confirmar no portal oficial https://www.gov.br/nfse/pt-br, conferido em 2026-12-12)

### Checks operacionais

- [ ] **PCI-DSS scope minimizado** — usar Stripe Elements/Checkout (SAQ A), nunca tocar PAN no servidor
- [ ] **Webhook handler com idempotência** (event.id como dedup key)
- [ ] **Webhook signature validation** (Stripe-Signature header verificado)
- [ ] **Webhook retry tolerante** (Stripe retry 3 dias com backoff exponencial)
- [ ] **3D Secure** ativado (PSD2 na Europa, redução de fraude no Brasil)
- [ ] **Radar/anti-fraud rules** configuradas (não só default)
- [ ] **Idempotency keys** em toda chamada de criação (charge, customer, subscription)
- [ ] **Subscription proration** lógica testada (upgrade/downgrade mid-cycle)
- [ ] **Failed payment retry** (smart retry: dias 1, 3, 5, 7)
- [ ] **Dunning email** automático em falha de pagamento
- [ ] **Cancellation flow** com Recovery Offers (ex: 50% off por 3 meses)
- [ ] **Tax calculado por jurisdição correta** (Stripe Tax, Avalara) — não hardcode
- [ ] **Reverse charge B2B** (UE) tratado corretamente
- [ ] **Reconciliação diária** entre payment processor + contabilidade + DB local
- [ ] **Discrepância > threshold** dispara alerta
- [ ] **NF-e/NFS-e** emitida e arquivada (Brasil: a retenção usual é de 5 anos, ligada ao prazo de decadência tributária do CTN; confirme com o contador — valor não reconferido em fonte primária nesta rodada). Para serviços verifique se o seu município já adota o **NFS-e padrão nacional** (portal https://www.gov.br/nfse/pt-br; atualização de leiaute com IBS/CBS na Nota Técnica 009 e Ato Conjunto RFB/CGIBS nº 7/2026 — conferido em 2026-12-12 que existem; datas exatas não confirmadas)
- [ ] **PIX expirado** tratado (códigos têm validade)
- [ ] **Chargeback flow** documentado (a Stripe informa que o prazo de resposta é normalmente de **7 a 21 dias, dependendo da bandeira** — veja a data exata em cada contestação; responder só uma vez, com todos os comprovantes; conferido em 2026-12-12: https://docs.stripe.com/disputes/responding)
- [ ] **Currency conversion** com timestamp de conversão (não recalcular depois)
- [ ] **Refund parcial** disponível e testado
- [ ] **Customer Portal** (Stripe) ativado para self-service de cobrança

### Antipadrões críticos

❌ Salvar cartão no banco — sai PCI-DSS scope estourado e ilegal sem certificação
❌ Webhook idempotência baseada em request_id local em vez de event.id do provider
❌ Trial → ativo sem cobrança de teste de $0 (Stripe ainda recomenda 0-dollar auth)
❌ Cancelar subscription deletando record em vez de marcar `canceled_at` (perde histórico fiscal)
❌ Decidir charge no front (manipulável) em vez de backend
❌ Tax fixo 6% pra tudo — Brasil tem 27 estados, EUA tem 13K jurisdições

---

## Domínio: i18n / l10n / a11y

### Distinção (geralmente confundidas)

- **i18n (internacionalização):** código preparado pra múltiplos idiomas/regiões (Unicode, RTL, formatos)
- **l10n (localização):** tradução + adaptação cultural (datas, moedas, copy idiomático)
- **a11y (acessibilidade):** uso por pessoas com deficiência (WCAG 2.2)

**Por que está em uma skill de cyber?** a11y é exigência legal (Brasil: Lei 10.098/2000 + LBI 13.146/2015) e i18n quebrada causa bugs de segurança (Unicode normalization attacks).

### Checks operacionais

**i18n:**
- [ ] **Strings extraídas** (i18next, react-intl, formatjs, gettext) — não strings hardcoded em código
- [ ] **Unicode normalization (NFC)** aplicada em inputs do usuário antes de comparar
- [ ] **Pseudo-localization** rodada em dev (detecta strings hardcoded)
- [ ] **RTL** suportado se for atender mercado árabe/hebraico
- [ ] **Plurals corretos** (russo tem 4 formas, polonês tem 3)
- [ ] **Formatos de data/número/moeda** localizados (Intl API, não hardcode)
- [ ] **Timezone** explícito (não assumir UTC ou local) — armazenar UTC, exibir local

**l10n:**
- [ ] **Translation Management System** (Crowdin, Lokalise, Phrase) — não planilhas
- [ ] **Glossário** mantido (termos consistentes)
- [ ] **Context para tradutor** em cada string (ex: "Verb" vs "Noun" para "Tweet")
- [ ] **Variáveis em strings** com ordem flexível (`{name} likes {item}` → outras línguas reordenam)

**a11y (WCAG 2.2 nível AA mínimo):**
- [ ] **Contraste de cor** ≥ 4.5:1 (texto normal) / 3:1 (texto grande)
- [ ] **Navegação por teclado** completa (sem mouse)
- [ ] **Focus visible** em todos os elementos interativos
- [ ] **alt text** em imagens com conteúdo informativo
- [ ] **ARIA labels** em controles sem texto visível
- [ ] **Form labels** associadas (label[for] ou aria-labelledby)
- [ ] **Error messages** associadas ao campo (aria-describedby)
- [ ] **Heading hierarchy** correta (h1 → h2 → h3, sem pular)
- [ ] **Live regions** para conteúdo dinâmico (aria-live)
- [ ] **Reduced motion** respeitado (prefers-reduced-motion)
- [ ] **Screen reader testing** real (NVDA, VoiceOver) — não só axe-core
- [ ] **VLibras integrado** (Brasil) se for serviço público ou alta visibilidade

### Antipadrões críticos

❌ Comparar strings com `===` sem normalização Unicode (ataque de homógrafo)
❌ Validar email com regex que rejeita Unicode (perde mercado internacional + IDN)
❌ Hardcode "R$" mesmo em versão internacional
❌ `alt="image.png"` — pior que sem alt
❌ Tooltip que aparece só on:hover (não funciona em touch nem teclado)
❌ Cor como único indicador (erro só em vermelho — daltônicos não veem)

---

## Domínio: ADMIN PANEL / BACK-OFFICE

### Princípio operacional

**Admin panel concentra privilégio alto e costuma receber menos atenção de UX e de segurança do que o produto voltado ao cliente** — por isso vale tratá-lo como superfície de alto risco. (A frase anterior "é onde a maior parte dos vazamentos acontece" era um slogan sem fonte e foi removida; não há estatística conferida que sustente "a maior parte". Para o risco real, ver os controles de acesso quebrado do OWASP Top 10:2025 A01 e BFLA, API5:2023 — https://top10.owasp.org/2025 e https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/, conferidos em 2026-12-12.)

### Checks operacionais

- [ ] **Admin separado de app** (subdomínio, infra, deploy) — `admin.empresa.com` em conta cloud separada
- [ ] **IP allowlist** ou VPN obrigatória para admin
- [ ] **MFA obrigatório** sem exceção
- [ ] **WebAuthn/passkey** preferido sobre TOTP
- [ ] **SSO empresarial** se houver Google Workspace / Okta
- [ ] **Session timeout curto** (15-30min de inatividade)
- [ ] **Re-autenticação para ações sensíveis** (sudo mode 5min — like GitHub)
- [ ] **Audit log de tudo** (criar, editar, deletar, exportar, impersonate)
- [ ] **Impersonate (login as user)** marcado claramente na sessão impersonada — banner vermelho
- [ ] **Impersonate logado** em tabela separada, com alerta/revisão periódica pelos admins seniores
- [ ] **Confirmação dupla** para ações destrutivas (digitar nome do recurso)
- [ ] **Exportação de dados** rate-limited e logada
- [ ] **PII mascarada por default** (mostrar `joh***@***.com`) — botão "revelar" cria log
- [ ] **Acesso baseado em justificativa** (ticket id ou texto livre obrigatório)
- [ ] **Roles granulares** (não só "admin/user") — Suporte, Financeiro, Engenharia, etc
- [ ] **Princípio menor privilégio** — engenheiro suporte não vê dados financeiros
- [ ] **Break-glass procedure** documentado (acesso emergencial elevado, audit reforçado)
- [ ] **Background jobs disparados via admin** logados como ações
- [ ] **Read replica** para queries admin pesadas (não impactar prod)

### Antipadrões críticos

❌ Admin compartilhado com app (mesmo cookie de sessão) — XSS no app = acesso admin
❌ "Conta admin" compartilhada por vários humanos (impossível auditar)
❌ Botão "Deletar TUDO" sem confirmação dupla (clique acidental destrói dados)
❌ Impersonate sem log nem indicador visual (confunde dev sobre o que é ação dele vs do user)
❌ Export CSV gigante sem rate limit (1 admin malicioso baixa base inteira em 1 click)

---

## Domínio: MULTI-TENANCY

### Modelos (com tradeoffs claros)

| Modelo | Isolamento | Custo | Complexidade | Casos típicos |
|---|---|---|---|---|
| **Pool** (shared DB, tenant_id em cada row) | Baixo | Baixo | Baixa | SaaS com muitos tenants pequenos |
| **Bridge** (shared DB, schema por tenant) | Médio | Médio | Média | SaaS B2B médio porte |
| **Silo** (DB dedicado por tenant) | Alto | Alto | Alta | Enterprise, regulados |
| **Híbrido** | Variável | Variável | Alta | Free/Pro/Enterprise tiers |

### Checks operacionais (críticos)

- [ ] **Estratégia documentada e justificada** (pool/bridge/silo/híbrido)
- [ ] **tenant_id em TODA query** (não opcional — usar query scope obrigatório no ORM)
- [ ] **Row Level Security (RLS)** no Postgres se possível — defense-in-depth
- [ ] **Testes automatizados de cross-tenant leak** (criar 2 tenants em test, garantir A não vê B)
- [ ] **Connection pool** com tenant context (`SET app.tenant_id = X` antes de query)
- [ ] **Cache por tenant** (Redis com prefixo `tenant:X:key`)
- [ ] **Search index per tenant** ou filter obrigatório no query
- [ ] **File storage por tenant** (S3 prefix per tenant, signed URLs scoped)
- [ ] **Backup por tenant** (LGPD: deletar tenant = deletar backup também)
- [ ] **Métricas por tenant** (quota usage, performance)
- [ ] **Rate limit por tenant** (não global, evitar noisy neighbor)
- [ ] **DB resource limits per tenant** (max connections, query timeout)
- [ ] **Schema migrations** zero-downtime em todos os tenants
- [ ] **Onboarding de tenant** com setup inicial atomico (rollback se falhar)
- [ ] **Offboarding (delete) de tenant** com hard-delete cascateado + verificação
- [ ] **Tenant impersonation** apenas via admin panel com log
- [ ] **Custom domain per tenant** com TLS auto-provisionado (cert-manager, Let's Encrypt)
- [ ] **Tenant config isolado** (feature flags per tenant, branding, limites)
- [ ] **Email saindo no nome do tenant** (white-label) com SPF/DKIM delegado

### Antipadrões críticos

❌ Query sem `WHERE tenant_id = X` (cross-tenant data leak) — bug clássico, milhões em multa
❌ Cache global onde key não tem tenant_id (vaza dados via cache hit)
❌ Erro de aplicação vaza tenant_id de outro tenant em stack trace
❌ Free tier mistura tenants em pool sem limites → 1 tenant pesado mata performance dos outros
❌ Deletar tenant deletando só linhas no banco principal (esquecer storage, search, cache, backup, vendor analytics)

---

## Fontes consultadas

- **PostHog Privacy Docs**, **Mixpanel GDPR Guide**, **Amplitude GDPR/CCPA**
- **LaunchDarkly best practices**, **Unleash docs**, **GrowthBook docs**
- **Martin Fowler — Feature Toggles** (referência canônica)
- **Stripe Docs** (webhooks, idempotency, subscriptions, tax, radar) — referência de mercado
- **PCI Security Standards Council** — PCI-DSS v4.0.1 (versão atual na biblioteca de documentos do PCI SSC; conferido em 2026-12-12: https://www.pcisecuritystandards.org/document_library/)
- **Portal Nacional da NF-e** (nfe.fazenda.gov.br — Manual de Orientação do Contribuinte da NF-e; o portal não carregou na verificação de 2026-12-12 por erro de certificado, confirmar manualmente) e **Portal da NFS-e Padrão Nacional / CGNFS-e** (gov.br/nfse). A atribuição anterior a "CGSN" estava errada: CGSN é o Comitê Gestor do Simples Nacional (suas resoluções definem a obrigatoriedade da NFS-e nacional para optantes do Simples, mas não são o manual da nota)
- **Resolução CD/ANPD nº 19/2024** — transferência internacional de dados, cláusulas-padrão contratuais
- **W3C WCAG 2.2** — recommendation oficial
- **W3C ARIA Authoring Practices Guide**
- **Lei Brasileira de Inclusão (LBI) 13.146/2015**
- **AWS SaaS Lens** (Well-Architected) — multi-tenancy patterns
- **Microsoft Multi-tenant SaaS Patterns** (docs.microsoft.com)
- **OWASP API Security Top 10 2023** — BOLA (Broken Object Level Authorization)

## Triangulação (claims com 3+ fontes)

| Claim | Fontes | Nível |
|---|---|---|
| Idempotency keys são obrigatórias em pagamento | Stripe, Square, PayPal | Prata (docs de vendor de referência; "obrigatória" é prática, não norma) |
| Feature flag release deve ter TTL e cleanup | Martin Fowler, LaunchDarkly, GrowthBook | Prata (referência canônica + docs de vendor) |
| BOLA (cross-tenant via IDOR) é vulnerabilidade #1 de API | OWASP API Top 10 2019 e 2023, HackerOne reports | Ouro |
| Session replay precisa de masking de PII | PostHog, FullStory, Hotjar — todos têm | Prata (docs de vendor; sem norma) |
| Admin panel em subdomínio separado é best practice | OWASP (genérico), GitHub Engineering, Stripe blog — não reconferidas nesta rodada | Bronze (prática comum; sem fonte primária específica conferida) |
| Multi-tenancy pool exige defense-in-depth (RLS + ORM scope + tests) | AWS SaaS Lens, Microsoft, Postgres docs | Ouro |

## Status

- [x] Níveis 1, 2, 3, 6 de verificação
- [x] Correções pontuais de 2026-12-12 (Res. ANPD 19/2024, SRM, NFS-e nacional, fontes, slogans) aplicadas
- [ ] Nível 4 (escavação sistêmica vendor-por-vendor) — diferido para references/ na skill final

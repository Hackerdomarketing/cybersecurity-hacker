# LGPD — Lei Geral de Proteção de Dados (Lei 13.709/2018)

> **Orientação técnica, não substitui advogado.** Interpretação jurídica (ex: "isso é legítimo interesse ou precisa de consentimento?") vai para a seção REQUER VALIDAÇÃO HUMANA do relatório.
>
> Consultado por: auditor-conformidade. Fonte: estudo-base 07 (parte genérica de conformidade/retenção) + texto da Lei 13.709/2018 + Guias orientativos e Resoluções do CD/ANPD. O bundle 08 (LGPD profundo) ainda não existe: tudo que depende de número de resolução está marcado "[conferir na fonte oficial]".

## Princípio operacional

**Todo dado pessoal precisa de: um motivo legal (base legal), uma finalidade dita ao titular, o mínimo necessário, um prazo para morrer e um dono que responde.** Se o código coleta algo que a política de privacidade não diz, ou guarda para sempre, ou manda para fora sem contrato, o problema é regulatório, e não só técnico.

Princípios do art. 6º que mais aparecem em código: **finalidade** (I), **necessidade/minimização** (III), **transparência** (VI), **segurança** (VII), **prevenção** (VIII), **responsabilização e prestação de contas** (X).

Dado pessoal = qualquer informação sobre pessoa identificada ou identificável (art. 5º, I). Nome, e-mail, CPF, telefone, IP, ID de cookie, ID de anúncio, histórico de compra: tudo conta.
Dado sensível (art. 5º, II) = origem racial/étnica, convicção religiosa, opinião política, filiação sindical, saúde, vida sexual, genético, **biométrico** (selfie para reconhecimento facial, digital).

## Bases legais

### Art. 7º — dado pessoal comum (10 bases)
| Inciso | Base | Uso típico em produto digital |
|---|---|---|
| I | Consentimento | Pixel de marketing, cookies não essenciais, newsletter |
| II | Obrigação legal/regulatória | Nota fiscal, guarda de registros exigida em lei |
| III | Administração pública | (raro em SaaS privado) |
| IV | Estudos por órgão de pesquisa | (raro) |
| V | Execução de contrato | Dados para entregar o curso comprado, login da área de membros |
| VI | Exercício regular de direitos | Guardar prova de compra para disputa/chargeback |
| VII | Proteção da vida | (raro) |
| VIII | Tutela da saúde | Só profissionais/serviços de saúde |
| IX | Legítimo interesse (+ art. 10) | Antifraude, segurança, analytics essencial — exige teste de balanceamento documentado |
| X | Proteção do crédito | Consulta a bureau |

### Art. 11 — dado sensível (bases mais restritas)
- Inciso I: consentimento **específico e destacado**, para finalidade específica.
- Inciso II, sem consentimento, só em hipóteses fechadas: obrigação legal, administração pública, pesquisa, exercício regular de direitos (inclusive em contrato), proteção da vida, tutela da saúde, e **prevenção à fraude e segurança do titular em processos de identificação e autenticação** (alínea "g").
- **Não existe legítimo interesse para dado sensível.**

### Art. 14 — crianças e adolescentes
Tratamento de dados de criança exige consentimento específico e em destaque de pelo menos um dos pais ou responsável, sempre no melhor interesse do menor. Coleta de menor sem isso = CRÍTICO.

## Consentimento e dark patterns

Consentimento = manifestação **livre, informada e inequívoca** para finalidade determinada (art. 5º, XII). Se for por escrito, em cláusula destacada (art. 8º, §1º). Ônus da prova é do controlador (art. 8º, §2º). Autorização genérica é nula (art. 8º, §4º). Revogação **a qualquer tempo, gratuita e facilitada** (art. 8º, §5º).

Dark patterns no banner de cookies (alvo direto da ANPD — ver Guia Orientativo de Cookies da ANPD [conferir versão vigente]):
- Caixa de "marketing/analytics" **pré-marcada** → não é inequívoco.
- Botão "Aceitar" grande e colorido; "Rejeitar" escondido em "Configurações", cinza, ou inexistente → não é livre.
- Banner que só tem "OK"/"Entendi" → não há escolha.
- "Ao continuar navegando você aceita" → silêncio não é consentimento.
- Scripts de analytics/pixel (Meta, Google Ads/GA4, TikTok, Hotjar, Clarity) **carregando antes do clique** → consentimento só de fachada.
- Sem link para reabrir preferências depois → revogação não facilitada.
- Cookie wall ("aceite tudo ou não entra") em site de conteúdo → não é livre.

## Direitos do titular (art. 18) e fluxo real

Direitos: I confirmação de que há tratamento; II acesso; III correção; IV anonimização, bloqueio ou eliminação do desnecessário/excessivo; V portabilidade; VI eliminação dos dados tratados com consentimento; VII informação sobre com quem compartilha; VIII informação sobre a possibilidade de não consentir e consequências; IX revogação do consentimento. Art. 20: revisão de decisões tomadas só por automação.

Prazo (art. 19): confirmação/acesso em formato simplificado **imediatamente**, ou declaração clara e completa em **até 15 dias** do pedido. Atendimento gratuito (art. 18, §5º).

Fluxo mínimo que o código deve ter:
1. Canal de pedido (e-mail do encarregado ou formulário) com registro de data/hora (para contar prazo).
2. Verificação de identidade proporcional (sem pedir mais dado do que já se tem).
3. Exportar todos os dados do titular em formato legível/estruturado (JSON/CSV) → acesso e portabilidade.
4. Exclusão **em cascata real**: banco principal, tabelas filhas, storage (avatar, uploads), ferramenta de e-mail, CRM, analytics, vector DB, filas, caches. Ver `ai-vibe-coding.md` item 21.
5. Retenção legal: o que a lei obriga guardar (ex: fiscal) é **bloqueado/segregado**, não apagado (art. 16 permite conservação para obrigação legal).
6. Backups: documentar que expiram no ciclo de rotação e que dado restaurado é reapagado.
7. Log do atendimento (pedido, resposta, data) como prova de conformidade.

## Encarregado (DPO)

Art. 41: o controlador indica um encarregado; identidade e contato **divulgados publicamente, de forma clara**, preferencialmente no site. Regulamentação da atuação do encarregado: Resolução CD/ANPD nº 18/2024 [conferir na fonte oficial]. Agentes de pequeno porte têm regime simplificado (Resolução CD/ANPD nº 2/2022 [conferir na fonte oficial]) — mesmo dispensados de indicar encarregado, precisam manter **canal de comunicação** com o titular.

## Política de privacidade coerente com o código

A política precisa listar: quais dados, para qual finalidade, com qual base legal, com quem compartilha (vendors), por quanto tempo guarda, se transfere para fora do Brasil, como exercer direitos e contato do encarregado (art. 9º). **Teste de coerência:** cada campo de formulário, cada pixel e cada vendor encontrado no código deve aparecer na política. O que está no código e não na política = achado.

## ROPA, RIPD, operadores e sub-operadores

- **ROPA — Registro das operações de tratamento (art. 37):** controlador e operador mantêm registro das operações, especialmente quando baseadas em legítimo interesse. Na prática: planilha com dado → finalidade → base legal → onde fica → quem acessa → vendor → retenção.
- **RIPD — Relatório de Impacto (art. 38; definição art. 5º, XVII):** a ANPD pode exigir, especialmente para legítimo interesse e dado sensível. Fazer quando houver alto risco: biometria, saúde, perfilamento, monitoramento em larga escala, IA decidindo sobre pessoas.
- **Operador (art. 39):** trata dados seguindo instruções do controlador. Todo vendor que toca PII (Stripe, Hotmart/Kiwify/Eduzz, Clerk/Auth0, Supabase, Vercel, Cloudflare, ActiveCampaign/RD/Mailchimp, OpenAI/Anthropic, Meta/Google) é operador ou controlador conjunto → precisa de **contrato/DPA** com cláusulas de proteção de dados. Lista de sub-operadores publicada e atualizada.
- Responsabilidade solidária do operador que descumpre a lei ou instrução (art. 42).

## Transferência internacional (art. 33)

Mandar dado para servidor fora do Brasil (AWS us-east-1, Vercel, OpenAI, Meta) é transferência internacional. Só é permitida em hipóteses do art. 33: país com nível adequado reconhecido pela ANPD, **cláusulas-padrão contratuais**, cláusulas específicas, normas corporativas globais, selos/certificados, consentimento específico e destacado, entre outras. Regulamento de transferência e cláusulas-padrão: Resolução CD/ANPD nº 19/2024 [conferir número e prazo de adequação na ANPD]. Verificar se o DPA do vendor incorpora as cláusulas-padrão brasileiras (não só as SCCs europeias).

## Incidente de segurança

Art. 48: comunicar à ANPD e ao titular incidente que possa causar **risco ou dano relevante**. Regulamento: Resolução CD/ANPD nº 15/2024, prazo de **3 dias úteis** a partir do conhecimento [conferir número da resolução e prazo na ANPD]. Obs.: o checklist do auditor fala "SLA de 72h" — usar o prazo da resolução vigente. O registro do incidente deve ser mantido mesmo quando não comunicado [conferir prazo de guarda na resolução].
Plano mínimo: quem decide, como avaliar risco, modelo de comunicação, contato da ANPD, log com timeline.

## Retenção e eliminação

Art. 15: tratamento termina quando a finalidade é alcançada, o período acaba, o titular revoga, ou por determinação da ANPD. Art. 16: dados são eliminados após o término, salvo exceções (obrigação legal, pesquisa, uso exclusivo do controlador anonimizado). **Retenção indefinida viola necessidade (art. 6º, III).** Cada tabela com PII precisa de prazo e job de limpeza/anonimização.

## Sanções (art. 52)

Advertência com prazo para correção; **multa simples de até 2% do faturamento** da pessoa jurídica/grupo no Brasil no último exercício, excluídos tributos, **limitada a R$ 50.000.000 por infração**; multa diária (mesmo teto); publicização da infração; bloqueio dos dados; eliminação dos dados; suspensão parcial do banco de dados; suspensão da atividade de tratamento; proibição parcial ou total da atividade. Dosimetria: Resolução CD/ANPD nº 4/2023 [conferir na fonte oficial]. Além disso: ações judiciais de titulares, Procon e Ministério Público — a publicização costuma doer mais que a multa para infoprodutor.

## O que procurar no código (sinais concretos)

- **Formulários:** `cpf`, `rg`, `telefone`, `whatsapp`, `data_nascimento`, `endereco`, `renda`, `foto`, campos de saúde (`peso`, `doenca`, `medicamento`) → cada um precisa de finalidade e base legal. CPF em formulário de lead sem necessidade = minimização violada.
- **Pixels e tags:** `fbq(`, `connect.facebook.net`, `gtag(`, `googletagmanager.com`, `ttq.`, `analytics.tiktok.com`, `hotjar`, `clarity.ms`, `snap.licdn.com` → verificar se carregam **só depois** do consentimento (condicional ao estado do banner, Consent Mode v2 com default `denied`).
- **Conversions API / server-side:** envio de e-mail/telefone hasheado para Meta/Google pelo servidor → é compartilhamento com terceiro; precisa estar na política e ter base legal.
- **Cookies:** `document.cookie`, `setCookie`, `js-cookie`, componentes `CookieBanner`, `ConsentBanner`, `OneTrust`, `Cookiebot`, `CookieYes` → checar `defaultChecked`/`checked: true` em categorias não essenciais e existência do botão "Rejeitar" no primeiro nível.
- **Logs:** `console.log(user)`, `logger.info(req.body)`, campos `email`, `cpf`, `phone`, `ip` em logs sem máscara → violação de minimização (art. 6º, III).
- **Banco:** tabelas `users`, `leads`, `customers`, `subscribers` sem coluna/job de expiração; `ON DELETE` sem `CASCADE` nas filhas; ausência de rota/função `deleteAccount`/`exportData`; soft delete (`deleted_at`) sem purge posterior.
- **E-mail marketing:** inscrição em lista disparada por compra/cadastro sem checkbox próprio; ausência de link de descadastro; `subscribe` sem double opt-in.
- **Importação de listas:** scripts `import_leads.csv`, integrações com "lista comprada", scraping de grupos → base de origem desconhecida = sem base legal.
- **Vendors no código:** SDKs e chaves de Stripe, Hotmart, Kiwify, Eduzz, Clerk, Supabase, OpenAI, Anthropic, Z-API/Evolution (WhatsApp) → listar todos; cruzar com política e DPA; ver região do servidor.
- **IA:** prompts enviando nome/e-mail/conversa para LLM; histórico de chat sem retenção; embeddings de PII (ver `ml-ai-infra.md`).
- **Menores:** público de cursos infantis, escolas, games → checar verificação de idade e consentimento de responsável.

## Checks com severidade

| Severidade | Check | Artigo |
|---|---|---|
| CRÍTICO | Coleta de dado de criança sem consentimento de responsável | art. 14 |
| CRÍTICO | Dado sensível (saúde, biometria) sem base do art. 11 e sem segurança reforçada | art. 11, 46 |
| ALTO | Sem política de privacidade publicada (CRÍTICO conforme setor) | art. 9º |
| ALTO | Política genérica copiada, sem finalidades, vendors, retenção | art. 6º VI, 9º |
| ALTO | Sem base legal documentada por tratamento | art. 7º |
| ALTO | Banner com dark pattern (pré-marcado, "Rejeitar" escondido) | art. 5º XII, 8º |
| ALTO | Pixel/analytics carregando antes do consentimento | art. 7º I, 8º |
| ALTO | Sem opt-out granular por categoria | art. 8º §4º |
| ALTO | Sem mecanismo de revogação | art. 8º §5º, 18 IX |
| ALTO | DPA ausente com vendors críticos (pagamento, auth, e-mail, IA) | art. 39, 42 |
| ALTO | Transferência internacional sem mecanismo do art. 33 | art. 33 |
| ALTO | Eliminação sem cascade real (sobra em storage/CRM/vetores) | art. 16, 18 VI |
| ALTO | Retenção indefinida | art. 6º III, 15, 16 |
| ALTO | PII em log sem mascaramento (minimização) | art. 6º III |
| ALTO | Sem plano de resposta a incidente com prazo de comunicação | art. 48 |
| ALTO | Lista de e-mail comprada / leads sem origem | art. 7º |
| MÉDIO | Consentimento como base para tudo (inclusive o que é contrato) | art. 7º |
| MÉDIO | Sub-operadores não listados publicamente | art. 9º V, 39 |
| MÉDIO | Sem RIPD em tratamento de alto risco | art. 38 |
| MÉDIO | Sem ROPA | art. 37 |
| MÉDIO | Encarregado/canal de contato não publicado | art. 41 |
| MÉDIO | Acesso/portabilidade sem fluxo (manual sem controle de prazo) | art. 18, 19 |
| MÉDIO | Newsletter sem double opt-in ou sem descadastro | art. 8º §5º |
| MÉDIO | Legítimo interesse sem teste de balanceamento documentado | art. 10 |
| BAIXO | Política sem data de atualização / histórico de versões | art. 9º |
| VALIDAÇÃO HUMANA | Escolha entre legítimo interesse e consentimento; enquadramento como pequeno porte | — |

## Padrão correto (trecho curto)

```js
// Pixel só carrega depois do "Aceitar marketing"
const consent = JSON.parse(localStorage.getItem('consent') || '{}'); // default: nada aceito
if (consent.marketing === true) loadMetaPixel();
// Google Consent Mode v2: default negado ANTES do gtag config
gtag('consent', 'default', { ad_storage: 'denied', analytics_storage: 'denied',
  ad_user_data: 'denied', ad_personalization: 'denied' });
```
```sql
-- Eliminação real em cascata + retenção
ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id)
  REFERENCES users(id) ON DELETE SET NULL; -- pedido fica (obrigação fiscal), sem vínculo pessoal
DELETE FROM leads WHERE created_at < now() - interval '24 months' AND converted = false;
```

## Antipadrões

- "Ao usar o site você concorda com tudo" no rodapé.
- Checkbox "quero receber ofertas" já marcado no checkout.
- Soft delete eterno chamado de "exclusão".
- Política de privacidade gerada por template que cita vendors que você não usa e omite os que usa.
- Mandar planilha de leads por WhatsApp/Drive público.
- Guardar CPF "porque pode ser útil um dia".
- Colar conversa de aluno com nome e e-mail no ChatGPT para "resumir".

## Checklist do infoprodutor

**Checkout (Hotmart/Kiwify/Eduzz/Stripe próprio):**
- [ ] Coleta só o necessário para emitir nota e entregar (CPF só se a nota/gateway exigir)
- [ ] Checkbox de marketing separado e **desmarcado**
- [ ] Link para política e termos visível antes de pagar
- [ ] Pixel de compra disparado só com consentimento (ou base legal documentada)
- [ ] Contrato/termos da plataforma revisados (quem é controlador de quê)

**Área de membros:**
- [ ] Login com fornecedor sério (não auth caseira)
- [ ] Aluno consegue baixar seus dados e pedir exclusão
- [ ] Comentários/fóruns: aviso de que é público para a turma
- [ ] Acesso de suporte/equipe com usuário próprio e registro de quem viu o quê

**Lista de e-mail:**
- [ ] Opt-in próprio (idealmente duplo), com registro de data, IP e origem do cadastro
- [ ] Descadastro em 1 clique em todo e-mail
- [ ] Nunca importar lista comprada ou "emprestada"
- [ ] Limpeza de inativos com prazo definido

**WhatsApp:**
- [ ] Consentimento explícito para receber mensagens (checkbox ou mensagem iniciada pelo lead)
- [ ] Opção de sair ("responda SAIR") respeitada e registrada
- [ ] Grupos: telefone dos membros fica exposto a todos → avisar ou usar comunidade/lista de transmissão
- [ ] API não oficial (Z-API, Evolution): vendor em DPA, região do servidor conhecida
- [ ] Planilhas de contatos com acesso restrito e prazo de descarte

## Como explicar ao usuário leigo

- **Base legal** [o "motivo permitido por lei" para usar o dado] → como precisar de um motivo válido para entrar na casa de alguém: convite, entrega contratada, emergência.
- **Consentimento** [o "sim" claro da pessoa] → caixa já marcada é como assinar o nome de alguém no contrato por ele.
- **Dark pattern** [tela feita para enganar o clique] → loja que deixa a porta de saída escondida atrás das prateleiras.
- **Operador / DPA** [empresa que mexe nos dados por você + contrato dizendo as regras] → contratar um motoboy: ele leva o pacote, mas assina que não abre nem guarda cópia.
- **ROPA** [inventário de quais dados você tem e por quê] → lista do que tem na despensa, com data de validade.
- **RIPD** [análise de risco antes de fazer algo arriscado com dados] → vistoria antes de soltar fogos.
- **Transferência internacional** [dado indo para servidor em outro país] → mandar documento por correio internacional: precisa de regra de alfândega.
- **Encarregado/DPO** [pessoa responsável por atender quem pergunta sobre seus dados] → o "SAC dos dados".
- **Retenção** [tempo máximo que o dado pode ficar guardado] → leite na geladeira: tem prazo, depois vai fora.

## Fontes

- Lei 13.709/2018 (LGPD) — planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm
- ANPD — gov.br/anpd (Guias orientativos: Cookies, Agentes de Tratamento e Encarregado, Legítimo Interesse, Segurança para Agentes de Pequeno Porte) [conferir versões vigentes]
- Resolução CD/ANPD nº 2/2022 (pequeno porte) [conferir na fonte oficial]
- Resolução CD/ANPD nº 4/2023 (dosimetria de sanções) [conferir na fonte oficial]
- Resolução CD/ANPD nº 15/2024 (comunicação de incidente, 3 dias úteis) [conferir na fonte oficial]
- Resolução CD/ANPD nº 18/2024 (encarregado) [conferir na fonte oficial]
- Resolução CD/ANPD nº 19/2024 (transferência internacional e cláusulas-padrão) [conferir na fonte oficial]
- Estudo-base 07 — seção "Conformidade & Audit (genérico)": retenção por tipo de dado, data inventory, DPA por vendor, sub-processor list
- `references/ai-vibe-coding.md` item 21 (deleção real)

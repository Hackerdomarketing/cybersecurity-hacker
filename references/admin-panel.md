# Admin panel / back-office

> Consultado por: auditor-produto. Fonte: estudo-base 06 + OWASP Top 10 2021 (A01 Broken Access Control, A07 Identification and Authentication Failures, A09 Logging and Monitoring Failures), OWASP API Security Top 10 2023 (API1 BOLA, API5 BFLA), OWASP ASVS v4 (V4 Access Control, V7 Logging), NIST SP 800-63B (autenticadores), GitHub Docs (sudo mode).

## Princípio operacional

**Admin panel é onde a maior parte dos vazamentos acontece.** Concentra privilégio, é pouco monitorado e costuma ser o último a receber atenção. Três regras:
1. **Esconder não é proteger.** `/admin` sem checagem de papel no servidor é aberto para quem descobrir a URL.
2. **Toda ação de admin deixa rastro imutável**, especialmente impersonation ("entrar como usuário").
3. **Menor privilégio + dupla confirmação** em ações em massa, destrutivas ou financeiras.

Escopo: aqui o foco é o produto (papéis, impersonation, bulk, export, audit). Força de senha/sessão em geral é do auditor-seguranca; o auditor-produto cobra **MFA obrigatório no admin**.

## O que procurar no código

**Superfície:** pastas `/admin`, `app/admin`, `pages/admin`, `apps/admin`, `backoffice`, `dashboard/interno`; rotas `/api/admin/*`, `/internal/*`; libs `react-admin`, `adminjs`, `refine`, `django.contrib.admin`, `ActiveAdmin`, `Filament`, `Laravel Nova`, Retool/Appsmith conectados ao banco de produção.

**Role não revalidada no servidor:**
- middleware que só checa `isLoggedIn` em `/api/admin/*`; grep: `role\s*===?\s*['"]admin['"]` aparecendo só em componentes de front
- `user.isAdmin` lido de cookie/localStorage/JWT não assinado; claim `role` vindo do body (`req.body.role`) — mass assignment
- Next.js: `middleware.ts` protegendo a página mas não o `route.ts` da API (ou vice-versa)

**Acesso de rede e MFA:**
- admin no mesmo domínio/cookie do app (`admin` como rota do app, mesmo `session` cookie)
- ausência de IP allow-list, VPN, SSO (Google Workspace/Okta) ou proxy de identidade (Cloudflare Access, Tailscale, IAP)
- grep: `mfa|totp|webauthn|passkey|two_factor|2fa` — ausência no fluxo de login admin

**Impersonation:**
- grep: `impersonat|loginAs|login_as|sudo|switchUser|assumeUser|act_as`
- conferir: gera registro em log? tem `impersonator_id` na sessão? mostra banner? tem expiração? restringe escrita/pagamento?

**Bulk e export:**
- grep: `deleteMany|bulk|batch|truncate|export|toCsv|csv|xlsx|download` em rotas admin
- ausência de limite (`limit`, `take`), paginação, rate limit, ou confirmação (`confirm`, `typed_name`)

**Audit log:**
- tabela `audit_log`/`admin_actions` existe? É gravada em todas as rotas admin? Tem `UPDATE`/`DELETE` permitido para a role da aplicação (deveria ser append-only)?

**PII:** telas de lista de usuários mostrando email/CPF/telefone completos sem máscara.

## Checks com severidade

| Check | Severidade |
|---|---|
| Endpoint admin atrás de `/admin/*` sem revalidar role no servidor | CRÍTICO |
| Admin login sem MFA obrigatório | CRÍTICO |
| Impersonation sem audit log "X impersonando Y" | CRÍTICO |
| Role elevável pelo próprio usuário (mass assignment de `role`/`isAdmin`) | CRÍTICO |
| IDOR no admin de tenant: admin do tenant A acessa/edita usuário do tenant B trocando ID | CRÍTICO (ver multi-tenancy.md) |
| Admin acessível na internet sem VPN / SSO / IP allow-list | ALTO |
| Impersonation com permissões totais do usuário (deveria ser read-only + banner) | ALTO |
| Impersonation sem expiração ou sem justificativa (ticket) | ALTO |
| Bulk operations (delete N, charge N, refund N) sem dupla confirmação | ALTO |
| Export massivo sem rate limit / sem log | ALTO |
| Logs de admin não imutáveis (app consegue editar/apagar) | ALTO |
| Admin compartilhando cookie/sessão com o app (XSS no app = admin) | ALTO |
| Sem segregação de função (um admin faz tudo) | MÉDIO |
| Conta admin compartilhada por várias pessoas | MÉDIO |
| PII exibida completa por padrão (sem "revelar" logado) | MÉDIO |
| Session timeout longo / sem re-autenticação para ação sensível | MÉDIO |
| Sem procedimento de break-glass documentado | BAIXO |
| Queries pesadas de admin rodando no banco principal (sem réplica) | BAIXO |

## Padrão correto

```ts
// Autorização no servidor, por permissão (não só "é admin")
export const exigir = (permissao: Permissao) => (req, res, next) => {
  if (!req.sessao?.mfaVerificado) return res.sendStatus(401);
  if (!req.sessao.permissoes.includes(permissao)) return res.sendStatus(403);
  next();
};
app.post('/api/admin/reembolsos', exigir('financeiro:reembolsar'), ...);

// Impersonation: registro + escopo + expiração + banner
await auditoria.registrar({ ator: admin.id, acao: 'impersonar', alvo: usuario.id, justificativa: req.body.ticket });
sessao.impersonando = { usuarioId: usuario.id, por: admin.id, expiraEm: agora() + 15 * 60, somenteLeitura: true };
// toda rota de escrita/pagamento recusa se sessao.impersonando?.somenteLeitura
// toda ação gravada com ator = admin.id e "em_nome_de" = usuario.id
```
```sql
-- audit log append-only: a role da aplicação só insere
REVOKE UPDATE, DELETE ON audit_log FROM app_role;
```
Ações em massa: exigir digitar o nome do recurso ou a quantidade + aprovação de um segundo admin acima de um limite (limite = VALIDAÇÃO HUMANA).

## Antipadrões

- Segurança por obscuridade (`/painel-secreto-2024`)
- Checar role só no React e não na API
- Conta "admin@empresa" compartilhada
- "Entrar como usuário" sem log, sem banner, sem prazo
- Botão "Deletar TUDO" com um clique; export CSV da base inteira em um clique
- Retool/Appsmith com credencial de superusuário do banco de produção

## Como explicar ao usuário leigo

- **Admin panel** [a área de bastidor onde você e sua equipe gerenciam alunos, vendas e reembolsos] — a sala da gerência da loja.
- **Revalidar role no servidor** [conferir, a cada pedido, se a pessoa realmente tem crachá de gerente] — não basta saber onde fica a porta da gerência; o segurança confere o crachá toda vez.
- **MFA** [segundo código além da senha, no celular] — chave da porta + digital.
- **Impersonation** [você entra na conta de um aluno para ver o que ele vê] — usar o crachá de outra pessoa; precisa ficar registrado quem usou, quando e por quê.
- **IDOR** [trocar o número do cadastro na URL e ver dados de outra pessoa] — pedir a ficha do cliente 101 e o atendente entregar a do 102 sem conferir.
- **Audit log imutável** [registro de tudo que foi feito, que ninguém consegue apagar] — a câmera do caixa com gravação que nem o gerente consegue editar.
- **Dupla confirmação** — o banco pede confirmação extra antes de uma transferência grande.

## Fontes

- OWASP Top 10 2021 — A01, A07, A09
- OWASP API Security Top 10 2023 — API1 (BOLA), API3 (BOPLA / mass assignment), API5 (BFLA)
- OWASP ASVS v4.0 — V2 Authentication, V4 Access Control, V7 Error Handling and Logging
- NIST SP 800-63B — autenticadores e MFA
- GitHub Docs — Sudo mode
- Estudo-base 06 — seção Admin panel / back-office

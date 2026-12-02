# IAM / Autenticação / Autorização
> Consultado por: auditor-seguranca. Fonte: estudo-base 03 + OWASP API Security Top 10 (2023), OWASP Authorization Cheat Sheet, OWASP ASVS 4.0 V2/V3/V4, NIST SP 800-63B, NIST SP 800-162 (ABAC), RFC 8725 (JWT BCP).

Itens canônicos em `ai-vibe-coding.md` (não repetidos aqui, só referenciados): ITEM 1 (sessão ≤ 7 dias + refresh rotation, ver Reforço item 1), ITEM 2 (nunca auth caseira feita pela IA), ITEM 9 (RLS — auditor-dados), ITEM 10 (console.log vazando token), ITEM 11 (CORS allow-list), ITEM 12 (Open Redirect), ITEM 13 (auth + rate limit em todo endpoint), ITEM 19 (permissão sempre no servidor).

## Princípio operacional

- **Autenticação ≠ Autorização.** AuthN pergunta "quem é você?"; AuthZ pergunta "o que você pode fazer com ESTE recurso?". Usuário logado não está autorizado por padrão.
- **Deny-by-default:** toda rota nega, a não ser que uma regra explícita permita.
- **Checar no servidor, por objeto:** todo endpoint que recebe um ID verifica se aquele objeto pertence a quem pede. Esconder botão no frontend não é segurança (ITEM 19).
- **Tenant e dono vêm do token validado, nunca do corpo da requisição.**
- **Modelo:** RBAC (papéis) dentro do tenant + ABAC (atributo `tenant_id`, dono, contexto) para isolamento entre tenants. ReBAC (Zanzibar/OpenFGA) quando há compartilhamento estilo Google Drive.

## IDOR / BOLA — o ataque mais comum

**BOLA** (Broken Object Level Authorization) é o #1 do OWASP API Top 10. **IDOR** é o mesmo problema visto pela URL: trocar o id na URL e ver dado de outra pessoa.

Exemplo concreto:
1. Maria entra no app e abre o pedido dela: `GET /api/pedidos/1042`.
2. Ela muda a URL para `/api/pedidos/1041`.
3. O servidor só conferiu "está logada?" e devolve o pedido do João: nome, endereço, CPF, valor.
4. Um script troca de 1 a 99999 e baixa a base inteira.

```ts
// VULNERÁVEL — só autenticação
export async function GET(req, { params }) {
  const usuario = await exigirLogin(req);
  const pedido = await db.pedido.findUnique({ where: { id: params.id } });
  return Response.json(pedido);
}

// CORRETO — autorização por objeto
export async function GET(req, { params }) {
  const usuario = await exigirLogin(req);
  const pedido = await db.pedido.findFirst({
    where: { id: params.id, donoId: usuario.id }, // dono vem da sessão
  });
  if (!pedido) return new Response('Não encontrado', { status: 404 }); // 404, não 403: não confirma que existe
  return Response.json(pedido);
}
```
UUID no lugar de id sequencial dificulta adivinhar, mas **não substitui** o check de dono. Variantes: BFLA (usuário comum chama `/api/admin/...`) e BOPLA / mass assignment (mandar `"role":"admin"` no corpo do PATCH).

## O que procurar no código

```bash
# Endpoints que recebem id e buscam sem filtrar dono/tenant
rg -n 'findUnique\(\{ *where: *\{ *id|findById\(|\.eq\(.id., *(params|req)|WHERE id = \$1' --type ts --type js --type py

# tenant_id / userId vindo do request
rg -n '(req\.body|req\.query|body|searchParams)\.(tenantId|tenant_id|userId|user_id|ownerId|role)'

# Mass assignment: corpo inteiro gravado
rg -n 'update\(\{[^}]*data: *(req\.)?body|\.update\(req\.body\)|Object\.assign\(user, *req\.body\)|\*\*request\.(json|data)'

# Authz dispersa
rg -n "role *=== *['\"]admin['\"]|isAdmin\b" | wc -l
ls src/**/permissions.* policies/ 2>/dev/null; rg -l '@casl|oso|cerbos|casbin|openfga|@cedar-policy'

# Auth caseira (ITEM 2)
rg -n 'jwt\.sign\(|jsonwebtoken|bcrypt\.compare|verifyPassword|createHash\(.(md5|sha1|sha256).\)\.update\(.*password'

# JWT: algoritmo e validações
rg -n "jwt\.verify\([^)]*\)|algorithms|alg.*none|ignoreExpiration|decode\(" 

# Token em localStorage
rg -n 'localStorage\.(setItem|getItem)\(.*(token|jwt|session)' -i

# CORS e redirect (detalhe nos ITEMs 11 e 12)
rg -n "origin: *['\"]\*['\"]|Access-Control-Allow-Origin.*\*|origin: *true|res\.redirect\(req\.(query|body)|window\.location *= *"

# Rate limit em login / MFA / reset
rg -n 'rateLimit|@upstash/ratelimit|express-rate-limit|slowapi|throttle'
rg -n 'resetToken|reset-password|forgot' ; rg -n 'mfa|totp|webauthn|passkey' -i
```

## Checks com severidade

### Autenticação e sessão
| Check | Severidade |
|---|---|
| Senha sem hash forte (não bcrypt/argon2id/scrypt; MD5/SHA puro, texto puro) | CRÍTICO |
| Auth caseira escrita pela IA (`jwt.sign` manual, `verifyPassword` própria) — ITEM 2 | CRÍTICO |
| JWT aceita `alg: none` ou algoritmo vindo do header (confusão RS256→HS256) | CRÍTICO |
| JWT sem checar `exp`/`iss`/`aud`, ou `jwt.decode` usado no lugar de `verify` | CRÍTICO |
| Sessão sem expiração ou JWT sem refresh | ALTO |
| JWT > 7 dias ou refresh sem rotação — ITEM 1 | ALTO |
| MFA opcional em conta admin (app e consoles de nuvem) | ALTO |
| Sem rate limit em login, signup, reset (credential stuffing) — ITEM 13 | ALTO |
| Reset de senha com token previsível, sem expiração ou reutilizável | ALTO |
| Sem estratégia de revogação (logout não invalida, troca de senha não derruba sessões) | MÉDIO |
| JWT em `localStorage` em SPA (XSS rouba) — preferir cookie `httpOnly; Secure; SameSite` | MÉDIO |
| MFA só por SMS em conta crítica (SIM swap) — preferir passkey/FIDO2 > TOTP > SMS | MÉDIO |
| Sem step-up (reautenticar) para trocar senha, ver chave de API, transferir valor | MÉDIO |

### Autorização
| Check | Severidade |
|---|---|
| Authz só no frontend, backend não revalida — ITEM 19 | CRÍTICO |
| BOLA/IDOR: endpoint com ID sem checar dono/tenant | CRÍTICO |
| BFLA: rota admin acessível a usuário comum | CRÍTICO |
| `tenant_id`/`userId`/`role` lido do corpo/query em vez do token | CRÍTICO |
| Mass assignment (corpo inteiro gravado; usuário promove o próprio `role`) | ALTO |
| SaaS multi-tenant com RBAC sem filtro de tenant (RBAC sem ABAC quando precisaria) | ALTO |
| Open Redirect em fluxo de auth/pagamento — ITEM 12 | CRÍTICO (ALTO em compartilhamento) |
| `window.location = entradaDoUsuario` sem validação | ALTO |
| CORS `*` ou echo de `Origin` sem lista em API com dado sensível — ITEM 11 | ALTO |
| console.log com token/PII — ITEM 10 | CRÍTICO se confirmado, ALTO se lógica interna |
| Authz dispersa (`if role === 'admin'` em N lugares), sem camada central | MÉDIO |
| Scopes OAuth genéricos usados como coringa | MÉDIO |
| Decisões de autorização (allow e deny) não logadas | MÉDIO |
| Sem testes automatizados da matriz papel × ação (permitido E negado) | MÉDIO |
| Fluxo financeiro sem separação de funções (quem aprova = quem executa) | MÉDIO |
| Role explosion (`admin_acme`, `admin_globex`...) | BAIXO (sintoma de modelo errado) |
| Código não distingue AuthN de AuthZ (nomes/middlewares misturados) | anotar para revisor |
| Migrar para passkey / policy engine externo (OPA, Cedar, OpenFGA) | VALIDAÇÃO HUMANA |

## Padrão correto

```ts
// Uma função central, chamada em toda rota
export function pode(usuario: Usuario, acao: Acao, recurso: { donoId: string; tenantId: string }) {
  if (recurso.tenantId !== usuario.tenantId) return false;            // ABAC: isolamento
  if (acao === 'ler') return recurso.donoId === usuario.id || usuario.papel === 'gestor';
  if (acao === 'apagar') return usuario.papel === 'admin';              // RBAC dentro do tenant
  return false;                                                         // deny-by-default
}
// JWT: algoritmo fixo no servidor
jwt.verify(token, chavePublica, { algorithms: ['RS256'], issuer: ISS, audience: AUD });
// Mass assignment: allowlist de campos
const { nome, telefone } = corpo; await db.usuario.update({ where: { id: usuario.id }, data: { nome, telefone } });
```
Em Supabase, a camada central é a RLS no banco (`auth.uid() = dono_id`) — ver ITEM 9 e skill `supabase-rls`.

## Antipadrões

- "Se autenticou, vê tudo" — BOLA garantido.
- Esconder botão de admin e achar que protegeu a rota.
- IDs sequenciais previsíveis sem check de dono.
- `tenant_id` vindo do body.
- Aceitar o `alg` do header do JWT; aceitar `none`.
- Política de acesso espalhada em N serviços, impossível de auditar.
- MFA opcional para admin; SMS como único segundo fator.

## Como explicar ao usuário leigo

- **Autenticação vs autorização** — autenticação é o porteiro conferir seu documento; autorização é ele conferir se você tem a chave daquele apartamento específico. Estar no prédio não te dá direito de entrar em todas as portas.
- **IDOR / BOLA** [trocar o número na barra de endereço e ver o pedido de outro cliente] — é como num hotel em que a chave do quarto 104 também abre o 103.
- **RBAC** [permissões por cargo: admin, gestor, cliente] — o crachá diz o andar que você pode subir.
- **Multi-tenant** [vários clientes-empresa usando o mesmo sistema] — é um prédio comercial: a empresa do 3º andar nunca pode ver as pastas da do 5º.
- **MFA / passkey** [segundo passo de login, como código no celular ou digital] — é a fechadura com chave e senha: roubar só uma não basta.
- **JWT** [o "ingresso" digital que o site entrega depois do login] — se não tem validade nem conferência da assinatura, qualquer um falsifica o ingresso.

## Fontes

- Estudo-base 03, domínio Autorização granular (RBAC/ABAC/ReBAC, checks, antipadrões)
- OWASP API Security Top 10 (2023): API1 BOLA, API3 BOPLA, API5 BFLA
- OWASP Authorization Cheat Sheet; OWASP ASVS 4.0 V2 (Authentication), V3 (Session), V4 (Access Control)
- NIST SP 800-63B (autenticadores, SMS restrito); NIST SP 800-162 (ABAC)
- RFC 8725 (JWT Best Current Practices); OWASP JWT Cheat Sheet
- Google Zanzibar paper; docs OPA, Cedar, OpenFGA
- `references/ai-vibe-coding.md` itens 1, 2, 9, 10, 11, 12, 13, 19

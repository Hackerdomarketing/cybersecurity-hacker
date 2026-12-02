# Real-time (WebSocket, SSE, WebRTC, pub/sub, presence)

> Consultado por: auditor-interface. Fonte: estudo-base 05 + RFC 6455 (WebSocket), OWASP WebSocket Security Cheat Sheet, MDN Web Docs (WebSocket, EventSource), RFC 8656 (TURN), docs Socket.IO / Pusher / Ably / Supabase Realtime.

## Princípio operacional

**WebSocket NÃO segue a Same-Origin Policy do browser por padrão** — o handshake é HTTP, mas o upgrade ignora CORS. Validar `Origin` no servidor é o check mais esquecido, e sem ele existe Cross-Site WebSocket Hijacking (CSWSH): um site malicioso abre conexão usando o cookie da vítima. Autenticar e autorizar no upgrade, e de novo por canal/sala. Backpressure não é opcional: um cliente lento pode derrubar o servidor inteiro se o buffer crescer sem limite.

## O que procurar no código

- Servidor: `socket.io`, `ws`, `uWebSockets.js`, `@fastify/websocket`, `channels` (Django), `ActionCable`, `phoenix`, `gorilla/websocket`, `fastapi.WebSocket`
- Clientes/serviços: `EventSource`, `pusher`, `pusher-js`, `ably`, `@supabase/realtime-js`, `livekit`, `simple-peer`, `coturn`
- Config de proxy: `nginx.conf` (`proxy_buffering`, `Upgrade`)

```bash
grep -rnE "new WebSocket\(['\"]ws://" .               # sem TLS
grep -rnE "new WebSocketServer|new Server\(|io\.on\('connection'" .
grep -rnE "verifyClient|allowRequest|handleUpgrade|origin" .   # checa Origin?
grep -rnE "cors:\s*\{\s*origin:\s*['\"]\*" .           # socket.io aberto
grep -rnE "io\.emit\(|broadcast\.emit\(|wss\.clients\.forEach" .  # broadcast global
grep -rnE "socket\.join\(" .                           # salas: checar autorização antes
grep -rnE "pingInterval|pingTimeout|heartbeat|isAlive" .
grep -rnE "maxPayload|maxHttpBufferSize" .
grep -rnE "Last-Event-ID|lastEventId" .
grep -rnE "turn:|iceServers" .                          # WebRTC TURN
```

## Checks com severidade

| Check | Severidade |
|---|---|
| WebSocket sem autenticação no handshake (aceita conexão e só depois "pede login", ou nunca pede) | CRÍTICO |
| Broadcast sem isolamento por tenant/usuário (`io.emit` com dado de cliente; `socket.join(room)` sem checar se o usuário pertence à sala) | CRÍTICO |
| Origin não validado em WS com cookie-auth (CSWSH); aceitar `Origin: null` ou wildcard | ALTO (CRÍTICO se canal tem dado sensível) |
| Sem rate limit por conexão (mensagens/s, bytes/s) | ALTO |
| `ws://` aceito em produção (WSS opcional) | ALTO |
| Sem limite de conexões simultâneas por usuário/IP | ALTO |
| Sem tamanho máximo de payload / sem validação de schema por mensagem | ALTO |
| Sem heartbeat / limpeza de conexões mortas | MÉDIO (vazamento de memória) |
| Sem backpressure (buffer ilimitado por cliente) | MÉDIO |
| Token de WS sem expiração/renovação em sessão longa | MÉDIO |
| WebRTC com TURN sem autenticação (ou credencial estática no frontend) | MÉDIO (relay abusivo, custo de banda) |
| Pub/sub sem semântica definida em fluxo crítico (pagamento com at-most-once), sem idempotency key, sem DLQ | MÉDIO |
| Presence sem TTL (usuários fantasma) | BAIXO |
| SSE sem `Last-Event-ID` handling | BAIXO |
| SSE atrás de Nginx sem `proxy_buffering off` / sem `Cache-Control: no-cache` | BAIXO (funcional) |
| Payload de WS logado sem mascarar PII | MÉDIO |

## Padrão correto

```ts
import { WebSocketServer } from "ws";

const ORIGENS_PERMITIDAS = new Set(["https://app.dominio.com"]);
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

servidorHttp.on("upgrade", async (req, socket, head) => {
  if (!ORIGENS_PERMITIDAS.has(req.headers.origin ?? "")) return socket.destroy();
  const usuario = await validarTokenDeSessao(req);      // auth NO upgrade
  if (!usuario) return socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.usuario = usuario;
    wss.emit("connection", ws, req);
  });
});

// Entrar em sala: autorizar por canal, não só autenticar
async function entrarNaSala(ws, salaId) {
  if (!(await usuarioPodeLerSala(ws.usuario.id, salaId))) return ws.close(1008);
  // ...
}
```

Socket.IO: middleware `io.use((socket, next) => ...)` validando token, `cors.origin` com allowlist, e `socket.to(salaDoTenant).emit(...)` em vez de `io.emit(...)`.

## Antipadrões

- Autenticar só na primeira mensagem — o handshake já abriu superfície
- Confiar em CORS para proteger WebSocket (CORS não se aplica ao upgrade)
- `io.emit("pedido-atualizado", pedido)` mandando o pedido de um cliente para todos os conectados
- Nome de sala previsível (`sala-123`) e `join` sem checar dono
- Buffer ilimitado: cliente lento + publisher rápido = falta de memória
- Pub/sub at-most-once em pagamento — perda silenciosa
- Cliente mobile sem reconexão com backoff exponencial
- Credencial TURN fixa no JavaScript público

## Como explicar ao usuário leigo

- **WebSocket** [uma linha telefônica que fica aberta entre o navegador e o servidor, para mensagens chegarem na hora — chat, notificações ao vivo].
- **Autenticação no handshake** [pedir o crachá antes de abrir a porta, não depois que a pessoa já entrou].
- **Broadcast sem isolamento** [falar no alto-falante do shopping uma informação que era só para um cliente]. Todo mundo conectado ouve dados de outra empresa.
- **Validar Origin / CSWSH** [conferir de qual site veio a ligação]. Sem isso, um site malicioso que a vítima abriu consegue usar a sessão dela para escutar a linha.
- **Rate limit por conexão** [limitar quantas mensagens por segundo cada pessoa pode mandar], senão um único usuário entope o sistema.
- **Heartbeat** [perguntar "ainda está aí?" de tempos em tempos e desligar quem não responde], para não acumular linhas mortas ocupando memória.
- **TURN** [servidor que repassa a chamada de vídeo quando a conexão direta falha]. Sem senha, estranhos usam o seu servidor (e sua conta de internet) de graça.

## Fontes

- RFC 6455 — The WebSocket Protocol (seção de Origin e considerações de segurança)
- OWASP WebSocket Security Cheat Sheet
- MDN Web Docs — WebSocket API, Server-sent events / EventSource
- RFC 8656 — TURN
- Docs Socket.IO (middlewares, CORS, rooms), Pusher/Ably (private/presence channels), Supabase Realtime (RLS em canais)
- Estudo-base 05, domínio "Real-time"

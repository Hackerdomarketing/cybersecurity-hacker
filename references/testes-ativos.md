# Testes Ativos (MODO C)

> Consultado pelo LLM principal no MODO C. Ferramentas: `scripts/testar-ataques.py` e `scripts/procurar-chaves-expostas.py`.
> Base: OWASP WSTG 4.10 (Business Logic Testing), OWASP API Security Top 10 2023 (API3, API4, API6), PortSwigger Web Security Academy (race conditions, XSS, SQLi).

## Princípio operacional

Os MODOS A e B **leem** o código e apontam *suspeitas*. O MODO C **ataca** o sistema rodando e entrega *prova*. Uma linha de código como `total = body.price` é suspeita; um pedido de R$ 0,01 criado pelo próprio teste é prova.

O MODO C só existe porque as falhas que mais dão prejuízo em infoproduto (preço adulterado, cupom abusado, cupom de uso único usado 20 vezes) são **falhas de regra de negócio**. Ferramentas automáticas de varredura quase nunca as pegam, porque o código "funciona": faz exatamente o que foi escrito, só que o que foi escrito está errado.

## Regras invioláveis

1. **Ambiente de teste primeiro.** Sem confirmação, o script só ataca o próprio computador (localhost) e a rede interna (10.x, 192.168.x, 172.16–31.x, nomes `.test`, `.localhost`, `.local`, `.internal`). Um nome com "staging" ou "dev" **não** basta: `demo.empresa.com` pode ser de outra pessoa. Para um ambiente de teste publicado, o dono confirma por escrito, na conversa, que aquele endereço exato é o ambiente de TESTE dele; só então passar `--confirmo-teste <host>`.
2. **Produção só com autorização ESCRITA do dono, na conversa, para aquele endereço exato.** Antes de pedir, explicar em linguagem leiga o que vai acontecer: "vou criar pedidos de teste, gastar cupons de teste e tentar dezenas de senhas erradas. Isso pode gerar e-mails para você, alertas no gateway e bloquear o usuário de teste". Só então passar `--autorizo-producao <host>`. Uma autorização vale para uma execução, não para sempre.
2.1. **A trava não deixa o ataque sair do alvo:** caminho da ficha com endereço de outro site é recusado, e redirecionamento para outro site não é seguido.
3. **Só sistema do próprio usuário.** Nunca testar site de terceiros, concorrente ou plataforma (Hotmart, Kiwify, Stripe). Nesses, testar só a *integração do usuário* com eles (o webhook dele, o checkout dele).
4. **Usuário de teste, cupom de teste, produto de teste.** Pedir ao dono para criar: um login só para testes, um cupom de uso único só para o teste de corrida, e, se possível, gateway em modo sandbox.
5. **`procurar-chaves-expostas.py` é diferente:** só lê o que o público já vê (HTML, .js, .map, tentativa de abrir `/.env`). Pode rodar em produção sem autorização especial, porque faz o mesmo que qualquer navegador.
6. **Nunca imprimir segredo inteiro.** Os dois scripts já mascaram; ao copiar evidência para o relatório, manter mascarado. O cookie de login de teste **não fica escrito na ficha**: use `"Cookie": "env:COOKIE_DE_TESTE"` (variável de ambiente) ou `"arquivo:~/cookie-teste.txt"`.
7. **Achado do MODO C não autoriza corrigir.** Mesma regra dos MODOS A/B: entrega laudo + plano. A correção é outra sessão.

## Fluxo

```
1. Confirmar com o usuário: qual sistema? existe staging/localhost? tenho usuário/cupom de teste?
   ↓
2. Achar os caminhos reais: ler o código (rotas /api/checkout, /api/cupom, /api/login, server actions,
   formulários) OU abrir o site no navegador e observar as requisições (ferramentas de desenvolvedor do navegador ou Playwright → aba de rede)
   ↓
3. Gerar a ficha:  python3 scripts/testar-ataques.py --modelo > ficha-de-teste.json
   e preencher com os caminhos, campos e valores reais. Apagar os testes que não se aplicam.
   ↓
4. Ensaio:  python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --simular
   (mostra cada requisição sem enviar — conferir se está batendo no lugar certo)
   ↓
5. Executar:  python3 scripts/testar-ataques.py --ficha ficha-de-teste.json --saida <pasta-da-auditoria>/modo-c
   (pasta da auditoria FORA do projeto, como no MODO B: o relatório lista falhas abertas)
   ↓
6. Chaves expostas:  python3 scripts/procurar-chaves-expostas.py --pasta <projeto> --site <url-publicada> --saida <pasta-da-auditoria>/modo-c/chaves.md
   ↓
7. Juntar:  python3 scripts/gerar-plano-implementacao.py <achados.json> --saida <pasta-da-auditoria> --modo-c <pasta-da-auditoria>/modo-c/resultado-modo-c.json
   Cada VULNERAVEL vira item CRÍTICO/ALTO "CONFIRMADO POR ATAQUE"; cada NÃO TESTADO aparece em "Não foi possível testar".
   ↓
8. Explicar ao usuário em linguagem leiga. ENCERRAR.
```

## Os 12 testes de `testar-ataques.py`

Antes de cada teste o script manda um **pedido de controle** (normal, sem ataque). Se o controle falha — servidor fora do ar, login de teste vencido, caminho errado, cupom de teste já gasto — o resultado é **NÃO FOI POSSÍVEL TESTAR**, nunca PROTEGIDO.

| Teste | O que tenta | Prova de falha (VULNERAVEL) | Referência da correção |
|---|---|---|---|
| `preco` | Troca o campo de preço por 1 / 0,01 / 0 / -1 e a quantidade por -1 / 0 / 0,5 | Resposta 2xx com total menor que o preço real | `pagamentos.md` §adulteração de preço |
| `troca_de_produto` | Envia o ID do produto barato no pedido do produto caro | Pedido sai com o produto caro e total do barato | `pagamentos.md` |
| `cupom_falso` | Aplica cupons inventados (`FALSO…`, `TESTE100`, `ADMIN`, `100OFF`, `' OR '1'='1`) | Desconto aplicado | `pagamentos.md` §cupom |
| `cupom_repetido` | Aplica o mesmo cupom válido N vezes no mesmo carrinho | Total cai a cada repetição | `pagamentos.md` §cupom |
| `cupom_reuso` | Usa o mesmo cupom de uso único em pedidos **seguidos** | Mais pedidos aceitos que o limite | `pagamentos.md` §cupom |
| `cupom_corrida` | Dispara N pedidos **no mesmo instante** com um cupom de uso único | Mais pedidos aceitos que o limite | `pagamentos.md` §race condition |
| `injecao` | Script (XSS), SQL e NoSQL em campos do corpo, parâmetros do endereço (`parametros_de_endereco`) e cabeçalhos (`cabecalhos_para_testar`); SQL cego por diferença verdadeiro/falso | Script devolvido numa **página** sem neutralizar, erro de banco que não aparecia no pedido normal, ou login sem senha. Diferença verdadeiro/falso = SUSPEITO | `codigo-owasp.md` |
| `limite_de_tentativas` | 30 senhas erradas seguidas; se bloquear, tenta de novo dizendo ser outro IP (`X-Forwarded-For`) | Nenhum bloqueio, ou bloqueio que cai trocando o IP informado | `api-gateway.md`, `iam-authz.md` |
| `pagina_de_obrigado` | Abre a página de obrigado de um pedido NÃO pago com `?status=approved` | A página mostra a marca de acesso liberado | `pagamentos.md` |
| `webhook_falso` | Manda um aviso de pagamento forjado (assinatura inventada) e consulta o pedido | O pedido vira pago | `webhooks.md` |
| `webhook_repetido` | Reenvia o mesmo aviso válido (capturado no sandbox) e confere o efeito | O efeito soma de novo (crédito, acesso, comissão) | `webhooks.md` |
| `idor` | Abre o próprio registro (controle) e depois o de outro usuário de teste | Aparece o dado do outro usuário | `iam-authz.md`, `multi-tenancy.md` |

Vereditos: **VULNERAVEL** (provado) · **SUSPEITO** (servidor aceitou algo que devia recusar, mas a resposta não permite provar o dano — confirmar no painel) · **PROTEGIDO** (o ataque foi tentado e barrado) · **NÃO FOI POSSÍVEL TESTAR** (o controle falhou; nada foi provado) · **INCONCLUSIVO** · **ERRO** (ficha errada).

Códigos de saída: 1 se houver VULNERAVEL (ou SUSPEITO, com `--reprovar-em-suspeita`); 3 se algum teste não pôde ser feito; 0 só quando tudo foi testado e nada caiu. Serve para CI de staging.

A loja de treino (`testes/loja-de-treino.py`) tem cada golpe plantado e um gêmeo consertado; `python3 -m unittest discover -s testes -p 'testar_*.py'` prova que cada teste acerta nos dois.

## Montando a ficha — armadilhas

- **Unidade do preço:** se a API usa centavos (Stripe, Mercado Pago), `preco_real` = 49700, não 497.
- **`campo_total_resposta`** é o caminho do total na resposta JSON (`pedido.total`, `data.amount`, `itens.0.preco`). Sem ele, os testes de preço e cupom só chegam a SUSPEITO.
- **Corrida precisa de pedidos independentes:** use `{{N}}` no corpo (`"pedido_ref": "corrida-{{N}}"`) para cada envio ser um pedido novo; caso contrário o servidor pode recusar por duplicidade e mascarar a falha.
- **Checkout que redireciona para gateway externo** (Hotmart, Kiwify, Stripe Checkout hospedado): o preço é definido lá, não dá para adulterar pelo corpo. Teste então o que é do usuário: a rota que *cria* a sessão de checkout (manda `price_id`? manda valor?) e o webhook que *libera o acesso*.
- **Server Actions do Next.js / formulários sem API JSON:** usar `"formato": "form"` ou capturar a requisição real pelo navegador e copiar caminho e cabeçalhos.
- **Login com CSRF/captcha:** o teste de injeção pode dar PROTEGIDO só porque o token CSRF faltou. Incluir o cabeçalho/cookie de uma sessão real na ficha.
- **Formato do número:** o script entende `497`, `"497,00"`, `"1.497,00"`, `"R$ 1.497,00"` e `"1,497.00"`.
- **`webhook_repetido` precisa de um aviso REAL:** copie do sandbox do gateway o corpo exato (`corpo_bruto`) e o cabeçalho de assinatura, e indique em `verificacao` um endereço que mostre o efeito (créditos, acessos, comissões).
- **`idor` precisa de dois usuários de teste:** o seu (`id_proprio`) e o de outro (`ids_de_outros`), com uma `marca_de_outro` (e-mail do outro) para provar o vazamento.
- **XSS armazenado** (comentário, nome de perfil que aparece para outros) não é provado pelo teste refletido. Para esse: gravar o texto `"><img src=x onerror=alert(1)>` no campo e abrir no navegador a página onde ele aparece.

## Testes manuais complementares (não automatizados)

| Golpe | Como testar à mão | Falha se… |
|---|---|---|
| Reembolso não revoga acesso | Pedir reembolso (ou devolução Pix) no sandbox do gateway | Acesso continua |
| XSS armazenado | Gravar `"><img src=x onerror=alert(1)>` num campo que aparece para outros e abrir a página | Alerta aparece |
| Checkout hospedado (Hotmart, Kiwify, Stripe Checkout) | Conferir a rota que CRIA a sessão de checkout: aceita `price_id` ou valor vindo do navegador? | Sessão criada com preço adulterado |

## Como explicar ao usuário leigo

- "Rodei um ataque de verdade no seu site de teste. Mandei o pedido do curso de R$ 497 dizendo que o preço era R$ 1, e **o servidor aceitou**. Isso se chama adulteração de preço [o site confia no valor que vem do navegador do comprador — é como deixar o cliente escrever o preço na etiqueta]."
- "Disparei 20 compras ao mesmo tempo com um cupom que só podia ser usado uma vez, e 7 passaram. Isso é uma condição de corrida [o sistema confere 'já foi usado?' e só depois marca 'usado'; nesse intervalo, todos os pedidos simultâneos passam pela porta — como 20 pessoas entrando por uma catraca antes de ela girar]."

## Fontes

- OWASP Web Security Testing Guide v4.2 — 4.10 Business Logic Testing (WSTG-BUSL-01 a 09)
- OWASP API Security Top 10 2023 — API3 (Broken Object Property Level Authorization), API4 (Unrestricted Resource Consumption), API6 (Unrestricted Access to Sensitive Business Flows)
- PortSwigger Web Security Academy — Race conditions (limit overrun), Business logic vulnerabilities, Cross-site scripting, SQL injection
- PortSwigger Research, "Smashing the state machine" (2023) — técnica de envio simultâneo para corrida

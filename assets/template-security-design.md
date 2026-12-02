# Security Design — [nome da feature/sistema]

> Documento de design gerado no MODO A da skill `cybersecurity-hacker`. Não é código.
> A IA executora (ou humano) lê este documento ANTES de implementar.

Data: YYYY-MM-DD
Autor da decisão: [nome]
Status: rascunho | aprovado

## 1. O que a feature faz
[2-3 frases]

## 2. Superfície de risco
- Dados pessoais tocados: [nenhum / e-mail / CPF / pagamento / saúde...]
- Dinheiro envolvido: [não / checkout / cupom / reembolso / comissão]
- Exposição: [interna / usuários logados / pública / API de terceiros]
- Terceiros: [Stripe, Hotmart, Supabase, OpenAI...]

## 3. Classificação do dado
| Dado | Classe (Public/Internal/Confidential/Restricted) | Onde fica | Quem acessa |
|---|---|---|---|

## 4. LGPD
- Base legal (art. 7º / art. 11 se sensível): [...]
- Finalidade informada ao titular: [...]
- Retenção e deleção: [prazo + como apaga]
- Sub-operadores (vendors) e contrato: [...]
- Transferência internacional: [sim/não — qual mecanismo]
Ref.: `references/lgpd.md`

## 5. Autenticação e autorização
- Quem pode fazer o quê: [regra por papel]
- Onde a regra é checada: **no servidor** [arquivo/camada], nunca só na tela
- Multi-tenancy: [modelo + onde o tenant_id é imposto]
Ref.: `references/iam-authz.md`, `references/multi-tenancy.md`

## 6. Dinheiro (se aplicável)
- Preço calculado **só no servidor** a partir do catálogo; cliente envia apenas IDs
- Cupom: validação no servidor, limite de uso atômico, um uso por usuário
- Acesso liberado **só pelo webhook assinado + idempotente**, nunca pela página de obrigado
Ref.: `references/pagamentos.md`

## 7. Segredos
- Quais chaves a feature usa e onde ficam (variável de ambiente do servidor / cofre)
- Nenhuma chave secreta com prefixo público (NEXT_PUBLIC_, VITE_...)
Ref.: `references/secrets.md`

## 8. Entradas do usuário
- Campos de texto e como são tratados (validação + saída escapada)
- Upload: tipo verificado pelo conteúdo, tamanho máximo
- Limite de tentativas em login, cupom, envio de SMS/e-mail
Ref.: `references/codigo-owasp.md`, `references/api-gateway.md`, `references/midia.md`

## 9. Registro e falha
- Eventos de auditoria (quem fez o quê, quando)
- O que acontece se o serviço X cair
Ref.: `references/logs.md`, `references/observabilidade.md`

## 10. Testes de segurança obrigatórios antes do deploy
- [ ] MODO C em staging: preço, cupom, corrida, injeção, limite de tentativas (o que se aplicar)
- [ ] `procurar-chaves-expostas.py --pasta . --site <staging>`
- [ ] MODO B se a feature é grande

## Decisões em aberto
| Pergunta | Opções | Quem decide |
|---|---|---|

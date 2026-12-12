# Cybersecurity Hacker — Report

<!-- Este é o formato que scripts/gerar-plano-implementacao.py produz. Mudou aqui? Mude no script também. -->

Data: YYYY-MM-DD
Stack: [linguagens, frameworks, bancos]
Escopo: [projeto inteiro / subsistema X]
Modos executados: [B — leitura do código | C — testes ativos]

## Resumo Executivo
[3-5 linhas em linguagem leiga. O sistema está saudável? Quais os 3 maiores riscos? Algo foi PROVADO por ataque?]

| CRÍTICO | ALTO | MÉDIO | BAIXO | VALIDAÇÃO HUMANA |
|---|---|---|---|---|
| 0 | 0 | 0 | 0 | 0 |

## Confirmado por ataque (MODO C)
[Só se o MODO C rodou. Cada linha: teste, gravidade, o que significa, onde (método + caminho).]

## Achados CRÍTICOS (resolver HOJE) — N
- [CRÍTICO] [Domínio]: [Título] _(vulnerabilidade | boa prática | conformidade)_ [CONFIRMADO MÚLTIPLO] [CONFIRMADO POR ATAQUE] [conferido ✓ | conferência: incerto | sem segunda conferência]
  - Onde: [arquivo:linha]
  - Encontrado: [evidência — segredos mascarados]
  - Quem explora: [só para vulnerabilidade]
  - Impacto: [consequência real]
  - Fix: [como corrigir]
  - Esforço: [baixo/médio/alto]
  - Referência: references/[dominio].md
  - Gravidade ajustada na conferência (o auditor disse X) — quando o verificador mudou
  - Conferência: [motivo do verificador]

## Achados ALTOS (resolver esta semana) — N

## Achados MÉDIOS (próximo sprint) — N

## Achados BAIXOS (backlog) — N

## Requer Validação Humana (conferir à mão ou pelo MODO C) — N
[Itens que não dá para confirmar só lendo o código. Indicar se o MODO C cobre.]

## Não foi possível testar
[Testes do MODO C que deram NAO_TESTADO / INCONCLUSIVO / ERRO, com o motivo. NÃO provam proteção.]

## Peças de ataque (precisam de outra falha para causar dano)
[Fraquezas reais que sozinhas não dão ganho, segundo a conferência.]

## Descartados na segunda conferência
[Achados refutados ou que não são de segurança, com o motivo do verificador. Não contam.]

## O que NÃO foi revisado
[Auditores sem resposta válida, partes do projeto não lidas, pacotes da conferência sem resposta. A auditoria está incompleta nestes pontos.]

## O que está bem
[Consenso positivo — evita mexer no que já funciona]

## Não aplicável
[O que não foi checado e por quê]

## Plano de Ação
1. Hoje: [CRÍTICOS]
2. Esta semana: [ALTOS]
3. Próximo sprint: [MÉDIOS]
4. Backlog: [BAIXOS]
5. Conferir à mão ou com o MODO C: [VALIDAÇÃO HUMANA]

Detalhamento para a IA executora: `PLANO-IMPLEMENTACAO.md`.

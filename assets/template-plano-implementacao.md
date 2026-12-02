# Plano de Implementação dos Fixes

> Este documento é destinado à IA que vai implementar as correções.
> Cada item tem: contexto suficiente para entender, referência para estudar e plano de ação.
> Gerado pela skill `cybersecurity-hacker`. A auditoria NÃO aplicou nenhuma correção.

## Como usar este plano (instruções para a IA executora)

Para cada item, na ordem:
1. **Estude:** leia a referência indicada (`~/.claude/skills/cybersecurity-hacker/references/<arquivo>.md`).
2. **Triangule:** se houver dúvida, valide com 3+ fontes independentes, priorizando documentação oficial.
3. **Planeje:** escreva `PLAN-fix-N.md` com arquivos a tocar, mudança, riscos e rollback.
4. **Peça aprovação** ao dono ANTES de qualquer mudança destrutiva (rotação de chave, migração, mudança de CORS/auth).
5. **Aplique** em commit isolado, um item por commit.
6. **Valide:** re-rode a skill (MODO B para achados de leitura; MODO C com a MESMA ficha para achados confirmados por ataque — o teste precisa voltar PROTEGIDO).

Itens marcados **CONFIRMADO POR ATAQUE** foram provados com o sistema rodando: não são hipótese.
Chave/segredo exposto: **rotacionar primeiro** (gerar nova → trocar no sistema → revogar a antiga); só depois limpar o código.

---

<!-- ITENS -->

#!/usr/bin/env python3
"""
Transforma os achados (achados.json) em report.md + PLANO-IMPLEMENTACAO.md.

O report.md segue as seções de assets/template-report.md (fonte do formato).
Também importa o resultado do MODO C (resultado-modo-c.json), se informado:
    VULNERAVEL → achado "CONFIRMADO POR ATAQUE"
    SUSPEITO   → validação humana
    NAO_TESTADO / INCONCLUSIVO / ERRO → seção "Não foi possível testar" (nunca somem)

Nenhum achado some em silêncio: gravidade escrita fora do padrão ("CRITICO") é normalizada;
gravidade desconhecida vai para validação humana com aviso; campo obrigatório faltando para tudo
com uma mensagem clara.

Formato de entrada (achados.json) — o que juntar-respostas-dos-auditores.py grava, ou escrito à mão:
{
  "projeto": "nome", "stack": "Next.js + Supabase", "escopo": "projeto inteiro",
  "resumo_executivo": "texto curto (ou passe --resumo)",
  "modos": ["B"],
  "achados": [
    {"severidade": "CRÍTICO", "tipo": "vulnerabilidade", "dominio": "Pagamentos", "titulo": "...",
     "onde": "src/api/checkout.ts:42", "encontrado": "...", "atacante": "...", "impacto": "...", "fix": "...",
     "padrao_correto": "trecho de código", "esforco": "baixo", "referencia": "pagamentos.md",
     "agentes": ["auditor-produto"], "conferencia": "confirmado", "conferencia_motivo": "..."}
  ],
  "ok": ["..."], "nao_aplicavel": ["..."], "nao_revisados": ["..."]
}

Uso:
    python3 gerar-plano-implementacao.py achados.json --saida <pasta> [--modo-c resultado-modo-c.json] [--resumo "texto"]
"""

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum_achados import ORDEM, juntar_duplicados, normalizar_severidade  # noqa: E402

SKILL = Path(__file__).resolve().parent.parent
PRAZO = {"CRÍTICO": "resolver HOJE", "ALTO": "resolver esta semana", "MÉDIO": "próximo sprint", "BAIXO": "backlog",
         "VALIDAÇÃO HUMANA": "conferir à mão ou pelo MODO C"}
TITULO_DA_SECAO = {"CRÍTICO": "Achados CRÍTICOS", "ALTO": "Achados ALTOS", "MÉDIO": "Achados MÉDIOS",
                   "BAIXO": "Achados BAIXOS", "VALIDAÇÃO HUMANA": "Requer Validação Humana"}
ROTULO_DO_TIPO = {"vulnerabilidade": "vulnerabilidade", "boa_pratica": "boa prática", "conformidade": "conformidade"}

# MODO C: manual de correção, esforço típico e o que corrigir
MODO_C = {
    "preco": ("pagamentos.md", "médio", "Recalcular preço, quantidade e desconto no servidor a partir do catálogo; "
                                       "nunca usar valor vindo do navegador."),
    "troca_de_produto": ("pagamentos.md", "médio", "Derivar o preço do produto no servidor e recusar price_id que não "
                                                   "pertence ao produto do pedido."),
    "cupom_falso": ("pagamentos.md", "baixo", "Validar o cupom no servidor contra a tabela de cupons (existe, ativo, "
                                              "do produto, do usuário, dentro da validade)."),
    "cupom_repetido": ("pagamentos.md", "baixo", "Aplicar cada cupom uma vez por carrinho (restrição única "
                                                 "carrinho+cupom) e recalcular a partir do preço cheio."),
    "cupom_reuso": ("pagamentos.md", "baixo", "Gravar o uso do cupom no pedido e recusar novo uso acima do limite."),
    "cupom_corrida": ("pagamentos.md", "médio", "Marcar o uso do cupom numa operação atômica (UPDATE ... WHERE usos < "
                                                "limite RETURNING) ou com trava, dentro da transação do pedido."),
    "injecao": ("codigo-owasp.md", "médio", "Consultas parametrizadas, escape na saída conforme o contexto e "
                                            "validação de tipo no servidor."),
    "limite_de_tentativas": ("api-gateway.md", "baixo", "Limite por conta e por IP confiável (não pelo cabeçalho que o "
                                                        "cliente envia), com atraso progressivo ou CAPTCHA."),
    "pagina_de_obrigado": ("pagamentos.md", "baixo", "Liberar acesso só quando o servidor tiver o pagamento confirmado "
                                                     "pelo webhook verificado ou por consulta à API do gateway."),
    "webhook_falso": ("webhooks.md", "médio", "Verificar a assinatura do webhook sobre o corpo bruto e reconsultar o "
                                              "pagamento na API do gateway antes de liberar."),
    "webhook_repetido": ("webhooks.md", "médio", "Registrar o id do evento (restrição única) e ignorar repetidos antes "
                                                 "de qualquer efeito."),
    "idor": ("iam-authz.md", "médio", "Filtrar toda consulta pelo dono (usuário/tenant da sessão) e responder 404 "
                                      "para registro de outra pessoa."),
}


class FichaInvalida(Exception):
    pass


def validar(dados):
    if not isinstance(dados, dict) or not isinstance(dados.get("achados", []), list):
        raise FichaInvalida("o arquivo precisa ser um objeto JSON com a lista 'achados'")
    erros = []
    for indice, achado in enumerate(dados.get("achados", []), 1):
        if not isinstance(achado, dict):
            erros.append(f"achado {indice}: não é um objeto")
            continue
        faltando = [c for c in ("titulo", "severidade") if not achado.get(c)]
        if faltando:
            erros.append(f"achado {indice} ({achado.get('titulo') or achado.get('onde') or 'sem título'}): "
                         f"falta {', '.join(faltando)}")
            continue
        severidade, reconhecida = normalizar_severidade(achado["severidade"])
        if not reconhecida:
            achado["nota_de_severidade"] = f"gravidade '{achado['severidade']}' não reconhecida; enviada para validação humana"
        achado["severidade"] = severidade
    if erros:
        raise FichaInvalida("campos obrigatórios faltando:\n  - " + "\n  - ".join(erros))


def importar_modo_c(caminho):
    achados, nao_testados = [], []
    for r in json.loads(Path(caminho).read_text()):
        teste, veredito = r.get("teste", "?"), r.get("veredito")
        referencia, esforco, fix = MODO_C.get(teste, ("testes-ativos.md", "-", "Ver o manual de testes ativos."))
        if veredito in ("NAO_TESTADO", "INCONCLUSIVO", "ERRO"):
            nao_testados.append(f"**{teste}** ({veredito}) — {r.get('explicacao', '')}")
            continue
        if veredito not in ("VULNERAVEL", "SUSPEITO"):
            continue
        achados.append({
            "severidade": r["severidade"] if veredito == "VULNERAVEL" else "VALIDAÇÃO HUMANA",
            "tipo": "vulnerabilidade", "dominio": "Teste ativo (MODO C)", "titulo": f"{teste}: {veredito}",
            "onde": r.get("alvo") or "ver evidência do MODO C",
            "encontrado": json.dumps(r.get("evidencias", [])[:2], ensure_ascii=False)[:600],
            "impacto": r.get("explicacao", ""), "fix": fix, "esforco": esforco, "referencia": referencia,
            "agentes": ["MODO C"], "confirmado_por_ataque": veredito == "VULNERAVEL", "teste_do_modo_c": teste})
    return achados, nao_testados


def marca(a):
    rotulos = []
    if len([x for x in a.get("agentes", []) if x != "MODO C"]) >= 2:
        rotulos.append("**CONFIRMADO MÚLTIPLO**")
    if a.get("confirmado_por_ataque"):
        rotulos.append("**CONFIRMADO POR ATAQUE**")
    if any("Cloudflare" in x for x in a.get("agentes", [])):
        rotulos.append("[Cloudflare]")
    if a.get("conferencia") == "confirmado":
        rotulos.append("conferido ✓")
    elif a.get("conferencia") == "incerto":
        rotulos.append("conferência: incerto")
    elif a.get("conferencia") == "sem_conferencia":
        rotulos.append("sem segunda conferência")
    return " ".join(rotulos)


def separar(achados):
    """Achados que a conferência derrubou não entram nas contagens nem no plano."""
    principais, descartados, pecas = [], [], []
    for a in achados:
        if a.get("conferencia") == "nao_e_seguranca" and a.get("tipo") in ("conformidade", "boa_pratica"):
            principais.append(a)  # não é vulnerabilidade, e nem foi apresentado como uma: vai para a prateleira 3
        elif a.get("conferencia") in ("refutado", "nao_e_seguranca") and not a.get("confirmado_por_ataque"):
            descartados.append(a)
        elif a.get("conferencia") == "peca_de_ataque" and not a.get("confirmado_por_ataque"):
            pecas.append(a)
        else:
            principais.append(a)
    return principais, descartados, pecas


def linha_do_achado(a):
    tipo = ROTULO_DO_TIPO.get(a.get("tipo"), "")
    cabecalho = f"- [{a['severidade']}] {a.get('dominio', '')}: {a['titulo']}" + (f" _({tipo})_" if tipo else "")
    linhas = [f"{cabecalho} {marca(a)}".rstrip(),
              f"  - Onde: {a.get('onde', '-')}",
              f"  - Encontrado: {a.get('encontrado', '-')}"]
    if a.get("atacante"):
        linhas.append(f"  - Quem explora: {a['atacante']}")
    linhas += [f"  - Impacto: {a.get('impacto', '-')}",
               f"  - Fix: {a.get('fix', '-')}",
               f"  - Esforço: {a.get('esforco') or '-'}",
               f"  - Referência: references/{a.get('referencia', '-')}"]
    if a.get("severidade_relatada"):
        linhas.append(f"  - Gravidade ajustada na conferência (o auditor disse {a['severidade_relatada']})")
    if a.get("conferencia_motivo"):
        linhas.append(f"  - Conferência: {a['conferencia_motivo']}")
    for fato in a.get("fatos_para_conferir", []):
        linhas.append(f"  - Fato para conferir (a falha depende dele): {fato}")
    if a.get("nota_de_severidade"):
        linhas.append(f"  - Atenção: {a['nota_de_severidade']}")
    if a.get("tambem_relatado_como"):
        linhas.append(f"  - Também relatado como: {'; '.join(a['tambem_relatado_como'])}")
    return "\n".join(linhas)


def gerar_report(dados, principais, descartados, pecas, nao_testados):
    modos = dados.get("modos") or ["B"]
    descricao_dos_modos = {"A": "A — planejamento", "B": "B — leitura do código", "C": "C — testes ativos"}
    contagem = {sev: sum(1 for a in principais if a["severidade"] == sev) for sev in ORDEM}
    s = ["# Cybersecurity Hacker — Report\n",
         f"Data: {time.strftime('%Y-%m-%d')}  ",
         f"Stack: {dados.get('stack') or '-'}  ",
         f"Escopo: {dados.get('escopo') or '-'}  ",
         f"Modos executados: {' | '.join(descricao_dos_modos.get(m, m) for m in modos)}\n",
         "## Resumo Executivo\n", dados.get("resumo_executivo") or "PREENCHER (3-5 linhas em linguagem leiga).", "",
         "| " + " | ".join(ORDEM) + " |", "|" + "---|" * len(ORDEM),
         "| " + " | ".join(str(contagem[x]) for x in ORDEM) + " |\n"]
    atacados = [a for a in principais if a.get("confirmado_por_ataque")]
    if "C" in modos:
        s.append("## Prateleira 1 — Provado por ataque (MODO C)\n")
        s.append("O golpe foi feito de verdade no ambiente de teste e funcionou. É a prova mais forte do relatório.\n")
        s += [f"- **{a['titulo']}** ({a['severidade']}) — {a.get('impacto', '')} Onde: {a.get('onde')}" for a in atacados] \
            or ["- Nenhum golpe funcionou nos testes que puderam ser feitos."]
        s.append("")
    vulnerabilidades = [a for a in principais if a.get("tipo") not in ("conformidade", "boa_pratica")]
    conformidade = [a for a in principais if a.get("tipo") in ("conformidade", "boa_pratica")]
    s.append("## Prateleira 2 — Vulnerabilidades (falhas que alguém pode explorar)\n")
    for sev in ORDEM:
        grupo = [a for a in vulnerabilidades if a["severidade"] == sev]
        s.append(f"### {TITULO_DA_SECAO[sev]} ({PRAZO[sev]}) — {len(grupo)}\n")
        s += [linha_do_achado(a) for a in grupo] or ["- Nenhum."]
        s.append("")
    s.append("## Prateleira 3 — Conformidade e boas práticas (LGPD, operação, regras do setor)\n")
    if not conformidade:
        s += ["- Nenhum.", ""]
    for sev in ORDEM:
        grupo = [a for a in conformidade if a["severidade"] == sev]
        if grupo:
            s.append(f"### {TITULO_DA_SECAO[sev]} ({PRAZO[sev]}) — {len(grupo)}\n")
            s += [linha_do_achado(a) for a in grupo] + [""]
    sugestoes = dados.get("sugestoes_modo_c") or []
    if sugestoes:
        s.append("## Sugestões para provar com o MODO C\n")
        s.append("A leitura do código aponta estes golpes. O MODO C prova se funcionam com o sistema rodando:\n")
        s += [f"- `{x['teste']}` — {x['titulo']} ({x.get('onde')})" for x in sugestoes] + [""]
    if nao_testados:
        s.append("## Não foi possível testar\n")
        s.append("Estes testes do MODO C NÃO provam que o sistema está protegido. Resolva o motivo e rode de novo:\n")
        s += [f"- {x}" for x in nao_testados] + [""]
    if pecas:
        s.append("## Peças de ataque (precisam de outra falha para causar dano)\n")
        s += [linha_do_achado(a) for a in pecas] + [""]
    if descartados:
        s.append("## Descartados na segunda conferência\n")
        s += [f"- {a['titulo']} ({a.get('onde')}) — {a.get('conferencia')}: {a.get('conferencia_motivo', '')}"
              for a in descartados] + [""]
    if dados.get("nao_revisados") or dados.get("conferencia_incompleta"):
        s.append("## O que NÃO foi revisado\n")
        s.append("A auditoria está INCOMPLETA nestes pontos. Não conte como 'sem problemas':\n")
        s += [f"- {x}" for x in dados.get("nao_revisados", [])]
        s += [f"- segunda conferência: {x}" for x in dados.get("conferencia_incompleta", [])] + [""]
    s.append("## O que está bem\n")
    s += [f"- {x}" for x in dados.get("ok", [])] or ["- (nada registrado)"]
    s.append("\n## Não aplicável\n")
    s += [f"- {x}" for x in dados.get("nao_aplicavel", [])] or ["- (nada registrado)"]
    s.append("\n## Plano de Ação\n")
    for numero, (sev, quando) in enumerate((("CRÍTICO", "Hoje"), ("ALTO", "Esta semana"),
                                            ("MÉDIO", "Próximo sprint"), ("BAIXO", "Backlog")), 1):
        titulos = [a["titulo"] for a in principais if a["severidade"] == sev]
        s.append(f"{numero}. {quando}: {'; '.join(titulos) if titulos else '—'}")
    validar = [a["titulo"] for a in principais if a["severidade"] == "VALIDAÇÃO HUMANA"]
    if validar:
        s.append(f"5. Conferir à mão ou com o MODO C: {'; '.join(validar)}")
    s.append("\nDetalhamento para a IA executora: `PLANO-IMPLEMENTACAO.md`.\n")
    return "\n".join(s)


def padrao_correto(a):
    if a.get("padrao_correto"):
        return f"\n```\n{a['padrao_correto']}\n```"
    referencia = a.get("referencia") or "README.md"
    manual = SKILL / "references" / referencia
    if manual.exists() and re.search(r"(?im)^#+ .*padr[aã]o correto", manual.read_text(errors="ignore")):
        return f" veja a seção \"Padrão correto\" de `references/{referencia}`."
    return f" veja `references/{referencia}`."


def gerar_plano(principais):
    modelo = (SKILL / "assets" / "template-plano-implementacao.md").read_text()
    cabecalho, _, _ = modelo.partition("<!-- ITENS -->")
    itens = []
    for i, a in enumerate(principais, 1):
        reteste = ("re-rodar o MESMO teste da ficha do MODO C e exigir PROTEGIDO" if a.get("confirmado_por_ataque")
                   else "re-rodar o MODO B no arquivo e confirmar que o achado sumiu")
        itens.append(f"""## Item {i}: {a['titulo']} {marca(a)}
**Severidade:** {a['severidade']} — {PRAZO.get(a['severidade'], '')}
**Domínio:** {a.get('dominio', '-')}
**Onde:** {a.get('onde', '-')}
**O que está errado:** {a.get('encontrado', '-')}
**Por que importa:** {a.get('impacto', '-')}
**Como estudar:** Leia `~/.claude/skills/cybersecurity-hacker/references/{a.get('referencia', '-')}`
**Padrão correto:**{padrao_correto(a)}
**Plano de fix:** {a.get('fix', '-')}
  - Testes: provar que o problema sumiu ({reteste})
  - Rollback: revert do commit isolado
**Esforço estimado:** {a.get('esforco') or 'estimar ao planejar'}
""")
    return cabecalho + "\n".join(itens)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("achados")
    p.add_argument("--saida", default=".")
    p.add_argument("--modo-c")
    p.add_argument("--resumo", help="resumo executivo em linguagem leiga")
    a = p.parse_args()
    dados = json.loads(Path(a.achados).read_text())
    try:
        validar(dados)
    except FichaInvalida as erro:
        print(f"⛔ {a.achados}: {erro}", file=sys.stderr)
        return 2
    if a.resumo:
        dados["resumo_executivo"] = a.resumo
    achados, nao_testados = list(dados.get("achados", [])), []
    if a.modo_c:
        do_modo_c, nao_testados = importar_modo_c(a.modo_c)
        achados += do_modo_c
        dados["modos"] = sorted(set(dados.get("modos") or ["B"]) | {"C"})
    achados = juntar_duplicados(achados)
    achados.sort(key=lambda x: (ORDEM.index(x["severidade"]), not x.get("confirmado_por_ataque"),
                                -len(x.get("agentes", []))))
    principais, descartados, pecas = separar(achados)
    saida = Path(a.saida).expanduser()
    saida.mkdir(parents=True, exist_ok=True)
    (saida / "report.md").write_text(gerar_report(dados, principais, descartados, pecas, nao_testados))
    (saida / "PLANO-IMPLEMENTACAO.md").write_text(gerar_plano(principais))
    print(saida / "report.md")
    print(saida / "PLANO-IMPLEMENTACAO.md")
    if not dados.get("resumo_executivo"):
        print("⚠️  Resumo executivo ficou como PREENCHER: escreva-o (ou passe --resumo).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Transforma os achados agregados (JSON) em report.md + PLANO-IMPLEMENTACAO.md, usando os modelos de assets/.

Também importa automaticamente o resultado do MODO C (resultado-modo-c.json), se informado:
cada VULNERAVEL vira achado "confirmado por ataque".

Formato de entrada (achados.json):
{
  "projeto": "nome", "stack": "Next.js + Supabase", "escopo": "projeto inteiro",
  "resumo_executivo": "texto curto",
  "achados": [
    {"severidade": "CRÍTICO", "dominio": "Pagamentos", "titulo": "...", "onde": "src/api/checkout.ts:42",
     "encontrado": "...", "impacto": "...", "fix": "...", "esforco": "baixo",
     "referencia": "pagamentos.md", "agentes": ["auditor-produto", "auditor-dados"]}
  ],
  "ok": ["Domínio X verificado sem problemas"],
  "nao_aplicavel": ["Sem ML: OWASP LLM não se aplica"]
}

Uso:
    python3 gerar-plano-implementacao.py achados.json --saida <pasta-do-projeto> [--modo-c resultado-modo-c.json]
"""

import argparse
import json
import sys
import time
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
ORDEM = ["CRÍTICO", "ALTO", "MÉDIO", "BAIXO", "VALIDAÇÃO HUMANA"]
PRAZO = {"CRÍTICO": "Hoje", "ALTO": "Esta semana", "MÉDIO": "Próximo sprint", "BAIXO": "Backlog",
         "VALIDAÇÃO HUMANA": "Encaminhar para teste manual / MODO C"}
REFERENCIA_MODO_C = {"preco": "pagamentos.md", "troca_de_produto": "pagamentos.md", "cupom_falso": "pagamentos.md",
                     "cupom_repetido": "pagamentos.md", "cupom_corrida": "pagamentos.md",
                     "injecao": "codigo-owasp.md", "limite_de_tentativas": "api-gateway.md"}


def importar_modo_c(caminho):
    achados = []
    for r in json.loads(Path(caminho).read_text()):
        if r.get("veredito") not in ("VULNERAVEL", "SUSPEITO"):
            continue
        achados.append({
            "severidade": r["severidade"] if r["veredito"] == "VULNERAVEL" else "VALIDAÇÃO HUMANA",
            "dominio": "Teste ativo (MODO C)", "titulo": f"{r['teste']}: {r['veredito']}",
            "onde": "ver evidência", "encontrado": json.dumps(r.get("evidencias", [])[:2], ensure_ascii=False)[:600],
            "impacto": r["explicacao"], "fix": f"Ver references/{REFERENCIA_MODO_C.get(r['teste'], 'testes-ativos.md')}",
            "esforco": "-", "referencia": REFERENCIA_MODO_C.get(r["teste"], "testes-ativos.md"),
            "agentes": ["MODO C"], "confirmado_por_ataque": r["veredito"] == "VULNERAVEL"})
    return achados


def deduplicar(achados):
    vistos = {}
    for a in achados:
        chave = (a.get("titulo", "").strip().lower(), a.get("onde", "").strip().lower())
        if chave in vistos:
            vistos[chave].setdefault("agentes", [])
            vistos[chave]["agentes"] = sorted(set(vistos[chave]["agentes"]) | set(a.get("agentes", [])))
        else:
            vistos[chave] = dict(a)
    return list(vistos.values())


def marca(a):
    rotulos = []
    if len(a.get("agentes", [])) >= 2:
        rotulos.append("**CONFIRMADO MÚLTIPLO**")
    if a.get("confirmado_por_ataque"):
        rotulos.append("**CONFIRMADO POR ATAQUE**")
    return " ".join(rotulos)


def gerar_report(dados, achados):
    agora = time.strftime("%Y-%m-%d")
    s = [f"# Cybersecurity Hacker — Report\n", f"Data: {agora}  ", f"Stack: {dados.get('stack', '-')}  ",
         f"Escopo: {dados.get('escopo', '-')}\n", "## Resumo Executivo\n", dados.get("resumo_executivo", "PREENCHER"), ""]
    contagem = {sev: sum(1 for a in achados if a["severidade"] == sev) for sev in ORDEM}
    s.append("| " + " | ".join(ORDEM) + " |\n|" + "---|" * len(ORDEM) + "\n| " + " | ".join(str(contagem[x]) for x in ORDEM) + " |\n")
    for sev in ORDEM:
        grupo = [a for a in achados if a["severidade"] == sev]
        s.append(f"## {sev} — {PRAZO[sev]} ({len(grupo)})\n")
        for a in grupo:
            s.append(f"- [{sev}] {a.get('dominio', '')}: {a['titulo']} {marca(a)}\n"
                     f"  - Onde: {a.get('onde', '-')}\n  - Encontrado: {a.get('encontrado', '-')}\n"
                     f"  - Impacto: {a.get('impacto', '-')}\n  - Fix: {a.get('fix', '-')}\n"
                     f"  - Esforço: {a.get('esforco', '-')}\n  - Referência: references/{a.get('referencia', '-')}")
        s.append("")
    s.append("## O que está bem\n" + "\n".join(f"- {x}" for x in dados.get("ok", [])) + "\n")
    s.append("## Não aplicável\n" + "\n".join(f"- {x}" for x in dados.get("nao_aplicavel", [])) + "\n")
    return "\n".join(s)


def gerar_plano(achados):
    modelo = (SKILL / "assets" / "template-plano-implementacao.md").read_text()
    cabecalho, _, _ = modelo.partition("<!-- ITENS -->")
    itens = []
    for i, a in enumerate(achados, 1):
        itens.append(f"""## Item {i}: {a['titulo']} {marca(a)}
**Severidade:** {a['severidade']} — {PRAZO.get(a['severidade'], '')}
**Domínio:** {a.get('dominio', '-')}
**Onde:** {a.get('onde', '-')}
**O que está errado:** {a.get('encontrado', '-')}
**Por que importa:** {a.get('impacto', '-')}
**Como estudar:** Leia `~/.claude/skills/cybersecurity-hacker/references/{a.get('referencia', '-')}`
**Plano de fix:** {a.get('fix', '-')}
  - Testes: provar que o problema sumiu (se veio do MODO C, re-rodar o mesmo teste da ficha e exigir PROTEGIDO)
  - Rollback: revert do commit isolado
**Esforço estimado:** {a.get('esforco', '-')}
""")
    return cabecalho + "\n".join(itens)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("achados")
    p.add_argument("--saida", default=".")
    p.add_argument("--modo-c")
    a = p.parse_args()
    dados = json.loads(Path(a.achados).read_text())
    achados = dados.get("achados", []) + (importar_modo_c(a.modo_c) if a.modo_c else [])
    achados = deduplicar(achados)
    achados.sort(key=lambda x: (ORDEM.index(x["severidade"]) if x["severidade"] in ORDEM else 9,
                                not x.get("confirmado_por_ataque"), -len(x.get("agentes", []))))
    saida = Path(a.saida)
    saida.mkdir(parents=True, exist_ok=True)
    (saida / "report.md").write_text(gerar_report(dados, achados))
    (saida / "PLANO-IMPLEMENTACAO.md").write_text(gerar_plano(achados))
    print(saida / "report.md")
    print(saida / "PLANO-IMPLEMENTACAO.md")


if __name__ == "__main__":
    sys.exit(main())

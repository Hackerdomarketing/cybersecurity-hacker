#!/usr/bin/env python3
"""
Monta os 6 prompts prontos dos sub-agentes do MODO B, já com o Pacote de Contexto injetado
no lugar de {{PACOTE_CONTEXTO}} de cada arquivo em agents/.

Uso:
    python3 dispatcher-agentes.py <pasta-do-projeto> [--escopo "projeto inteiro"] [--foco pagamentos]
                                  [--arquitetura "texto curto"] [--saida <pasta>]

Gera <saida>/prompt-auditor-<nome>.md (6 arquivos) e imprime os caminhos.
O LLM principal lê cada arquivo e dispara os 6 Agent tool calls em UMA mensagem.
"""

import argparse
import importlib.util
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
AUDITORES = ["operacao", "seguranca", "dados", "interface", "produto", "conformidade"]


def carregar_detector():
    spec = importlib.util.spec_from_file_location("detectar_stack", SKILL / "scripts" / "detectar-stack.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def montar_pacote(stack, escopo, foco, arquitetura):
    sup = stack.get("superficies", {})
    arquivos = sorted({a for lista in sup.values() for a in lista})[:60] + stack.get("manifestos", [])
    linhas = [
        f"projeto_root: {stack['projeto_root']}",
        "stack_detectado:",
        *[f"  {k}: [{', '.join(stack.get(k, []))}]" for k in ("linguagens", "frameworks", "bancos", "cloud", "infra_files", "vendors")],
        f"  arquivos_env: [{', '.join(stack.get('arquivos_env', []))}]",
        f"arquitetura_resumo: |\n  {arquitetura or 'PREENCHER: 2-3 parágrafos sobre o que o sistema faz e como as partes se conectam.'}",
        "superficies_sensiveis:",
        *[f"  {k}: [{', '.join(v)}]" for k, v in sup.items()],
        "arquivos_relevantes:",
        *[f"  - {a}" for a in arquivos],
        f"escopo: {escopo}",
        f"foco_especial: {foco or '-'}",
        "regras: |",
        "  Roda 100% local. Mascarar qualquer segredo encontrado (sk_live_****abcd).",
        "  Não corrigir nada — só diagnosticar no formato de relatório do seu arquivo de agente.",
        "  Itens que só se provam com o sistema rodando → marcar [?] e indicar 'confirmar no MODO C' se for preço, cupom, injeção, limite de tentativas ou chave exposta.",
    ]
    return "\n".join(linhas)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("projeto")
    p.add_argument("--escopo", default="projeto inteiro")
    p.add_argument("--foco", default="")
    p.add_argument("--arquitetura", default="")
    p.add_argument("--saida", default="")
    a = p.parse_args()

    stack = carregar_detector().detectar(a.projeto)
    pacote = montar_pacote(stack, a.escopo, a.foco, a.arquitetura)
    saida = Path(a.saida or Path(a.projeto).expanduser() / ".auditoria-seguranca")
    saida.mkdir(parents=True, exist_ok=True)
    (saida / "pacote-de-contexto.yaml").write_text(pacote)
    for nome in AUDITORES:
        modelo = (SKILL / "agents" / f"auditor-{nome}.md").read_text()
        if "{{PACOTE_CONTEXTO}}" in modelo:
            prompt = modelo.replace("{{PACOTE_CONTEXTO}}", pacote)
        else:
            prompt = modelo + "\n\n## Pacote de Contexto recebido\n\n```yaml\n" + pacote + "\n```\n"
        destino = saida / f"prompt-auditor-{nome}.md"
        destino.write_text(prompt)
        print(destino)
    print(saida / "pacote-de-contexto.yaml", file=sys.stderr)


if __name__ == "__main__":
    main()

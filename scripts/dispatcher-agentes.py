#!/usr/bin/env python3
"""
Monta os 6 prompts prontos dos auditores do MODO B, já com o Pacote de Contexto e as regras comuns.

O pacote vai em JSON (não quebra com textos de várias linhas). A pasta de saída fica FORA do projeto
auditado por padrão: o resultado de uma auditoria lista falhas abertas e não pode acabar num repositório.

Uso:
    python3 dispatcher-agentes.py <pasta-do-projeto> [--escopo "projeto inteiro"] [--foco pagamentos]
                                  [--arquitetura "texto"] [--arquitetura-arquivo resumo.md] [--saida <pasta>]

Gera em <saida>/ :
    pacote-de-contexto.json
    prompts/prompt-auditor-<nome>.md   (6 arquivos)
    respostas/                         (onde salvar a resposta de cada auditor, sem editar)
e imprime os próximos passos.
"""

import argparse
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
AUDITORES = ["operacao", "seguranca", "dados", "interface", "produto", "conformidade"]


def carregar_detector():
    spec = importlib.util.spec_from_file_location("detectar_stack", SKILL / "scripts" / "detectar-stack.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def pasta_padrao(projeto):
    nome = re.sub(r"[^\w\-]+", "-", Path(projeto).expanduser().resolve().name).strip("-") or "projeto"
    return Path.home() / "auditorias-de-seguranca" / nome / time.strftime("%Y-%m-%d-%H%M")


def montar_pacote(stack, escopo, foco, arquitetura):
    sup = stack.get("superficies", {})
    arquivos = sorted({a for lista in sup.values() for a in lista})[:60]
    return {
        "projeto_root": stack["projeto_root"],
        "stack_detectado": {k: stack.get(k, []) for k in
                            ("linguagens", "frameworks", "bancos", "cloud", "infra_files", "vendors", "arquivos_env", "lockfiles")},
        "versoes": stack.get("versoes", {}),
        "arquitetura_resumo": arquitetura or "PREENCHER: 2-3 parágrafos sobre o que o sistema faz e como as partes se conectam.",
        "superficies_sensiveis": sup,
        "arquivos_relevantes": arquivos + stack.get("manifestos", []),
        "escopo": escopo,
        "foco_especial": foco or None,
        "regras": [
            "Só leitura, 100% local: não execute o projeto, não acesse a rede, não altere arquivos.",
            "Mascarar qualquer segredo encontrado (sk_live_****abcd).",
            "Não corrigir nada — só diagnosticar, no formato JSON das regras comuns.",
            "Preço, cupom, injeção, limite de tentativas, página de obrigado, webhook, IDOR e chave exposta: "
            "preencha confirmar_no_modo_c para o MODO C provar com o sistema rodando.",
        ],
        "aviso_do_detector": stack.get("aviso"),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("projeto")
    p.add_argument("--escopo", default="projeto inteiro")
    p.add_argument("--foco", default="")
    p.add_argument("--arquitetura", default="")
    p.add_argument("--arquitetura-arquivo", default="")
    p.add_argument("--saida", default="")
    a = p.parse_args()

    projeto = Path(a.projeto).expanduser().resolve()
    arquitetura = Path(a.arquitetura_arquivo).read_text() if a.arquitetura_arquivo else a.arquitetura
    pacote = montar_pacote(carregar_detector().detectar(projeto), a.escopo, a.foco, arquitetura)
    saida = Path(a.saida).expanduser().resolve() if a.saida else pasta_padrao(projeto)
    if saida == projeto or projeto in saida.parents:
        print(f"⚠️  A pasta de saída fica DENTRO do projeto ({saida}). Confira se ela está no .gitignore: "
              "o relatório lista falhas abertas.", file=sys.stderr)
    (saida / "prompts").mkdir(parents=True, exist_ok=True)
    (saida / "respostas").mkdir(exist_ok=True)
    texto_pacote = json.dumps(pacote, ensure_ascii=False, indent=2)
    (saida / "pacote-de-contexto.json").write_text(texto_pacote)
    regras = (SKILL / "auditores" / "regras-comuns-dos-auditores.md").read_text()
    for nome in AUDITORES:
        modelo = (SKILL / "auditores" / f"auditor-{nome}.md").read_text()
        if "{{PACOTE_CONTEXTO}}" in modelo:
            prompt = modelo.replace("{{PACOTE_CONTEXTO}}", texto_pacote)
        else:
            prompt = modelo + "\n\n## Pacote de Contexto recebido\n\n```json\n" + texto_pacote + "\n```\n"
        prompt += "\n\n---\n\n" + regras
        destino = saida / "prompts" / f"prompt-auditor-{nome}.md"
        destino.write_text(prompt)
        print(destino)
    if "PREENCHER" in pacote["arquitetura_resumo"]:
        print("\n⚠️  arquitetura_resumo está como PREENCHER: leia o README/código e rode de novo com "
              "--arquitetura-arquivo, ou edite pacote-de-contexto.json e os 6 prompts.", file=sys.stderr)
    print(f"""
Próximos passos:
  1. Dispare os 6 auditores em UMA mensagem, cada um com o texto do seu prompt.
  2. Salve a resposta final de cada um, SEM editar, em {saida / 'respostas'}/auditor-<nome>.md
  3. python3 {SKILL / 'scripts' / 'juntar-respostas-dos-auditores.py'} juntar --pasta {saida}
  4. Siga o que esse comando imprimir (segunda conferência e relatório).""", file=sys.stderr)


if __name__ == "__main__":
    main()

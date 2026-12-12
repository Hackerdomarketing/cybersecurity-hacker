#!/usr/bin/env python3
"""
Parceiro Cloudflare: encontra a skill de auditoria do Cloudflare (security-audit), mostra a versão e confere se a
parceria continua funcionando. NUNCA edita um arquivo da skill deles.

Comandos:
    localizar            (padrão) onde ela está, qual versão, se o Node.js serve e se os arquivos que a nossa
                         ponte usa continuam lá. Se a NOSSA skill foi instalada copiando a pasta (sem a loja),
                         avisa como trocar para a loja e passar a receber as atualizações sozinha. Sai 0 se dá para usar, 1 se não está instalada ou não dá para usar.
    novidade             pergunta ao GitHub qual é o envio mais novo do Cloudflare e compara com o instalado.
                         Manda só um pedido de leitura para o GitHub; nenhum dado do projeto sai do computador.
    conferir-contrato    roda os programas do Cloudflare instalados num código de exemplo fixo e passa o resultado
                         pela nossa ponte. Se o formato deles mudou, avisa (sai 1). Rodar depois de cada versão nova.
    instalar | atualizar plano B, para quem não usa a loja de plugins: baixa o repositório deles e copia a pasta
                         da skill como o README deles manda (cp -rL), guardando uma cópia da versão anterior.
                         Recusa se a skill veio pela loja (lá a atualização é da loja) ou se há uma auditoria do
                         Cloudflare em andamento (trocar a versão no meio mistura regras).

Uso:
    python3 parceiro-cloudflare.py [localizar] [--json]
    python3 parceiro-cloudflare.py novidade
    python3 parceiro-cloudflare.py conferir-contrato
    python3 parceiro-cloudflare.py instalar|atualizar [--forcar]
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPOSITORIO = "https://github.com/cloudflare/security-audit-skill"
NOSSA_SKILL = Path(__file__).resolve().parent.parent
CONTRATO = NOSSA_SKILL / "testes" / "contrato-cloudflare"
PASTA_DAS_AUDITORIAS = Path.home() / "auditorias-de-seguranca"
PROJETO = Path.cwd()
# arquivos da skill deles que a nossa parceria usa; se um sumir, a parceria precisa ser revista
ARQUIVOS_DO_CONTRATO = [
    "SKILL.md", "UNIT-REVIEW.md", "THREAT-MODEL.md", "ORG-CONTEXT-TEMPLATE.md", "DIFF-REVIEW.md", "DELEGATION.md",
    "report-schema.json", "validate-findings.cjs", "advise.cjs",
    "unit-review/plan-units.cjs", "unit-review/merge-units.cjs", "unit-review/final-report.cjs",
    "diff-review/examples/github-actions.yml",
]


def pasta_de_configuracao():
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser()


def eh_a_skill_do_cloudflare(pasta):
    skill = pasta / "SKILL.md"
    if not skill.exists() or not (pasta / "unit-review" / "plan-units.cjs").exists():
        return False
    return bool(re.search(r"(?m)^name:\s*security-audit\s*$", skill.read_text(errors="ignore")))


def versao_da_pasta_solta(pasta):
    marcador = pasta / ".versao-instalada-do-github.txt"
    if marcador.exists():
        achado = re.search(r"\b([0-9a-f]{7,40})\b", marcador.read_text())
        if achado:
            return achado.group(1)
    try:
        return subprocess.run(["git", "-C", str(pasta), "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=10).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def vale_para_esta_pasta(entrada, projeto):
    """Instalação de escopo local ou de projeto só vale dentro da pasta do projeto dela."""
    if entrada.get("scope") not in ("local", "project"):
        return True
    dono = entrada.get("projectPath")
    if not dono:
        return False
    dono, projeto = Path(dono).resolve(), Path(projeto).resolve()
    return projeto == dono or dono in projeto.parents


def instalacoes(projeto=None):
    """Todas as cópias que valem para a pasta do projeto, a da loja de plugins primeiro."""
    projeto = Path(projeto or Path.cwd())
    achadas = []
    registro = pasta_de_configuracao() / "plugins" / "installed_plugins.json"
    if registro.exists():
        try:
            plugins = json.loads(registro.read_text()).get("plugins", {})
        except ValueError:
            plugins = {}
        for nome, entradas in plugins.items():
            if not nome.startswith("security-audit@"):
                continue
            for entrada in entradas if isinstance(entradas, list) else [entradas]:
                if not vale_para_esta_pasta(entrada, projeto):
                    continue
                pasta = Path(entrada.get("installPath", "")) / "skills" / "security-audit"
                if eh_a_skill_do_cloudflare(pasta):
                    achadas.append({"tipo": "plugin", "nome": f"{nome} (escopo {entrada.get('scope', '?')})",
                                    "skill": f"{nome.split('@')[0]}:security-audit", "pasta": str(pasta),
                                    "versao": entrada.get("gitCommitSha") or entrada.get("version")})
    for raiz in (pasta_de_configuracao() / "skills", projeto / ".claude" / "skills"):
        pasta = raiz / "security-audit"
        if eh_a_skill_do_cloudflare(pasta):
            achadas.append({"tipo": "pasta solta", "nome": str(pasta), "skill": "security-audit", "pasta": str(pasta),
                            "versao": versao_da_pasta_solta(pasta)})
    return achadas


def como_a_nossa_foi_instalada(pasta=None):
    """'loja' (plugin, se atualiza sozinha), 'pasta copiada' (numa pasta de skills: fica parada na versão
    copiada) ou 'outra' (por exemplo a pasta de desenvolvimento, sem aviso)."""
    pasta = Path(pasta or NOSSA_SKILL).resolve()
    cache = (pasta_de_configuracao() / "plugins" / "cache").resolve()
    if cache in pasta.parents:
        return "loja"
    if pasta.parent.name == "skills":
        return "pasta copiada"
    return "outra"


AVISO_TROCAR_PARA_LOJA = """\
ℹ️  Esta cybersecurity-hacker foi instalada copiando a pasta ({pasta}).
   Assim ela fica parada nesta versão e não recebe as melhorias sozinha.
   Para passar a receber, troque uma vez pela loja de plugins do Claude Code:
   1. Guarde esta pasta fora das skills (não apague): mv "{pasta}" ~/cybersecurity-hacker-copia-antiga
   2. No terminal: claude plugin marketplace add Hackerdomarketing/cybersecurity-hacker
   3. No terminal: claude plugin install cybersecurity-hacker@hackers-do-marketing
   4. No Claude Code: /plugin > Marketplaces > hackers-do-marketing > ligar a atualização automática
   Passo a passo: https://github.com/Hackerdomarketing/cybersecurity-hacker#atualizar-de-uma-pasta-copiada"""


def versao_do_node():
    try:
        saida = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None, False
    achado = re.match(r"v(\d+)", saida)
    return saida or None, bool(achado and int(achado.group(1)) >= 18)


def arquivos_faltando(pasta):
    return [f for f in ARQUIVOS_DO_CONTRATO if not (Path(pasta) / f).exists()]


def localizar(como_json=False):
    copias = instalacoes(PROJETO)
    node, node_ok = versao_do_node()
    principal = copias[0] if copias else None
    faltando = arquivos_faltando(principal["pasta"]) if principal else []
    estado = {
        "instalada": bool(principal), "principal": principal, "todas": copias,
        "node": node, "node_ok": node_ok, "arquivos_faltando": faltando,
        "pode_usar": bool(principal) and node_ok and not faltando,
        "conflito": len({c["tipo"] for c in copias}) > 1,
        "nossa_instalacao": como_a_nossa_foi_instalada(),
    }
    estado["trocar_para_loja"] = estado["nossa_instalacao"] == "pasta copiada"
    if como_json:
        print(json.dumps(estado, ensure_ascii=False, indent=2))
        return 0 if estado["pode_usar"] else 1
    if estado["trocar_para_loja"]:
        print(AVISO_TROCAR_PARA_LOJA.format(pasta=NOSSA_SKILL))
        print()
    if not principal:
        print("❌ A skill do Cloudflare (security-audit) não está instalada.")
        print("   Pela loja: claude plugin install cybersecurity-hacker@hackers-do-marketing (ela vem junto).")
        print(f"   Sem a loja: python3 {Path(__file__).resolve()} instalar")
        print("   Sem ela, a auditoria segue só com os nossos 6 auditores (completos, mas sem a revisão por pedaços).")
        return 1
    print(f"✅ Skill do Cloudflare encontrada ({principal['tipo']}): {principal['nome']}")
    print(f"   Nome para chamar: {principal['skill']}")
    print(f"   Versão (envio do GitHub deles): {(principal['versao'] or '?')[:12]}")
    print(f"   Pasta: {principal['pasta']}")
    print(f"   Node.js: {node or 'não encontrado'} {'✅' if node_ok else '❌ precisa da versão 18 ou mais nova'}")
    if faltando:
        print(f"⚠️  Arquivos que a parceria usa e sumiram da versão instalada: {', '.join(faltando)}")
        print("   O formato deles mudou: rode 'conferir-contrato' e revise a ponte antes de usar.")
    if estado["conflito"]:
        print("⚠️  Há uma cópia pela loja de plugins E uma pasta solta. A pasta solta pode responder no lugar da "
              "loja; apague a pasta solta (guarde uma cópia antes):")
        for copia in copias:
            if copia["tipo"] == "pasta solta":
                print(f"   - {copia['pasta']}")
    return 0 if estado["pode_usar"] else 1


def novidade():
    copias = instalacoes(PROJETO)
    try:
        saida = subprocess.run(["git", "ls-remote", REPOSITORIO, "HEAD"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as erro:
        print(f"⚠️  Não consegui perguntar ao GitHub ({erro}).")
        return 1
    mais_nova = (saida.stdout.split() or [""])[0]
    if not mais_nova:
        print(f"⚠️  O GitHub não respondeu ({saida.stderr.strip()[:200]}).")
        return 1
    instalada = (copias[0]["versao"] if copias else "") or ""
    print(f"Mais nova no GitHub do Cloudflare: {mais_nova[:12]}")
    print(f"Instalada aqui:                    {instalada[:12] or 'nenhuma'}")
    if instalada and mais_nova.startswith(instalada[:12]):
        print("✅ Está na versão mais nova.")
        return 0
    if copias and copias[0]["tipo"] == "plugin":
        print("ℹ️  Há versão nova. Pela loja: claude plugin update security-audit@hackers-do-marketing "
              "(ou espere a atualização automática). Não troque no meio de uma auditoria.")
    else:
        print(f"ℹ️  Há versão nova. Entre auditorias: python3 {Path(__file__).resolve()} atualizar")
    return 0


def _rodar(comando, pasta):
    processo = subprocess.run(comando, cwd=pasta, capture_output=True, text=True, timeout=300)
    return processo.returncode, (processo.stdout + processo.stderr).strip()


def conferir_contrato(guardar_amostra=None):
    copias = instalacoes(PROJETO)
    node, node_ok = versao_do_node()
    if not copias or not node_ok:
        print("❌ Precisa da skill do Cloudflare instalada e do Node.js 18+ (rode 'localizar').")
        return 1
    skill_cf = Path(copias[0]["pasta"])
    problemas = []
    with tempfile.TemporaryDirectory(prefix="contrato-cloudflare-") as temporaria:
        repo, out = Path(temporaria) / "repo", Path(temporaria) / "out"
        repo.mkdir()
        shutil.copy(CONTRATO / "loja-minima.py", repo)
        ambiente_git = ["-c", "user.name=contrato", "-c", "user.email=contrato@example.invalid"]
        for comando in (["git", "init", "-q"], ["git", "add", "-A"], ["git", *ambiente_git, "commit", "-qm", "x"]):
            _rodar(comando, repo)
        # 1. planejamento
        codigo, texto = _rodar(["node", str(skill_cf / "unit-review/plan-units.cjs"), "--repo", ".",
                                "--out", str(out / "plan")], repo)
        if codigo != 0 or not (out / "plan" / "plan.json").exists():
            problemas.append(f"plan-units.cjs falhou: {texto[-300:]}")
        else:
            unidades = sorted(p.stem for p in (out / "plan" / "packets").glob("*.md"))
            (out / "results").mkdir(parents=True)
            for unidade in unidades:
                shutil.copy(CONTRATO / "resposta-do-revisor.json", out / "results" / f"{unidade}.json")
            # 2. junção com pacotes da segunda conferência
            base = ["node", str(skill_cf / "unit-review/merge-units.cjs"), "--plan", str(out / "plan/plan.json"),
                    "--results", str(out / "results"), "--out", str(out / "report"), "--repo", ".",
                    "--check-severity", "low"]
            codigo, texto = _rodar(base + ["--check-packets", str(out / "check")], repo)
            achados, _ = _ler(out / "report" / "findings.json")
            if codigo != 0 or not achados:
                problemas.append(f"merge-units.cjs (1ª rodada) falhou: {texto[-300:]}")
            else:
                vereditos = json.loads((CONTRATO / "vereditos-por-titulo.json").read_text())
                lista = [dict(vereditos[f["title"]], id=f["id"]) for f in achados.get("findings", [])
                         if f.get("title") in vereditos]
                (out / "check-results").mkdir()
                for pacote in sorted((out / "check").glob("check-*.md")):
                    (out / "check-results" / f"{pacote.stem}.json").write_text(json.dumps({"verdicts": lista}))
                codigo, texto = _rodar(base + ["--verdicts", str(out / "check-results")], repo)
                if codigo != 0:
                    problemas.append(f"merge-units.cjs (com vereditos) falhou: {texto[-300:]}")
                codigo, texto = _rodar(["node", str(skill_cf / "unit-review/final-report.cjs"), "--out", str(out),
                                        "--repo", "."], repo)
                if not (out / "final.json").exists():
                    problemas.append(f"final-report.cjs não gerou final.json: {texto[-300:]}")
        # 3. nossa ponte
        if not problemas:
            nossa = Path(temporaria) / "nossa"
            ponte = NOSSA_SKILL / "scripts" / "importar-resultado-cloudflare.py"
            codigo, texto = _rodar([sys.executable, str(ponte), "--cloudflare", str(out), "--pasta", str(nossa)],
                                   temporaria)
            dados, erro = _ler(nossa / "achados.json")
            if erro:
                problemas.append(f"a ponte não gerou achados.json: {texto[-300:]}")
            else:
                esperado = {"CRÍTICO|confirmado", "ALTO|peca_de_ataque", "BAIXO|nao_e_seguranca",
                            "VALIDAÇÃO HUMANA|None"}
                obtido = {f"{a['severidade']}|{a.get('conferencia')}" for a in dados.get("achados", [])}
                if obtido != esperado:
                    problemas.append(f"a ponte leu diferente do esperado: esperado {sorted(esperado)}, "
                                     f"obtido {sorted(obtido)}")
                if dados.get("cloudflare", {}).get("formato", "").startswith("não"):
                    problemas.append("a ponte não reconheceu o formato do resultado")
        if guardar_amostra and not problemas:
            destino = Path(guardar_amostra)
            if destino.exists():
                shutil.rmtree(destino)
            destino.mkdir(parents=True)
            for nome in ("final.json", "FINAL-REPORT.md", "report/findings.json", "report/report.md"):
                (destino / nome).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(out / nome, destino / nome)
            (destino / "VERSAO.txt").write_text(f"Gerada com a skill do Cloudflare na versão {copias[0]['versao']}\n")
        # 4. formato da auditoria em seis fases
        codigo, texto = _rodar(["node", str(skill_cf / "validate-findings.cjs"), "--repo", str(repo),
                                str(CONTRATO / "seis-fases-findings.json")], repo)
        if codigo != 0:
            problemas.append(f"o exemplo da auditoria em seis fases não passa mais no validador deles: {texto[-300:]}")
    faltando = arquivos_faltando(skill_cf)
    if faltando:
        problemas.append(f"arquivos que a parceria usa sumiram: {', '.join(faltando)}")
    versao = (copias[0]["versao"] or "?")[:12]
    if problemas:
        print(f"❌ O contrato com o Cloudflare mudou na versão {versao}:")
        for problema in problemas:
            print(f"   - {problema}")
        print("   A ponte anexa o relatório deles como está até a nossa skill ser ajustada.")
        return 1
    print(f"✅ Contrato com o Cloudflare em dia na versão {versao}: planejamento, junção, segunda conferência, "
          "relatório final, nossa ponte e formato de seis fases.")
    return 0


def _ler(arquivo):
    try:
        return json.loads(Path(arquivo).read_text()), None
    except (OSError, ValueError) as erro:
        return None, str(erro)


def auditoria_em_andamento():
    """Uma pasta de resultado do Cloudflare com planejamento recente e sem relatório final."""
    if not PASTA_DAS_AUDITORIAS.exists():
        return None
    limite = time.time() - 6 * 3600
    for plano in PASTA_DAS_AUDITORIAS.glob("*/*/cloudflare/plan/plan.json"):
        pasta = plano.parent.parent
        if plano.stat().st_mtime > limite and not (pasta / "FINAL-REPORT.md").exists():
            return pasta
    return None


def instalar(forcar=False):
    copias = instalacoes(PROJETO)
    if any(c["tipo"] == "plugin" for c in copias):
        print("ℹ️  A skill do Cloudflare veio pela loja de plugins: quem atualiza é a loja "
              "(claude plugin update security-audit@hackers-do-marketing). Nada foi copiado.")
        return 0
    andamento = auditoria_em_andamento()
    if andamento and not forcar:
        print(f"⛔ Há uma auditoria do Cloudflare em andamento em {andamento} (sem relatório final). Trocar a versão "
              "agora mistura regras de duas versões. Termine a auditoria ou use --forcar.")
        return 2
    destino = pasta_de_configuracao() / "skills" / "security-audit"
    with tempfile.TemporaryDirectory(prefix="cloudflare-") as temporaria:
        clone = Path(temporaria) / "repo"
        processo = subprocess.run(["git", "clone", "-q", "--depth", "1", REPOSITORIO, str(clone)],
                                  capture_output=True, text=True, timeout=300)
        if processo.returncode != 0:
            print(f"❌ Não consegui baixar {REPOSITORIO}: {processo.stderr.strip()[:300]}")
            return 1
        commit = subprocess.run(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True,
                                text=True).stdout.strip()
        origem = clone / "skills" / "security-audit"
        if not eh_a_skill_do_cloudflare(origem):
            print("❌ O repositório do Cloudflare mudou de formato (skills/security-audit não encontrada). Nada foi "
                  "copiado.")
            return 1
        if destino.exists():
            if versao_da_pasta_solta(destino) == commit:
                print(f"✅ Já está na versão mais nova ({commit[:12]}).")
                return 0
            copia = pasta_de_configuracao() / "backups" / f"security-audit-{time.strftime('%Y%m%d-%H%M%S')}"
            copia.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(destino), str(copia))
            print(f"Versão anterior guardada em {copia}")
        destino.parent.mkdir(parents=True, exist_ok=True)
        # como o README deles manda: copiar seguindo links (cp -rL), nunca um link simbólico
        processo = subprocess.run(["cp", "-rL", str(origem), str(destino)], capture_output=True, text=True)
        if processo.returncode != 0:
            print(f"❌ A cópia falhou: {processo.stderr.strip()[:300]}")
            return 1
        (destino / ".versao-instalada-do-github.txt").write_text(
            f"commit {commit} instalado em {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    print(f"✅ Skill do Cloudflare instalada em {destino} (versão {commit[:12]}).")
    print("   Feche e abra o Claude Code para ela aparecer. Depois rode 'conferir-contrato'.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Encontra e confere a skill de auditoria do Cloudflare")
    parser.add_argument("comando", nargs="?", default="localizar",
                        choices=["localizar", "novidade", "conferir-contrato", "instalar", "atualizar"])
    parser.add_argument("--json", action="store_true", help="saída em JSON (só para localizar)")
    parser.add_argument("--forcar", action="store_true", help="instalar mesmo com auditoria em andamento")
    parser.add_argument("--guardar-amostra", help="conferir-contrato: guarda o resultado do Cloudflare nesta pasta "
                        "(para atualizar testes/contrato-cloudflare/amostra)")
    parser.add_argument("--projeto", default=".", help="pasta do projeto auditado (padrão: a pasta atual)")
    args = parser.parse_args()
    global PROJETO
    PROJETO = Path(args.projeto).expanduser().resolve()
    if args.comando == "localizar":
        return localizar(args.json)
    if args.comando == "novidade":
        return novidade()
    if args.comando == "conferir-contrato":
        return conferir_contrato(args.guardar_amostra)
    return instalar(args.forcar)


if __name__ == "__main__":
    sys.exit(main())

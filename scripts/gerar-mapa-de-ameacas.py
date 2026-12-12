#!/usr/bin/env python3
"""
Ponte do MODO A para a skill do Cloudflare: transforma as respostas do dono (entrevista leiga) num
THREAT-MODEL.md no formato oficial do Cloudflare (versão 1) e num .security-audit/context.md com os temas das
plataformas brasileiras que o projeto usa. A skill do Cloudflare lê os dois sozinha, em todos os modos dela.

Divisão de trabalho:
    - O rascunho técnico (por onde o ataque entra = Surfaces, o que precisa ficar verdadeiro = invariants,
      quem alcança cada parte = Principals) vem do modo "Threat model draft" do Cloudflare (--rascunho).
    - O que só o dono sabe vem da entrevista (--respostas): o que seria desastre (Wanted), o que não reportar
      (Not wanted), que prova ele exige (Validation) e fatos da implantação. É isso que muda o resultado.
    - O que o dono não confirmou sai marcado "(assumed)", como o Cloudflare pede.

Nunca sobrescreve um arquivo do dono: se THREAT-MODEL.md ou .security-audit/context.md já existem, grava
THREAT-MODEL.proposta.md / .security-audit/context.proposta.md ao lado para ele comparar.

Formato de --respostas (JSON, preenchido pelo LLM a partir da conversa do MODO A; textos em português):
{
  "sistema": "Loja do Curso X",
  "descricao": "3 a 6 linhas: o que é, como roda, quem opera",
  "fatos_de_implantacao": [{"fato": "Fica aberto na internet (Vercel)", "confirmado_pelo_dono": true}],
  "nao_vai_ao_ar": ["testes/", "scripts/"],
  "quem_usa": [{"id": "P1 (opcional: troca o P1 do rascunho)", "nome": "Visitante", "quem": "qualquer pessoa",
                "controla": "formulários e o carrinho", "confiavel_para": "nada", "confirmado_pelo_dono": true}],
  "o_que_proteger": [{"id": "A1 (opcional)", "bem": "dinheiro das vendas", "perda": "vender sem receber",
                      "confirmado_pelo_dono": true}],
  "desastres": [{"o_que": "alguém comprar o curso sem pagar ou por menos", "superficies": ["S1"],
                 "por_que": "é a receita do negócio", "confirmado_pelo_dono": true}],
  "nao_reportar": [{"o_que": "...", "motivo": "...", "fonte": "decisão do dono em 2026-12-12"}],
  "prova_exigida": ["Um achado mostra o pedido, quem manda e o caminho até a gravação do pedido"],
  "plataformas": ["hotmart", "pix"]
}

Uso:
    python3 gerar-mapa-de-ameacas.py --respostas respostas-do-dono.json --projeto <pasta> [--rascunho rascunho.md]
Código de saída: 0 gravado; 2 entrada inválida.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
CONTEXTO_BRASIL = SKILL / "assets" / "contexto-brasil-para-cloudflare.md"
LIMITE_DE_LINHAS = 250  # regra do Cloudflare para o arquivo de mapa de ameaças

# palavras fortes que mostram que o projeto usa o tema (mais estritas que a linha Signals:, que só escolhe o pedaço)
DETECTAR = {
    "Hotmart webhook (postback)": r"hotmart|hottok",
    "Kiwify webhook": r"kiwify",
    "Eduzz webhook": r"eduzz",
    "Mercado Pago notification": r"mercadopago|mercado[_ -]?pago",
    "Asaas webhook": r"asaas",
    "Pagar.me webhook": r"pagarme|pagar\.me",
    "Pix charge and confirmation": r"\bpix\b|txid|copia[_ -]e[_ -]cola",
    "Price and coupon in checkout": r"checkout|cupom|coupon|carrinho",
    "WhatsApp messaging": r"whatsapp|z-api|zapi|evolution[_-]?api|baileys",
    "Brazilian personal data (LGPD)": r"\bcpf\b|\bcnpj\b|lgpd",
}
APELIDOS = {"hotmart": "Hotmart", "kiwify": "Kiwify", "eduzz": "Eduzz", "mercado pago": "Mercado Pago",
            "mercadopago": "Mercado Pago", "asaas": "Asaas", "pagar.me": "Pagar.me", "pagarme": "Pagar.me",
            "pix": "Pix", "checkout": "Price and coupon", "cupom": "Price and coupon", "whatsapp": "WhatsApp",
            "lgpd": "LGPD", "cpf": "LGPD"}
EXTENSOES_DE_CODIGO = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".php", ".go", ".java", ".kt",
                       ".cs", ".vue", ".svelte", ".json", ".toml", ".yaml", ".yml", ".sql", ".prisma", ".env.example"}


def assumido(item):
    return "" if item.get("confirmado_pelo_dono", True) else " (assumed)"


def secoes_do_rascunho(texto):
    """{"System": "corpo", "Principals": "...", ...} a partir de um THREAT-MODEL.md (rascunho do Cloudflare)."""
    secoes, atual = {}, None
    for linha in texto.splitlines():
        cabecalho = re.match(r"^## (.+?)\s*$", linha)
        if cabecalho:
            atual = cabecalho.group(1)
            secoes[atual] = []
        elif atual:
            secoes[atual].append(linha)
    return {k: "\n".join(v).strip() for k, v in secoes.items()}


def entradas(corpo, letra):
    """Separa um corpo de seção em entradas "- X1 ..." (com as linhas de continuação) → [(id, texto)]."""
    itens, atual = [], None
    for linha in (corpo or "").splitlines():
        achado = re.match(rf"^- ({letra}\d+)\b", linha)
        if achado:
            atual = [achado.group(1), [linha]]
            itens.append(atual)
        elif atual and linha.startswith("  "):
            atual[1].append(linha)
    return [(i, "\n".join(t)) for i, t in itens]


def renumerar(texto, letra, novo_numero):
    return re.sub(rf"^- {letra}\d+\b", f"- {letra}{novo_numero}", texto, count=1)


def juntar_com_ids(do_rascunho, nossos, letra, montar):
    """Itens do rascunho + itens do dono. Um item do dono com "id" igual a um do rascunho troca aquele item
    (os ids das Surfaces continuam valendo); sem id, entra no fim com o próximo número."""
    finais = {i: t for i, t in do_rascunho}
    ordem = [i for i, _ in do_rascunho]
    proximo = max([int(i[1:]) for i in ordem] or [0]) + 1
    for item in nossos:
        pedido = str(item.get("id", "")).split()[0] if item.get("id") else ""
        if pedido in finais:
            finais[pedido] = montar(pedido, item)
        else:
            novo = f"{letra}{proximo}"
            proximo += 1
            finais[novo] = montar(novo, item)
            ordem.append(novo)
    return [finais[i] for i in ordem]


def montar_mapa(respostas, rascunho):
    secoes = secoes_do_rascunho(rascunho) if rascunho else {}
    avisos = []
    nome = respostas.get("sistema") or "sistema"
    s = [f"# Threat model: {nome}", "<!-- threat-model-format: 1 -->",
         f"<!-- Gerado por cybersecurity-hacker em {time.strftime('%Y-%m-%d')} a partir da entrevista com o dono"
         f"{' e do rascunho da skill do Cloudflare' if rascunho else ''}. Um rascunho até o dono ler e corrigir. -->", ""]

    # System
    s.append("## System")
    s.append(respostas.get("descricao") or secoes.get("System") or "(descrever o sistema)")
    for fato in respostas.get("fatos_de_implantacao", []):
        texto = fato["fato"] if isinstance(fato, dict) else str(fato)
        s.append(f"Deployment fact: {texto}{assumido(fato) if isinstance(fato, dict) else ''}")
    if respostas.get("nao_vai_ao_ar"):
        s.append("Does not ship: " + ", ".join(f"`{x}`" for x in respostas["nao_vai_ao_ar"]))
    if respostas.get("descricao") and secoes.get("System"):
        s.append("")
        s.append("<!-- Do rascunho técnico: -->")
        s.append(secoes["System"])
    s.append("")

    # Principals e Assets: ids do rascunho continuam valendo (as Surfaces apontam para eles)
    s.append("## Principals")
    s += juntar_com_ids(entradas(secoes.get("Principals"), "P"), respostas.get("quem_usa", []), "P",
                        lambda i, p: f"- {i} {p['nome']}: {p.get('quem', '')}. Controls: {p.get('controla', '-')}. "
                                     f"Trusted for: {p.get('confiavel_para', 'nothing')}.{assumido(p)}") \
        or ["- P1 (a definir)"]
    s.append("")
    s.append("## Assets")
    s += juntar_com_ids(entradas(secoes.get("Assets"), "A"), respostas.get("o_que_proteger", []), "A",
                        lambda i, a: f"- {i} {a['bem']}: {a.get('perda', '')}.{assumido(a)}") or ["- A1 (a definir)"]
    s.append("")

    # Wanted: o dono primeiro, na ordem de preocupação dele
    s.append("## Wanted")
    numero = 0
    for numero, d in enumerate(respostas.get("desastres", []), 1):
        onde = ", ".join(d.get("superficies", []))
        if not onde:
            avisos.append(f"W{numero} ('{d['o_que']}') não aponta para nenhuma superfície (S1, S2...)")
        s.append(f"- W{numero} {d['o_que']}. Where: {onde or '(a definir)'}. Why: {d.get('por_que', '-')}."
                 f"{assumido(d)}")
    for i, (_, texto) in enumerate(entradas(secoes.get("Wanted"), "W"), numero + 1):
        texto = renumerar(texto, "W", i)
        s.append(texto if "(assumed)" in texto or not respostas.get("desastres") else texto + " (assumed)")
    if s[-1] == "## Wanted":
        s.append("- W1 (perguntar ao dono o que seria um desastre)")
        avisos.append("Wanted vazio: a entrevista não registrou nenhum desastre")
    s.append("")

    # Not wanted: só o que o dono ou um documento disse
    s.append("## Not wanted")
    numero = 0
    for numero, n in enumerate(respostas.get("nao_reportar", []), 1):
        s.append(f"- N{numero} {n['o_que']}.\n  Reason: {n.get('motivo', '-')}. Source: {n.get('fonte', 'owner')}.")
    for i, (_, texto) in enumerate(entradas(secoes.get("Not wanted"), "N"), numero + 1):
        s.append(renumerar(texto, "N", i))
    s.append("")

    # Validation
    s.append("## Validation")
    numero = 0
    for numero, v in enumerate(respostas.get("prova_exigida", []), 1):
        s.append(f"- V{numero} {v}")
    for i, (_, texto) in enumerate(entradas(secoes.get("Validation"), "V"), numero + 1):
        s.append(renumerar(texto, "V", i))
    if s[-1] == "## Validation":
        s.append("- V1 A finding names the request, the principal that sends it, and the path to the operation. (assumed)")
    s.append("")

    # Surfaces e Global invariants: só do rascunho técnico
    s.append("## Surfaces")
    if secoes.get("Surfaces"):
        s.append(secoes["Surfaces"])
    else:
        s.append("<!-- Sem rascunho técnico: rode o modo \"Threat model draft\" da skill do Cloudflare e gere de novo "
                 "com --rascunho. Sem Surfaces, a revisão de mudanças não sabe qual parte cada arquivo toca. -->")
        avisos.append("sem Surfaces: falta o rascunho técnico do Cloudflare (--rascunho)")
    s.append("")
    if secoes.get("Global invariants"):
        s += ["## Global invariants", secoes["Global invariants"], ""]
    texto = "\n".join(s).rstrip() + "\n"
    if texto.count("\n") > LIMITE_DE_LINHAS:
        avisos.append(f"o arquivo tem {texto.count(chr(10))} linhas; o Cloudflare pede no máximo {LIMITE_DE_LINHAS}")
    return texto, avisos


def arquivos_do_projeto(projeto):
    try:
        saida = subprocess.run(["git", "-C", str(projeto), "ls-files"], capture_output=True, text=True, timeout=60)
        nomes = saida.stdout.splitlines() if saida.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        nomes = []
    if not nomes:
        nomes = [str(p.relative_to(projeto)) for p in projeto.rglob("*") if p.is_file()
                 and not any(x in p.parts for x in ("node_modules", ".git", ".next", "dist", "build", "vendor"))]
    return [projeto / n for n in nomes[:20000]]


def temas_do_projeto(projeto, plataformas):
    pedidos = {APELIDOS.get(p.lower().strip(), p) for p in plataformas}
    escolhidos = {t for t in DETECTAR if any(p.lower() in t.lower() for p in pedidos)}
    pendentes = {t: re.compile(r, re.I) for t, r in DETECTAR.items() if t not in escolhidos}
    for arquivo in arquivos_do_projeto(projeto):
        if not pendentes:
            break
        if arquivo.suffix.lower() not in EXTENSOES_DE_CODIGO and arquivo.name not in ("package.json", "Gemfile"):
            continue
        try:
            if arquivo.stat().st_size > 1_000_000:
                continue
            conteudo = arquivo.read_text(errors="ignore")
        except OSError:
            continue
        for tema, padrao in list(pendentes.items()):
            if padrao.search(conteudo) or padrao.search(arquivo.name):
                escolhidos.add(tema)
                del pendentes[tema]
    return [t for t in DETECTAR if t in escolhidos]


def montar_contexto(temas, nome):
    texto = CONTEXTO_BRASIL.read_text()
    blocos = re.split(r"\n(?=## )", texto)
    escolhidos = [b.strip() for b in blocos if b.startswith("## ") and b.splitlines()[0][3:].strip() in temas]
    return (f"# Security context: {nome}\n\n<!-- Gerado por cybersecurity-hacker a partir de "
            f"assets/contexto-brasil-para-cloudflare.md, só com as plataformas que este projeto usa. -->\n\n"
            + "\n\n".join(escolhidos) + "\n")


def gravar_sem_sobrescrever(destino, texto, nome_da_proposta):
    if destino.exists():
        if destino.read_text() == texto:
            return destino, "igual ao que já existe"
        proposta = destino.with_name(nome_da_proposta)
        proposta.write_text(texto)
        return proposta, f"{destino.name} já existe (é do dono): gravei a proposta ao lado para comparar"
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(texto)
    return destino, "criado"


def conferir_caminhos(projeto, mapa):
    """Usa o planejador do Cloudflare (não roda nenhum agente) para apontar paths: que não batem com nenhum arquivo.
    Devolve None quando a skill do Cloudflare ou o Node.js não estão disponíveis."""
    localizar = subprocess.run([sys.executable, str(SKILL / "scripts" / "parceiro-cloudflare.py"), "localizar",
                                "--json", "--projeto", str(projeto)], capture_output=True, text=True)
    try:
        estado = json.loads(localizar.stdout)
    except ValueError:
        return None
    if not estado.get("pode_usar"):
        return None
    planejador = Path(estado["principal"]["pasta"]) / "unit-review" / "plan-units.cjs"
    with tempfile.TemporaryDirectory(prefix="plano-") as pasta:
        subprocess.run(["node", str(planejador), "--repo", str(projeto), "--out", pasta, "--threat-model", str(mapa)],
                       capture_output=True, text=True, timeout=300)
        try:
            plano = json.loads((Path(pasta) / "plan.json").read_text())
        except (OSError, ValueError):
            return None
    return (plano.get("threat_model") or {}).get("unmatched_paths") or []


def main():
    parser = argparse.ArgumentParser(description="Respostas do dono → THREAT-MODEL.md + .security-audit/context.md")
    parser.add_argument("--respostas", required=True)
    parser.add_argument("--projeto", required=True)
    parser.add_argument("--rascunho", help="THREAT-MODEL.md escrito pelo modo 'Threat model draft' do Cloudflare")
    args = parser.parse_args()
    projeto = Path(args.projeto).expanduser().resolve()
    try:
        respostas = json.loads(Path(args.respostas).read_text())
        assert isinstance(respostas, dict)
    except (OSError, ValueError, AssertionError) as erro:
        print(f"❌ Não consegui ler as respostas do dono: {erro}", file=sys.stderr)
        return 2
    if not projeto.is_dir():
        print(f"❌ Pasta do projeto não existe: {projeto}", file=sys.stderr)
        return 2
    rascunho = Path(args.rascunho).read_text() if args.rascunho else None

    mapa, avisos = montar_mapa(respostas, rascunho)
    destino_mapa, situacao_mapa = gravar_sem_sobrescrever(projeto / "THREAT-MODEL.md", mapa, "THREAT-MODEL.proposta.md")
    temas = temas_do_projeto(projeto, respostas.get("plataformas", []))
    destino_contexto, situacao_contexto = (None, "nenhuma plataforma brasileira encontrada")
    if temas:
        destino_contexto, situacao_contexto = gravar_sem_sobrescrever(
            projeto / ".security-audit" / "context.md", montar_contexto(temas, respostas.get("sistema") or projeto.name),
            "context.proposta.md")

    print(f"Mapa de ameaças: {destino_mapa} ({situacao_mapa})")
    print(f"Contexto Brasil: {destino_contexto or '-'} ({situacao_contexto})"
          + (f" — temas: {', '.join(temas)}" if temas else ""))
    supostos = [l.strip() for l in mapa.splitlines() if "(assumed)" in l]
    if supostos:
        print(f"\nO dono ainda não confirmou {len(supostos)} afirmação(ões) (marcadas \"(assumed)\"):")
        for linha in supostos:
            print(f"  {linha[:160]}")
    for aviso in avisos:
        print(f"⚠️  {aviso}")
    sem_arquivo = conferir_caminhos(projeto, destino_mapa)
    if sem_arquivo is None:
        print("ℹ️  Não conferi os caminhos (paths:) com o planejador do Cloudflare: skill dele ou Node.js indisponível.")
    for caminho in sem_arquivo or []:
        texto = f"{caminho.get('surface')}: {caminho.get('glob')}" if isinstance(caminho, dict) else caminho
        print(f"⚠️  paths: que não bate com nenhum arquivo do projeto: {texto}")
    print("\nO arquivo é um rascunho até o dono ler. Pergunte quais avisos de segurança ele já fechou como "
          "'não vou agir': viram entradas de Not wanted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

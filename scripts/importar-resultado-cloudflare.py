#!/usr/bin/env python3
"""
Ponte: traz o resultado da skill de auditoria do Cloudflare (security-audit) para o nosso achados.json.

A skill do Cloudflare nunca é editada. Este programa só LÊ a pasta de resultado dela ($OUT), nos formatos
que ela documenta:
    1. final.json + report/findings.json  (revisão por pedaços, "unit review")       ← o principal
    2. report/findings.json sozinho        (revisão por pedaços sem o relatório final)
    3. findings.json em lista              (auditoria em seis fases, report-schema.json)

Tradução dos vereditos da segunda conferência deles para os nossos:
    confirmed → confirmado          primitive → peca_de_ataque     refuted → refutado
    not-security → nao_e_seguranca  unclear → incerto              (sem conferência) → sem_conferencia
    seis fases: confirmed → confirmado, needs_validation → VALIDAÇÃO HUMANA, rejected → refutado

O que o Cloudflare deixa em aberto ("fatos para os donos", condições abertas) vira VALIDAÇÃO HUMANA.
As etapas que não rodaram e as lacunas viram "O que NÃO foi revisado": nunca contam como "sem problemas".
Quando o achado é de preço, cupom, login, webhook, página de obrigado ou IDOR, sai uma sugestão de teste
do MODO C (a prova com o sistema rodando, que o Cloudflare não faz).

Se o formato deles mudar, a ponte não quebra a auditoria: copia o relatório deles como está
(relatorio-cloudflare-original.md), registra o aviso em "O que NÃO foi revisado" e sai com código 3.

Rodar de novo é seguro: os achados de origem Cloudflare da rodada anterior são trocados pelos novos.

Uso:
    python3 importar-resultado-cloudflare.py --cloudflare <pasta $OUT do Cloudflare> --pasta <pasta da nossa auditoria>
Saída: <pasta>/achados.json (cria ou completa) e <pasta>/relatorio-cloudflare-original.md
Código de saída: 0 importado; 3 importado com lacunas ou formato não reconhecido; 2 argumentos errados.
"""

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum_achados import ORDEM, _arquivo_e_linha, identificador, mesmo_defeito, normalizar_severidade  # noqa: E402

ORIGEM = "Cloudflare security-audit"
VEREDITO = {"confirmed": "confirmado", "primitive": "peca_de_ataque", "refuted": "refutado",
            "not-security": "nao_e_seguranca", "unclear": "incerto"}

# categoria do Cloudflare → manual nosso (a primeira palavra que bater vale)
MANUAL_POR_PALAVRA = [
    (r"webhook|signature|replay", "webhooks.md"),
    (r"price|coupon|payment|checkout|refund|discount|billing", "pagamentos.md"),
    (r"tenant|isolation", "multi-tenancy.md"),
    (r"idor|authoriz|access-control|ownership|privilege|rbac|other user|another user", "iam-authz.md"),
    (r"secret|credential|token-leak|hardcoded", "secrets.md"),
    (r"dependency|supply-chain|package", "dependencias.md"),
    (r"upload|file-type|image|media|zip", "midia.md"),
    (r"storage|bucket|presign", "storage-objetos.md"),
    (r"rate-limit|brute|lockout|resource-exhaustion|dos", "api-gateway.md"),
    (r"prompt|llm|model|agent|mcp", "ml-ai-infra.md"),
    (r"queue|job|worker", "filas-jobs.md"),
    (r"\blogging\b|\blog-injection\b|audit-log", "logs.md"),
    (r"\bpii\b|personal-data|privacy|lgpd|gdpr", "lgpd.md"),
    (r"container|docker|kubernetes", "containers.md"),
    (r"terraform|iac|cloud", "iac.md"),
]

# palavras do achado → teste do MODO C que prova com o sistema rodando
TESTE_POR_PALAVRA = [
    (r"\bprice_id\b|product swap|troca de produto|wrong product|unrelated price", "troca_de_produto"),
    (r"\bprice|\bamount\b|\btotal\b|\bpre[cç]o|\bquantity\b|\bquantidade\b", "preco"),
    (r"single-use|uso [úu]nico|\breus", "cupom_reuso"),
    (r"\brace\b|\braced\b|race condition|corrida|concurrent|simult", "cupom_corrida"),
    (r"\bstack|empilh|repeated|repetid|reaplic", "cupom_repetido"),
    (r"invented|inventad|any code|qualquer cupom|fake coupon|cupom falso", "cupom_falso"),
    (r"\bwebhook|\bpostback", "webhook_falso"),
    (r"\breplay|dedup|idempot|same event|mesmo evento|reenvi", "webhook_repetido"),
    (r"thank-you|thank you|\bobrigado\b|success page|order confirmation", "pagina_de_obrigado"),
    (r"\bidor\b|other users?'? (orders?|data)|another user|outro (cliente|usu[aá]rio)|\bownership\b|owner check",
     "idor"),
    (r"rate.?limit|brute|lockout|login attempt|attempt limit|tentativas", "limite_de_tentativas"),
    (r"\bsql\b|\bxss\b|injection|inje[cç][aã]o", "injecao"),
]


def manual_para(texto):
    for padrao, manual in MANUAL_POR_PALAVRA:
        if re.search(padrao, texto, re.I):
            return manual
    return "codigo-owasp.md"


def testes_sugeridos(texto):
    vistos = []
    for padrao, teste in TESTE_POR_PALAVRA:
        if re.search(padrao, texto, re.I) and teste not in vistos:
            vistos.append(teste)
    cupom = re.search(r"\bcoupon|\bcupo(m|ns)\b|\bdiscount|\bdesconto", texto, re.I)
    if cupom and not any(t.startswith("cupom_") for t in vistos):
        vistos.append("cupom_falso")  # cupom sem detalhe: começa pelo teste mais simples
    elif not cupom:
        vistos = [t for t in vistos if not t.startswith("cupom_")]  # "race" ou "repetido" fora de cupom
    return vistos


def ler_json(arquivo):
    try:
        return json.loads(Path(arquivo).read_text()), None
    except (OSError, ValueError) as erro:
        return None, f"{arquivo}: {erro}"


def severidade_de(valor):
    severidade, reconhecida = normalizar_severidade(valor)
    return severidade if reconhecida else "VALIDAÇÃO HUMANA"


# ----------------------------------------------------------------- revisão por pedaços (unit review)

def achado_da_revisao(registro, completo):
    """registro: item de final.json; completo: o mesmo id em report/findings.json (pode faltar)."""
    f = dict(completo or {})
    f.update({k: v for k, v in registro.items() if v not in (None, "", [])})
    conferencia = f.get("check") or {}
    veredito = conferencia.get("verdict") or f.get("verdict")
    severidade = severidade_de(conferencia.get("severity") or f.get("severity"))
    categoria = f.get("category", "")
    encontrado = " ".join(x for x in (f.get("missing_control"), f"Caminho: {f['path']}" if f.get("path") else "") if x)
    if f.get("holds_if"):
        encontrado += f" Só vale se: {f['holds_if']}"
    achado = {
        "severidade": severidade,
        "tipo": "vulnerabilidade",
        "dominio": f"Código ({categoria})" if categoria else "Código",
        "titulo": f.get("title") or f"Achado {f.get('id')}",
        "onde": f"{f.get('file')}:{f.get('line')}" if f.get("line") else (f.get("file") or "-"),
        "encontrado": encontrado or f.get("reason") or "-",
        "atacante": f.get("attacker", ""),
        "impacto": f.get("impact") or f.get("would_give") or "-",
        "fix": f.get("fix") or "-",
        "confianca": {"high": "alta", "medium": "média", "low": "baixa"}.get(f.get("confidence"), f.get("confidence")),
        "referencia": manual_para(" ".join(str(f.get(k, "")) for k in ("category", "title", "cwe"))),
        "agentes": [ORIGEM],
        "origem": "cloudflare",
        "id_cloudflare": f.get("id"),
        "conferencia": VEREDITO.get(veredito, "sem_conferencia"),
    }
    motivo = conferencia.get("reason") or f.get("reason") or ""
    if veredito == "primitive":
        precisa = conferencia.get("would_need") or f.get("would_need")
        motivo = f"{motivo} Precisa de: {precisa}" if precisa else motivo
    if motivo:
        achado["conferencia_motivo"] = motivo.strip()
    if f.get("location_check", {}).get("status") == "bad" or f.get("location") == "bad":
        achado["nota_de_severidade"] = "o Cloudflare não achou a linha citada no código; confira o local antes de agir"
    return achado


def fato_para_os_donos(item, origem_texto):
    afirmacao = item.get("claim") or item.get("question") or item.get("title") or "condição em aberto"
    decide = item.get("decides") or item.get("fact") or ""
    onde_ver = item.get("look") or ""
    return {
        "severidade": "VALIDAÇÃO HUMANA",
        "tipo": "vulnerabilidade",
        "dominio": "Código (depende de um fato fora do código)",
        "titulo": afirmacao,
        "onde": f"{item.get('file')}:{item.get('line')}" if item.get("line") else (item.get("file") or "-"),
        "encontrado": " ".join(x for x in (f"Decide: {decide}." if decide else "",
                                           f"Onde conferir: {onde_ver}." if onde_ver else "") if x) or "-",
        "impacto": "Se o fato for verdadeiro, a falha existe.",
        "fix": "Conferir o fato com quem cuida da configuração ou provar com o MODO C.",
        "referencia": manual_para(afirmacao),
        "agentes": [ORIGEM],
        "origem": "cloudflare",
        "id_cloudflare": item.get("id") or origem_texto,
    }


def importar_revisao(pasta_cf, final):
    """Devolve (achados, nao_revisados, notas)."""
    completos, nao_revisados, notas = {}, [], []
    fontes = []
    if final:
        fontes = [final.get("sources", {}).get("unit")] + list(final.get("sources", {}).get("passes") or [])
    fontes = [f for f in fontes if f] or ["report/findings.json"]
    abertos_brutos = []
    for relativo in fontes:
        dados, erro = ler_json(pasta_cf / relativo)
        if erro:
            nao_revisados.append(f"Cloudflare: não consegui ler {relativo} ({erro})")
            continue
        for f in dados.get("findings", []) if isinstance(dados, dict) else []:
            if isinstance(f, dict) and f.get("id"):
                completos[f["id"]] = f
        if isinstance(dados, dict):
            abertos_brutos += dados.get("open", []) or []
    achados = []
    if final:
        registros = [(r, None) for r in final.get("findings", [])]
        registros += [(dict(r, verdict="primitive"), None) for r in final.get("primitives", [])]
        registros += [(r, None) for r in final.get("refuted", [])]
        for registro, _ in registros:
            achados.append(achado_da_revisao(registro, completos.get(registro.get("id"))))
        abertos = final.get("open") or abertos_brutos
        for lacuna in final.get("gaps", []) or []:
            nao_revisados.append(f"Cloudflare: {lacuna}")
        for etapa in (final.get("steps") or {}).get("not_run", []) or []:
            nao_revisados.append(f"Cloudflare: etapa que não rodou — {etapa}")
        unidades = (final.get("steps") or {}).get("unit") or {}
        if unidades.get("failed"):
            nao_revisados.append(f"Cloudflare: {unidades['failed']} pedaço(s) do código sem resposta válida do revisor")
        notas.append(f"Cloudflare: modelo dos revisores = {final.get('model') or 'não registrado'}; "
                     f"versão da skill deles = {final.get('skill_version') or '?'}")
    else:
        for f in completos.values():
            achados.append(achado_da_revisao(f, None))
        abertos = abertos_brutos
        nao_revisados.append("Cloudflare: sem final.json (o relatório final deles não foi gerado); "
                             "as etapas que não rodaram não estão listadas")
    por_id = {a.get("id_cloudflare"): a for a in achados}
    for item in abertos:
        if not isinstance(item, dict):
            continue
        dono = por_id.get(item.get("finding"))
        fato = item.get("decides") or item.get("claim")
        if dono is not None and fato:
            # condição de um achado já listado: fica junto dele, não vira item solto
            dono.setdefault("fatos_para_conferir", []).append(fato)
        else:
            achados.append(fato_para_os_donos(item, "condição aberta"))
    return achados, nao_revisados, notas


# ----------------------------------------------------------------- auditoria em seis fases

def importar_seis_fases(lista):
    achados = []
    for f in lista:
        if not isinstance(f, dict):
            continue
        veredito = f.get("verdict")
        if veredito == "confirmed":
            severidade = severidade_de((f.get("severity") or {}).get("overall_severity"))
            conferencia = "confirmado"
        elif veredito == "rejected":
            severidade = "BAIXO"
            conferencia = "refutado"
        else:
            severidade = "VALIDAÇÃO HUMANA"
            conferencia = None
        local = next(iter(f.get("trace") or f.get("evidence") or []), {})
        encontrado = f.get("root_cause") or f.get("claimed_root_cause") or f.get("description") or "-"
        if f.get("blockers"):
            encontrado += " Falta provar: " + "; ".join(f["blockers"])
        plano = f.get("validation_plan") or {}
        achado = {
            "severidade": severidade,
            "tipo": "vulnerabilidade",
            "dominio": "Código",
            "titulo": f.get("title") or f.get("fingerprint"),
            "onde": f"{local.get('file')}:{local.get('line')}" if local else "-",
            "encontrado": encontrado,
            "atacante": (f.get("execution") or {}).get("attacker_perspective", ""),
            "impacto": f.get("description") or "-",
            "fix": (f.get("remediation") or {}).get("strategy") or plano.get("local") or "-",
            "confianca": {"high": "alta", "medium": "média", "low": "baixa"}.get((f.get("confidence") or {}).get("score")),
            "referencia": manual_para(" ".join(str(f.get(k, "")) for k in ("title", "description"))),
            "agentes": [ORIGEM],
            "origem": "cloudflare",
            "id_cloudflare": f.get("fingerprint"),
        }
        if conferencia:
            achado["conferencia"] = conferencia
        if f.get("reason"):
            achado["conferencia_motivo"] = f["reason"]
        achados.append(achado)
    return achados


# ----------------------------------------------------------------- principal

def ler_resultado(pasta_cf):
    """Devolve (formato, achados, nao_revisados, notas)."""
    final, erro_final = ler_json(pasta_cf / "final.json") if (pasta_cf / "final.json").exists() else (None, None)
    if isinstance(final, dict) and isinstance(final.get("findings"), list):
        return ("revisão por pedaços (final.json)",) + importar_revisao(pasta_cf, final)
    revisao, _ = ler_json(pasta_cf / "report" / "findings.json") if (pasta_cf / "report" / "findings.json").exists() \
        else (None, None)
    if isinstance(revisao, dict) and isinstance(revisao.get("findings"), list):
        return ("revisão por pedaços (report/findings.json)",) + importar_revisao(pasta_cf, None)
    seis, _ = ler_json(pasta_cf / "findings.json") if (pasta_cf / "findings.json").exists() else (None, None)
    if isinstance(seis, list):
        return "auditoria em seis fases (findings.json)", importar_seis_fases(seis), [], []
    motivo = erro_final or "nenhum final.json, report/findings.json ou findings.json num formato conhecido"
    return None, [], [f"Cloudflare: resultado em formato não reconhecido ({motivo}); "
                      "o relatório deles foi anexado como está em relatorio-cloudflare-original.md"], []


def anexar_relatorio_original(pasta_cf, pasta):
    for nome in ("FINAL-REPORT.md", "report/report.md", "report.md"):
        if (pasta_cf / nome).exists():
            shutil.copyfile(pasta_cf / nome, pasta / "relatorio-cloudflare-original.md")
            return nome
    return None


def sugestoes_para_o_modo_c(achados):
    sugestoes = []
    for a in achados:
        if a.get("conferencia") in ("refutado", "nao_e_seguranca"):
            continue
        texto = " ".join(str(a.get(k, "")) for k in ("titulo", "dominio"))  # o caminho cita rotas de tudo: só ruído
        for teste in testes_sugeridos(texto):
            sugestoes.append({"teste": teste, "id": a.get("id_cloudflare"), "titulo": a["titulo"], "onde": a.get("onde")})
    return sugestoes


def trechos(onde):
    """Todos os trechos citados num "onde": "servidor.py:25, 90-91; app.ts:3" → [("servidor.py", 25, 25),
    ("servidor.py", 90, 91), ("app.ts", 3, 3)]. O texto entre parênteses é explicação e não conta."""
    achados = []
    for parte in re.split(r";", str(onde or "")):
        m = re.search(r"([\w./@\-]+\.[A-Za-z0-9]+):", parte)
        if not m:
            continue
        resto = re.sub(r"\(.*?(\)|$)", "", parte[m.end():])
        for inicio, fim in re.findall(r"(\d+)(?:\s*[-–]\s*(\d+))?", resto):
            achados.append((m.group(1), int(inicio), int(fim or inicio)))
    return achados


def manuais(texto):
    return set(re.findall(r"[\w\-]+\.md", str(texto or "")))


def mesmo_local_e_manual(nosso, novo):
    """O mesmo defeito, mesmo com títulos em línguas diferentes (nossos auditores escrevem em português, o
    Cloudflare em inglês): a linha do Cloudflare cai dentro de um trecho curto que o nosso achado cita (com folga
    de 3 linhas), e o trecho é bem curto ou os dois apontam o mesmo manual. Só vale para achado nosso de
    vulnerabilidade: um achado de LGPD ou de boa prática costuma citar trechos longos e não é o mesmo defeito."""
    if nosso.get("tipo") not in (None, "", "vulnerabilidade"):
        return False
    alvo = trechos(novo.get("onde"))
    if not alvo:
        return False
    arquivo, linha, _ = alvo[0]
    manual_nosso = manuais(nosso.get("referencia")) or {manual_para(f"{nosso.get('dominio', '')} {nosso.get('titulo', '')}")}
    for arquivo_nosso, inicio, fim in trechos(nosso.get("onde")):
        if arquivo_nosso != arquivo or fim - inicio > 20 or not (inicio - 3 <= linha <= fim + 3):
            continue
        if fim - inicio <= 6 or manual_nosso & manuais(novo.get("referencia")):
            return True
    return False


def desfazer_importacao_anterior(achados, lista_de_textos):
    """Tira o que veio do Cloudflare numa rodada anterior, devolvendo os nossos achados como eram."""
    limpos = []
    for a in achados:
        if a.get("origem") == "cloudflare":
            continue
        vinculo = a.pop("vinculo_cloudflare", None)
        if vinculo:
            a.pop("fatos_para_conferir", None)
            a["severidade"] = vinculo.get("severidade_antes", a["severidade"])
            a["agentes"] = [x for x in a.get("agentes", []) if x != ORIGEM]
            a["tambem_relatado_como"] = [x for x in a.get("tambem_relatado_como", []) if not x.startswith("Cloudflare:")]
            if not a["tambem_relatado_como"]:
                a.pop("tambem_relatado_como")
        limpos.append(a)
    return limpos, [x for x in lista_de_textos if not str(x).startswith("Cloudflare:")]


def juntar_com_os_nossos(proprios, novos):
    """Um achado do Cloudflare igual a um nosso vira um só: fica o nosso (em português), com o Cloudflare como
    segunda fonte e a maior gravidade. Um achado que o Cloudflare descartou não rebaixa o nosso."""
    juntos = 0
    for novo in novos:
        igual = next((p for p in proprios if p.get("origem") != "cloudflare"
                      and (mesmo_defeito(p, novo) or mesmo_local_e_manual(p, novo))), None)
        if igual is None:
            proprios.append(novo)
            continue
        juntos += 1
        igual["vinculo_cloudflare"] = {"id": novo.get("id_cloudflare"), "titulo": novo["titulo"],
                                       "conferencia": novo.get("conferencia"), "severidade_antes": igual["severidade"]}
        igual["agentes"] = sorted(set(igual.get("agentes", [])) | {ORIGEM})
        if novo.get("fatos_para_conferir"):
            igual["fatos_para_conferir"] = list(dict.fromkeys(igual.get("fatos_para_conferir", [])
                                                              + novo["fatos_para_conferir"]))
        igual.setdefault("tambem_relatado_como", []).append(
            f"Cloudflare: {novo['titulo']} ({novo.get('onde')}, segunda conferência deles: {novo.get('conferencia') or '-'})")
        if novo.get("conferencia") not in ("refutado", "nao_e_seguranca", "peca_de_ataque") \
                and ORDEM.index(novo["severidade"]) < ORDEM.index(igual["severidade"]):
            igual["severidade"] = novo["severidade"]
    return proprios, juntos


def main():
    parser = argparse.ArgumentParser(description="Traz o resultado da skill do Cloudflare para o achados.json")
    parser.add_argument("--cloudflare", required=True, help="pasta $OUT da auditoria do Cloudflare")
    parser.add_argument("--pasta", required=True, help="pasta da nossa auditoria (onde fica achados.json)")
    args = parser.parse_args()
    pasta_cf, pasta = Path(args.cloudflare).expanduser().resolve(), Path(args.pasta).expanduser().resolve()
    if not pasta_cf.is_dir():
        print(f"❌ Pasta do Cloudflare não existe: {pasta_cf}", file=sys.stderr)
        return 2
    pasta.mkdir(parents=True, exist_ok=True)

    formato, novos, nao_revisados, notas = ler_resultado(pasta_cf)
    anexado = anexar_relatorio_original(pasta_cf, pasta)

    destino = pasta / "achados.json"
    dados = json.loads(destino.read_text()) if destino.exists() else {
        "projeto": pasta.parent.name, "escopo": "-", "modos": [], "achados": [], "ok": [], "nao_aplicavel": [],
        "nao_revisados": [], "notas": []}
    # rodar de novo troca o que veio do Cloudflare na rodada anterior
    dados["achados"], dados["nao_revisados"] = desfazer_importacao_anterior(dados.get("achados", []),
                                                                            dados.get("nao_revisados", []))
    dados["notas"] = [x for x in dados.get("notas", []) if not str(x).startswith("Cloudflare:")]

    # um achado nosso e um do Cloudflare sobre a mesma falha viram um só, com os dois como fonte
    proprios = len(dados["achados"])
    dados["achados"], juntos = juntar_com_os_nossos(dados["achados"], novos)
    for achado in dados["achados"]:
        achado.setdefault("id", identificador(achado))
    dados["nao_revisados"] += nao_revisados
    dados["notas"] += notas
    if "B" not in dados.get("modos", []):
        dados.setdefault("modos", []).append("B")
    dados["cloudflare"] = {"pasta": str(pasta_cf), "formato": formato or "não reconhecido",
                           "relatorio_original": anexado}
    dados["sugestoes_modo_c"] = sugestoes_para_o_modo_c(novos)
    destino.write_text(json.dumps(dados, ensure_ascii=False, indent=2))

    contagem = {}
    for a in novos:
        contagem[a.get("conferencia", "validação humana")] = contagem.get(a.get("conferencia", "validação humana"), 0) + 1
    print(f"Formato do Cloudflare: {formato or 'NÃO RECONHECIDO'}")
    print(f"Importados: {len(novos)} ({', '.join(f'{k}: {v}' for k, v in sorted(contagem.items())) or 'nenhum'}); "
          f"achados nossos já existentes: {proprios}; iguais a um nosso: {juntos}; total: {len(dados['achados'])}")
    for linha in nao_revisados:
        print(f"⚠️  {linha}")
    if dados["sugestoes_modo_c"]:
        print("Sugestões para provar com o MODO C: " +
              ", ".join(sorted({s['teste'] for s in dados['sugestoes_modo_c']})))
    if anexado:
        print(f"Relatório original deles anexado: {pasta / 'relatorio-cloudflare-original.md'}")
    print(f"\nPróximo: python3 {Path(__file__).resolve().parent / 'gerar-plano-implementacao.py'} {destino} --saida {pasta}")
    return 3 if (formato is None or nao_revisados) else 0


if __name__ == "__main__":
    sys.exit(main())

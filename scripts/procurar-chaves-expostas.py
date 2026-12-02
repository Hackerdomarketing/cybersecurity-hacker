#!/usr/bin/env python3
"""
Procura chaves de API e segredos expostos — em 3 lugares:

  1. Pasta do projeto (código, .env, configs)            --pasta  <caminho>
  2. Histórico do git (chave apagada que ficou no passado) --pasta  <caminho>  (automático se for repo git)
  3. Site publicado (o que QUALQUER visitante baixa:       --site   <https://...>
     HTML, arquivos .js e mapas .map)

Só LÊ. Não envia nada para fora além de baixar as páginas públicas do --site.
Seguro para rodar contra produção (faz o mesmo que um navegador faz ao abrir o site).
Nunca imprime a chave inteira: sempre mascarada (sk_live_****abcd).

Uso:
    python3 procurar-chaves-expostas.py --pasta ~/projetos/meu-app
    python3 procurar-chaves-expostas.py --site https://meusite.com.br
    python3 procurar-chaves-expostas.py --pasta . --site https://meusite.com.br --saida relatorio-chaves.md
Saída: código 1 se achou algo CRÍTICO, 0 se não.
"""

import argparse
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

# (nome, regex, severidade, observação)
PADROES = [
    ("Anthropic", r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{40,}", "CRÍTICO", ""),
    ("OpenAI", r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{40,}", "CRÍTICO", ""),
    ("Stripe secreta", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}", "CRÍTICO", ""),
    ("Stripe de teste", r"sk_test_[A-Za-z0-9]{20,}", "MÉDIO", "chave de teste: não cobra, mas não deveria estar exposta"),
    ("Stripe pública", r"pk_live_[A-Za-z0-9]{20,}", "INFO", "chave pública: feita para ficar no site, não é vazamento"),
    ("AWS Access Key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "CRÍTICO", ""),
    ("Google API", r"\bAIza[0-9A-Za-z_\-]{35}\b", "ALTO", "conferir restrição por domínio/API no Google Cloud"),
    ("GitHub", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{60,}", "CRÍTICO", ""),
    ("Slack", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", "CRÍTICO", ""),
    ("Slack webhook", r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+", "ALTO", ""),
    ("SendGrid", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "CRÍTICO", ""),
    ("Twilio", r"\bSK[0-9a-fA-F]{32}\b", "ALTO", ""),
    ("Mercado Pago", r"\bAPP_USR-\d{10,}-\d{6}-[0-9a-f]{32}-\d{6,}\b", "CRÍTICO", "access token de produção"),
    ("Mercado Pago teste", r"\bTEST-\d{10,}-\d{6}-[0-9a-f]{32}-\d{6,}\b", "MÉDIO", ""),
    ("Chave privada", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "CRÍTICO", ""),
    ("URL de banco com senha", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:'\"/]+:[^\s@'\"]{3,}@[^\s'\"]+", "CRÍTICO", ""),
    ("Supabase secreta (novo formato)", r"\bsb_secret_[A-Za-z0-9_\-]{20,}", "CRÍTICO", "acesso total ao banco"),
    ("Supabase publicável (novo formato)", r"\bsb_publishable_[A-Za-z0-9_\-]{20,}", "INFO", "pública por design; segura só com RLS ativo"),
    ("Resend", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b", "CRÍTICO", ""),
    ("Hugging Face", r"\bhf_[A-Za-z0-9]{34,}\b", "ALTO", ""),
    ("Genérico (nome sugestivo)", r"(?i)\b(?:api[_-]?key|secret|senha|password|token|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]([^'\"\s]{16,})['\"]",
     "ALTO", "conferir manualmente; pode ser exemplo"),
]
PADROES_COMPILADOS = [(n, re.compile(r), s, o) for n, r, s, o in PADROES]
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")

PASTAS_IGNORADAS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".next/cache", "vendor", ".turbo", ".cache"}
EXTENSOES_BINARIAS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".mp4", ".mov",
                      ".mp3", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".lock", ".sqlite", ".db", ".pyc"}
NOMES_DE_EXEMPLO = re.compile(r"(?i)(example|exemplo|sample|dummy|fake|placeholder|xxxx|your[_-]?key|sua[_-]?chave|<.*>|\*\*\*\*)")


def mascarar(valor):
    valor = valor.strip()
    if len(valor) <= 12:
        return valor[:3] + "****"
    return valor[:8] + "****" + valor[-4:]


def papel_do_jwt(token):
    """Supabase: anon é pública; service_role é CRÍTICA."""
    import base64, json
    try:
        meio = token.split(".")[1]
        dados = json.loads(base64.urlsafe_b64decode(meio + "=" * (-len(meio) % 4)))
        return str(dados.get("role", "")), str(dados.get("iss", ""))
    except Exception:
        return "", ""


def examinar_texto(texto, origem, achados, publico=False):
    for nome, regex, severidade, obs in PADROES_COMPILADOS:
        for m in regex.finditer(texto):
            valor = m.group(1) if m.groups() and m.group(1) else m.group(0)
            if NOMES_DE_EXEMPLO.search(valor):
                continue
            linha = texto.count("\n", 0, m.start()) + 1
            sev = severidade
            if publico and sev == "ALTO" and nome != "Google API":
                sev = "CRÍTICO"  # qualquer segredo no que o visitante baixa é crítico
            achados.append({"tipo": nome, "severidade": sev, "onde": f"{origem}:{linha}",
                            "valor": mascarar(valor), "obs": obs})
    for m in JWT.finditer(texto):
        papel, emissor = papel_do_jwt(m.group(0))
        if papel == "service_role":
            achados.append({"tipo": "Supabase service_role", "severidade": "CRÍTICO",
                            "onde": f"{origem}:{texto.count(chr(10), 0, m.start()) + 1}", "valor": mascarar(m.group(0)),
                            "obs": "dá acesso TOTAL ao banco, ignora todas as regras de segurança"})
        elif papel == "anon" and not publico:
            continue
        elif papel == "anon":
            achados.append({"tipo": "Supabase anon", "severidade": "INFO", "onde": origem, "valor": mascarar(m.group(0)),
                            "obs": "pública por design; segura SOMENTE se todas as tabelas tiverem RLS ativo"})


def varrer_pasta(pasta, achados):
    pasta = Path(pasta).expanduser().resolve()
    arquivos = 0
    for caminho in pasta.rglob("*"):
        relativo = caminho.relative_to(pasta)
        if any(p in PASTAS_IGNORADAS for p in relativo.parts) or not caminho.is_file():
            continue
        if caminho.suffix.lower() in EXTENSOES_BINARIAS or caminho.stat().st_size > 2_000_000:
            continue
        try:
            texto = caminho.read_text("utf-8", errors="ignore")
        except OSError:
            continue
        arquivos += 1
        publico = any(p in relativo.parts for p in ("public", "dist", "build", "out", "static")) or \
            str(relativo).startswith(".next/static")
        examinar_texto(texto, str(relativo), achados, publico=publico)
        if caminho.name.startswith(".env") and not caminho.name.endswith((".example", ".sample", ".exemplo")):
            if rastreado_pelo_git(pasta, relativo):
                achados.append({"tipo": "Arquivo .env no git", "severidade": "CRÍTICO", "onde": str(relativo),
                                "valor": "-", "obs": "o arquivo de senhas está sendo enviado ao GitHub"})
    for nome_variavel in ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "PUBLIC_"):
        padrao = re.compile(rf"(?<![A-Za-z_]){nome_variavel}\w*(?:SECRET|PRIVATE|SERVICE_ROLE|SK|PASSWORD|TOKEN)\w*", re.I)
        for env in pasta.glob(".env*"):
            for m in padrao.finditer(env.read_text("utf-8", errors="ignore")):
                achados.append({"tipo": "Segredo com prefixo público", "severidade": "CRÍTICO", "onde": env.name,
                                "valor": m.group(0), "obs": f"variáveis {nome_variavel}* vão parar no navegador de quem visita"})
    return arquivos


def rastreado_pelo_git(pasta, relativo):
    r = subprocess.run(["git", "-C", str(pasta), "ls-files", "--error-unmatch", str(relativo)],
                       capture_output=True, text=True)
    return r.returncode == 0


def varrer_historico_git(pasta, achados, limite_commits):
    pasta = Path(pasta).expanduser().resolve()
    if subprocess.run(["git", "-C", str(pasta), "rev-parse"], capture_output=True).returncode != 0:
        return 0
    r = subprocess.run(["git", "-C", str(pasta), "log", "--all", "-p", f"-n{limite_commits}", "--no-color",
                        "--format=@@COMMIT %h %ad", "--date=short"], capture_output=True, text=True, errors="ignore")
    commit, vistos = "?", set()
    for bloco in r.stdout.split("@@COMMIT ")[1:]:
        commit = bloco.split("\n", 1)[0]
        adicionadas = "\n".join(l[1:] for l in bloco.splitlines() if l.startswith("+") and not l.startswith("+++"))
        antes = len(achados)
        examinar_texto(adicionadas, f"git commit {commit}", achados)
        for a in achados[antes:]:
            chave = (a["tipo"], a["valor"])
            if chave in vistos:
                a["duplicado"] = True
            vistos.add(chave)
            a["obs"] = (a["obs"] + "; " if a["obs"] else "") + "está no HISTÓRICO: apagar do código não basta, ROTACIONE"
    achados[:] = [a for a in achados if not a.get("duplicado")]
    return limite_commits


class ColetorDeScripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.inline = [], []
        self._dentro = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            if attrs.get("src"):
                self.scripts.append(attrs["src"])
            else:
                self._dentro = True
        if tag == "link" and attrs.get("as") == "script" and attrs.get("href"):
            self.scripts.append(attrs["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._dentro = False

    def handle_data(self, data):
        if self._dentro:
            self.inline.append(data)


def baixar(url, limite=5_000_000):
    pedido = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (verificador-de-chaves)"})
    with urllib.request.urlopen(pedido, timeout=20) as r:
        return r.status, r.read(limite).decode("utf-8", "ignore")


def varrer_site(site, achados, maximo_arquivos):
    _, html = baixar(site)
    examinar_texto(html, site, achados, publico=True)
    coletor = ColetorDeScripts()
    coletor.feed(html)
    examinar_texto("\n".join(coletor.inline), f"{site} (script na página)", achados, publico=True)
    dominio = urllib.parse.urlparse(site).netloc
    baixados = 0
    for src in dict.fromkeys(coletor.scripts):
        url = urllib.parse.urljoin(site, src)
        if urllib.parse.urlparse(url).netloc != dominio or baixados >= maximo_arquivos:
            continue
        try:
            _, js = baixar(url)
        except Exception:
            continue
        baixados += 1
        examinar_texto(js, url, achados, publico=True)
        mapa = re.search(r"//# sourceMappingURL=(\S+\.map)", js)
        url_mapa = urllib.parse.urljoin(url, mapa.group(1)) if mapa else url + ".map"
        try:
            status, conteudo_mapa = baixar(url_mapa)
            if status == 200 and '"sources"' in conteudo_mapa[:5000]:
                achados.append({"tipo": "Código-fonte publicado (.map)", "severidade": "MÉDIO", "onde": url_mapa,
                                "valor": "-", "obs": "qualquer pessoa vê o código original do site; desligar sourcemaps em produção"})
                examinar_texto(conteudo_mapa, url_mapa, achados, publico=True)
        except Exception:
            pass
    for caminho in ("/.env", "/.env.local", "/.env.production", "/.git/config", "/config.json"):
        try:
            status, texto = baixar(urllib.parse.urljoin(site, caminho), 20_000)
        except Exception:
            continue
        if status == 200 and ("=" in texto or "[core]" in texto) and "<html" not in texto.lower()[:500]:
            achados.append({"tipo": f"Arquivo sensível acessível ({caminho})", "severidade": "CRÍTICO",
                            "onde": urllib.parse.urljoin(site, caminho), "valor": "-",
                            "obs": "qualquer pessoa baixa esse arquivo pelo navegador"})
            examinar_texto(texto, urllib.parse.urljoin(site, caminho), achados, publico=True)
    return baixados


ORDEM = {"CRÍTICO": 0, "ALTO": 1, "MÉDIO": 2, "INFO": 3}


def main():
    p = argparse.ArgumentParser(description="Procura chaves de API expostas (somente leitura)")
    p.add_argument("--pasta", help="pasta do projeto")
    p.add_argument("--site", help="endereço do site publicado (https://...)")
    p.add_argument("--sem-historico", action="store_true", help="não varrer o histórico do git")
    p.add_argument("--commits", type=int, default=2000, help="quantos commits do histórico olhar")
    p.add_argument("--max-arquivos-js", type=int, default=80)
    p.add_argument("--saida", help="salvar relatório em markdown")
    a = p.parse_args()
    if not a.pasta and not a.site:
        p.error("informe --pasta e/ou --site")

    achados, resumo = [], []
    if a.pasta:
        resumo.append(f"Pasta: {varrer_pasta(a.pasta, achados)} arquivos lidos em {a.pasta}")
        if not a.sem_historico:
            if varrer_historico_git(a.pasta, achados, a.commits):
                resumo.append(f"Histórico git: até {a.commits} commits")
    if a.site:
        try:
            resumo.append(f"Site: {varrer_site(a.site, achados, a.max_arquivos_js)} arquivos .js baixados de {a.site}")
        except Exception as erro:
            resumo.append(f"Site: falhou ao abrir {a.site} ({erro})")

    unicos = {(x["tipo"], x["onde"], x["valor"]): x for x in achados}
    achados = sorted(unicos.values(), key=lambda x: (ORDEM.get(x["severidade"], 9), x["onde"]))
    linhas = ["# Chaves e segredos expostos\n", *[f"- {r}" for r in resumo], ""]
    if not [x for x in achados if x["severidade"] != "INFO"]:
        linhas.append("✅ Nenhuma chave secreta encontrada.\n")
    linhas += ["| Severidade | Tipo | Onde | Valor (mascarado) | Observação |", "|---|---|---|---|---|"]
    linhas += [f"| {x['severidade']} | {x['tipo']} | `{x['onde']}` | `{x['valor']}` | {x['obs']} |" for x in achados]
    if any(x["severidade"] == "CRÍTICO" for x in achados):
        linhas.append("\n**O que fazer com cada chave CRÍTICA:** 1) gerar uma chave nova no painel do serviço; "
                      "2) trocar no sistema; 3) apagar a antiga no painel. Só tirar do código NÃO resolve — "
                      "considere que alguém já copiou.")
    relatorio = "\n".join(linhas)
    print(relatorio)
    if a.saida:
        Path(a.saida).write_text(relatorio)
    return 1 if any(x["severidade"] == "CRÍTICO" for x in achados) else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Procura chaves de API e segredos expostos — em 3 lugares:

  1. Pasta do projeto (código, .env, configs)            --pasta  <caminho>
  2. Histórico do git (chave apagada que ficou no passado) --pasta  <caminho>  (automático se for repo git)
  3. Site publicado (o que QUALQUER visitante baixa:       --site   <https://...>
     HTML, arquivos .js — inclusive os carregados depois —, mapas .map e arquivos sensíveis esquecidos)

Só LÊ. Não envia nada para fora além de baixar as páginas públicas do --site.
Seguro para rodar contra produção (faz o mesmo que um navegador faz ao abrir o site).
Nunca imprime a chave inteira: sempre mascarada (sk_live_****abcd).

A lista PADROES abaixo é a fonte oficial de formatos de chave da skill;
references/secrets.md explica os mais comuns e aponta para cá.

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
    ("Stripe webhook", r"\bwhsec_[A-Za-z0-9]{24,}", "CRÍTICO", "com ela dá para forjar avisos de pagamento"),
    ("AWS Access Key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "CRÍTICO", ""),
    ("Google API", r"\bAIza[0-9A-Za-z_\-]{35}\b", "ALTO", "conferir restrição por domínio/API no Google Cloud"),
    ("Conta de serviço Google", r'"private_key_id"\s*:\s*"[0-9a-f]{40}"', "CRÍTICO", "arquivo JSON de conta de serviço"),
    ("Azure Storage", r"DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{60,}", "CRÍTICO", ""),
    ("GitHub", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{60,}", "CRÍTICO", ""),
    ("GitLab", r"\bglpat-[A-Za-z0-9_\-]{20,}", "CRÍTICO", ""),
    ("npm", r"\bnpm_[A-Za-z0-9]{36}\b", "CRÍTICO", "permite publicar pacotes em seu nome"),
    ("DigitalOcean", r"\bdop_v1_[a-f0-9]{64}\b", "CRÍTICO", ""),
    ("Slack", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", "CRÍTICO", ""),
    ("Slack webhook", r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+", "ALTO", ""),
    ("Discord webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+", "ALTO", ""),
    ("Telegram bot", r"\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b", "ALTO", "controla o robô do Telegram"),
    ("SendGrid", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "CRÍTICO", ""),
    ("Brevo (Sendinblue)", r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b", "CRÍTICO", ""),
    ("Mailgun", r"\bkey-[0-9a-f]{32}\b", "ALTO", "formato antigo de chave privada do Mailgun"),
    ("Mailchimp", r"\b[0-9a-f]{32}-us\d{1,2}\b", "ALTO", ""),
    ("Twilio", r"\bSK[0-9a-fA-F]{32}\b", "ALTO", ""),
    ("Mercado Pago", r"\bAPP_USR-\d{10,}-\d{6}-[0-9a-f]{32}-\d{6,}\b", "CRÍTICO", "access token de produção"),
    ("Mercado Pago teste", r"\bTEST-\d{10,}-\d{6}-[0-9a-f]{32}-\d{6,}\b", "MÉDIO", ""),
    ("Asaas", r"\$aact_[A-Za-z0-9_\-=]{20,}", "CRÍTICO", "chave da API do Asaas (cobra e consulta clientes)"),
    ("Chave privada", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----", "CRÍTICO", ""),
    ("URL de banco com senha", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^\s:'\"/]+:[^\s@'\"]{3,}@[^\s'\"]+", "CRÍTICO", ""),
    ("Supabase secreta (novo formato)", r"\bsb_secret_[A-Za-z0-9_\-]{20,}", "CRÍTICO", "acesso total ao banco"),
    ("Supabase publicável (novo formato)", r"\bsb_publishable_[A-Za-z0-9_\-]{20,}", "INFO", "pública por design; segura só com RLS ativo"),
    ("Resend", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b", "CRÍTICO", ""),
    ("Hugging Face", r"\bhf_[A-Za-z0-9]{34,}\b", "ALTO", ""),
    ("Genérico (nome sugestivo)", r"(?i)\b(?:api[_-]?key|secret|senha|password|token|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]([^'\"\s]{16,})['\"]",
     "ALTO", "conferir manualmente; pode ser exemplo"),
]
PADROES_COMPILADOS = [(n, re.compile(r), s, o) for n, r, s, o in PADROES]
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")

# NOME_COM_SEGREDO=valor (com ou sem aspas, com ou sem export) — o formato mais comum de arquivo .env
LINHA_ENV = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]*?(?:SECRET|PASSWORD|PASSWD|SENHA|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|"
    r"SERVICE_ROLE|CREDENTIAL|HOTTOK|AUTH_?KEY)[A-Za-z0-9_]*)[ \t]*=[ \t]*['\"]?([^'\"\s#]{12,})", re.I)
VALOR_DE_REFERENCIA = re.compile(r"^\$\{|^\$[A-Z_]|process\.env|os\.environ|getenv|^<|^\{\{|changeme|trocar|replace", re.I)

PASTAS_IGNORADAS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "vendor", ".turbo", ".cache"}
CAMINHOS_IGNORADOS = (".next/cache/",)
PASTAS_PUBLICAS = ("public", "dist", "build", "out", "static")
EXTENSOES_BINARIAS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".mp4", ".mov",
                      ".mp3", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".lock", ".sqlite", ".db", ".pyc"}
NOMES_DE_EXEMPLO = re.compile(r"(?i)(example|exemplo|sample|dummy|fake|placeholder|xxxx|your[_-]?key|sua[_-]?chave|"
                              r"aqui|<.*>|\*\*\*\*)")
SUFIXOS_DE_EXEMPLO = (".example", ".sample", ".exemplo", ".template", ".dist")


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


def examinar_texto(texto, origem, achados, publico=False, linhas_env=True):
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
    if linhas_env:
        ja_vistos = {a["valor"] for a in achados}
        for m in LINHA_ENV.finditer(texto):
            valor = m.group(2)
            if NOMES_DE_EXEMPLO.search(valor) or VALOR_DE_REFERENCIA.search(valor) or mascarar(valor) in ja_vistos:
                continue
            achados.append({"tipo": "Segredo em formato .env", "severidade": "CRÍTICO" if publico else "ALTO",
                            "onde": f"{origem}:{texto.count(chr(10), 0, m.start()) + 1}",
                            "valor": f"{m.group(1)}={mascarar(valor)}",
                            "obs": "variável com nome de segredo e valor preenchido"})
    for m in JWT.finditer(texto):
        papel, emissor = papel_do_jwt(m.group(0))
        onde = f"{origem}:{texto.count(chr(10), 0, m.start()) + 1}"
        if papel == "service_role":
            achados.append({"tipo": "Supabase service_role", "severidade": "CRÍTICO", "onde": onde,
                            "valor": mascarar(m.group(0)),
                            "obs": "dá acesso TOTAL ao banco, ignora todas as regras de segurança"})
        elif papel == "anon" and publico:
            achados.append({"tipo": "Supabase anon", "severidade": "INFO", "onde": origem, "valor": mascarar(m.group(0)),
                            "obs": "pública por design; segura SOMENTE se todas as tabelas tiverem RLS ativo"})
        elif papel != "anon" and publico:
            achados.append({"tipo": "Token assinado (JWT) público", "severidade": "MÉDIO", "onde": onde,
                            "valor": mascarar(m.group(0)),
                            "obs": f"conferir o que esse token libera (papel '{papel or '?'}', emissor '{emissor or '?'}')"})


def eh_arquivo_env(nome):
    return nome.startswith(".env") or nome.endswith(".env")


def eh_arquivo_de_exemplo(nome):
    return nome.endswith(SUFIXOS_DE_EXEMPLO)


SEGMENTOS_SECRETOS = {"SECRET", "PRIVATE", "PASSWORD", "PASSWD", "SENHA", "SK"}
SEGMENTOS_A_CONFERIR = {"TOKEN", "KEY", "AUTH"}


def classificar_variavel_publica(nome_variavel, prefixo):
    segmentos = nome_variavel[len(prefixo):].upper().split("_")
    if SEGMENTOS_SECRETOS & set(segmentos) or any(
            a == "SERVICE" and b == "ROLE" for a, b in zip(segmentos, segmentos[1:])):
        return "CRÍTICO", f"variáveis {prefixo}* vão parar no navegador de quem visita"
    if SEGMENTOS_A_CONFERIR & set(segmentos):
        return "MÉDIO", (f"variáveis {prefixo}* vão para o navegador; alguns tokens são públicos por design "
                         "(mapa, analytics) — conferir se este é um deles")
    return None, None


def varrer_pasta(pasta, achados):
    pasta = Path(pasta).expanduser().resolve()
    arquivos, envs_locais = 0, 0
    for caminho in pasta.rglob("*"):
        relativo = caminho.relative_to(pasta)
        texto_relativo = relativo.as_posix()
        if any(p in PASTAS_IGNORADAS for p in relativo.parts) or texto_relativo.startswith(CAMINHOS_IGNORADOS) \
                or not caminho.is_file():
            continue
        if caminho.suffix.lower() in EXTENSOES_BINARIAS or caminho.stat().st_size > 2_000_000:
            continue
        try:
            texto = caminho.read_text("utf-8", errors="ignore")
        except OSError:
            continue
        arquivos += 1
        publico = any(p in relativo.parts for p in PASTAS_PUBLICAS) or texto_relativo.startswith(".next/static")
        env, exemplo = eh_arquivo_env(caminho.name), eh_arquivo_de_exemplo(caminho.name)
        rastreado = env and not exemplo and rastreado_pelo_git(pasta, relativo)
        if env and not exemplo and not rastreado and not publico:
            # .env local, fora do git: é o lugar CERTO dos segredos. Só conta, não alarma.
            antes = len(achados)
            examinar_texto(texto, texto_relativo, achados)
            envs_locais += len(achados) - antes
            del achados[antes:]
        else:
            examinar_texto(texto, texto_relativo, achados, publico=publico)
            if exemplo:
                for a in achados:
                    if a["onde"].startswith(texto_relativo + ":") and "exemplo" not in a["obs"]:
                        a["obs"] = (a["obs"] + "; " if a["obs"] else "") + \
                            "arquivo de EXEMPLO com valor que parece real: troque por um texto de exemplo"
        if rastreado:
            achados.append({"tipo": "Arquivo .env no git", "severidade": "CRÍTICO", "onde": texto_relativo,
                            "valor": "-", "obs": "o arquivo de senhas está sendo enviado ao GitHub"})
    for env in pasta.glob(".env*"):
        if not env.is_file():
            continue
        for linha in env.read_text("utf-8", errors="ignore").splitlines():
            m = re.match(r"\s*(?:export\s+)?((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)[A-Za-z0-9_]*)\s*=", linha)
            if not m:
                continue
            nome = m.group(1)
            prefixo = re.match(r"NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_", nome).group(0)
            severidade, obs = classificar_variavel_publica(nome, prefixo)
            if severidade:
                achados.append({"tipo": "Segredo com prefixo público", "severidade": severidade, "onde": env.name,
                                "valor": nome, "obs": obs})
    return arquivos, envs_locais


def rastreado_pelo_git(pasta, relativo):
    r = subprocess.run(["git", "-C", str(pasta), "ls-files", "--error-unmatch", str(relativo)],
                       capture_output=True, text=True)
    return r.returncode == 0


def varrer_historico_git(pasta, achados, limite_commits):
    pasta = Path(pasta).expanduser().resolve()
    if subprocess.run(["git", "-C", str(pasta), "rev-parse"], capture_output=True).returncode != 0:
        return None
    r = subprocess.run(["git", "-C", str(pasta), "log", "--all", "-p", f"-n{limite_commits}", "--no-color",
                        "--format=@@COMMIT %h %ad", "--date=short"], capture_output=True, text=True, errors="ignore")
    blocos = r.stdout.split("@@COMMIT ")[1:]
    vistos = set()
    for bloco in blocos:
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
    total = int(subprocess.run(["git", "-C", str(pasta), "rev-list", "--all", "--count"],
                               capture_output=True, text=True).stdout.strip() or 0)
    return len(blocos), total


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
        if tag == "link" and attrs.get("rel") in ("modulepreload", "preload") and str(attrs.get("href", "")).endswith(".js"):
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


# arquivos carregados DEPOIS pelo código (import(), chunks de Next/Vite/webpack)
JS_CARREGADO_DEPOIS = re.compile(r"""(?:import\(\s*|["'`])((?:/|\./|\.\./)?[\w\-./@]+?\.m?js)(?=["'`?])""")

# (caminho, assinatura do conteúdo que prova que é o arquivo de verdade e não uma página "não encontrado", severidade)
ARQUIVOS_SENSIVEIS = [
    ("/.env", r"^\s*[A-Z_][A-Z0-9_]*\s*=", "CRÍTICO"),
    ("/.env.local", r"^\s*[A-Z_][A-Z0-9_]*\s*=", "CRÍTICO"),
    ("/.env.production", r"^\s*[A-Z_][A-Z0-9_]*\s*=", "CRÍTICO"),
    ("/.env.development", r"^\s*[A-Z_][A-Z0-9_]*\s*=", "CRÍTICO"),
    ("/.env.backup", r"^\s*[A-Z_][A-Z0-9_]*\s*=", "CRÍTICO"),
    ("/.git/config", r"\[core\]", "CRÍTICO"),
    ("/.git/HEAD", r"^ref: refs/", "CRÍTICO"),
    ("/.aws/credentials", r"aws_access_key_id", "CRÍTICO"),
    ("/.npmrc", r"_authToken", "CRÍTICO"),
    ("/backup.sql", r"INSERT INTO|CREATE TABLE|MySQL dump|PostgreSQL database dump", "CRÍTICO"),
    ("/dump.sql", r"INSERT INTO|CREATE TABLE|MySQL dump|PostgreSQL database dump", "CRÍTICO"),
    ("/database.sql", r"INSERT INTO|CREATE TABLE|MySQL dump|PostgreSQL database dump", "CRÍTICO"),
    ("/db.sql", r"INSERT INTO|CREATE TABLE|MySQL dump|PostgreSQL database dump", "CRÍTICO"),
    ("/wp-config.php.bak", r"DB_PASSWORD", "CRÍTICO"),
    ("/config.json", r"(?i)\"(?:password|secret|api_?key|token)\"\s*:", "ALTO"),
    ("/.vscode/sftp.json", r"\"password\"|\"privateKeyPath\"", "CRÍTICO"),
    ("/actuator/env", r"propertySources", "ALTO"),
    ("/server-status", r"Apache Server Status", "MÉDIO"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "MÉDIO"),
    ("/.DS_Store", r"Bud1", "BAIXO"),
]


def varrer_site(site, achados, maximo_arquivos):
    _, html = baixar(site)
    examinar_texto(html, site, achados, publico=True, linhas_env=False)
    coletor = ColetorDeScripts()
    coletor.feed(html)
    examinar_texto("\n".join(coletor.inline), f"{site} (script na página)", achados, publico=True, linhas_env=False)
    dominio = urllib.parse.urlparse(site).netloc
    fila = [urllib.parse.urljoin(site, s) for s in coletor.scripts]
    for m in JS_CARREGADO_DEPOIS.finditer("\n".join(coletor.inline)):
        fila.append(urllib.parse.urljoin(site, m.group(1)))
    vistos, baixados = set(), 0
    while fila and baixados < maximo_arquivos:
        url = fila.pop(0)
        if url in vistos or urllib.parse.urlparse(url).netloc != dominio:
            continue
        vistos.add(url)
        try:
            _, js = baixar(url)
        except Exception:
            continue
        baixados += 1
        examinar_texto(js, url, achados, publico=True, linhas_env=False)
        for m in JS_CARREGADO_DEPOIS.finditer(js):
            fila.append(urllib.parse.urljoin(url, m.group(1)))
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
    for caminho, assinatura, severidade in ARQUIVOS_SENSIVEIS:
        url = urllib.parse.urljoin(site, caminho)
        try:
            status, texto = baixar(url, 50_000)
        except Exception:
            continue
        if status == 200 and "<html" not in texto.lower()[:500] and re.search(assinatura, texto, re.M):
            achados.append({"tipo": f"Arquivo sensível acessível ({caminho})", "severidade": severidade, "onde": url,
                            "valor": "-", "obs": "qualquer pessoa baixa esse arquivo pelo navegador"})
            examinar_texto(texto, url, achados, publico=True)
    return baixados, len(fila) > 0


ORDEM = {"CRÍTICO": 0, "ALTO": 1, "MÉDIO": 2, "BAIXO": 3, "INFO": 4}


def main():
    p = argparse.ArgumentParser(description="Procura chaves de API expostas (somente leitura)")
    p.add_argument("--pasta", help="pasta do projeto")
    p.add_argument("--site", help="endereço do site publicado (https://...)")
    p.add_argument("--sem-historico", action="store_true", help="não varrer o histórico do git")
    p.add_argument("--commits", type=int, default=2000, help="quantos commits do histórico olhar")
    p.add_argument("--max-arquivos-js", type=int, default=150)
    p.add_argument("--saida", help="salvar relatório em markdown")
    a = p.parse_args()
    if not a.pasta and not a.site:
        p.error("informe --pasta e/ou --site")

    achados, resumo = [], []
    if a.pasta:
        arquivos, envs_locais = varrer_pasta(a.pasta, achados)
        resumo.append(f"Pasta: {arquivos} arquivos lidos em {a.pasta}")
        if envs_locais:
            resumo.append(f"{envs_locais} segredo(s) em arquivo .env LOCAL, fora do git: é o lugar certo deles "
                          "(não entram na tabela). Confira só que `.env` está no `.gitignore`.")
        if not a.sem_historico:
            historico = varrer_historico_git(a.pasta, achados, a.commits)
            if historico:
                lidos, total = historico
                resumo.append(f"Histórico git: {lidos} de {total} commits lidos")
                if total > lidos:
                    resumo.append(f"⚠️ O histórico tem {total} commits e só {lidos} foram lidos. Chaves em commits "
                                  f"mais antigos NÃO foram procuradas: rode de novo com --commits {total}.")
    if a.site:
        try:
            baixados, sobrou = varrer_site(a.site, achados, a.max_arquivos_js)
            resumo.append(f"Site: {baixados} arquivos .js baixados de {a.site} (a página inicial e os que ela carrega)")
            resumo.append("Limite: páginas que só abrem com login e arquivos que nenhum outro arquivo cita não são vistos.")
            if sobrou:
                resumo.append(f"⚠️ Parou no limite de {a.max_arquivos_js} arquivos .js; use --max-arquivos-js para ver mais.")
        except Exception as erro:
            resumo.append(f"Site: falhou ao abrir {a.site} ({erro})")

    unicos = {(x["tipo"], x["onde"], x["valor"]): x for x in achados}
    achados = sorted(unicos.values(), key=lambda x: (ORDEM.get(x["severidade"], 9), x["onde"]))
    linhas = ["# Chaves e segredos expostos\n", *[f"- {r}" for r in resumo], ""]
    if not [x for x in achados if x["severidade"] != "INFO"]:
        linhas.append("✅ Nenhuma chave secreta encontrada nos lugares lidos.\n")
    linhas += ["| Severidade | Tipo | Onde | Valor (mascarado) | Observação |", "|---|---|---|---|---|"]
    linhas += [f"| {x['severidade']} | {x['tipo']} | `{x['onde']}` | `{x['valor']}` | {x['obs']} |" for x in achados]
    if any(x["severidade"] == "CRÍTICO" for x in achados):
        linhas.append("\n**O que fazer com cada chave CRÍTICA:** 1) gerar uma chave nova no painel do serviço; "
                      "2) trocar no sistema; 3) apagar a antiga no painel. Só tirar do código NÃO resolve — "
                      "considere que alguém já copiou.")
    relatorio = "\n".join(linhas)
    print(relatorio)
    if a.saida:
        destino = Path(a.saida).expanduser()
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(relatorio)
    return 1 if any(x["severidade"] == "CRÍTICO" for x in achados) else 0


if __name__ == "__main__":
    sys.exit(main())

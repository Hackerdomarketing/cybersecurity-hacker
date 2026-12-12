#!/usr/bin/env python3
"""
MODO C — Teste ativo de golpes de regra de negócio e injeção.

Ataca DE VERDADE (mandando requisições) um sistema em AMBIENTE DE TESTE para confirmar:
   1. preco              — servidor aceita preço/quantidade adulterados no checkout?
   2. troca_de_produto   — dá para mandar o ID de um produto barato e levar o caro?
   3. cupom_falso        — servidor aceita cupom inventado?
   4. cupom_repetido     — o mesmo cupom aplicado várias vezes no mesmo carrinho acumula desconto?
   5. cupom_reuso        — cupom de uso único aceito em pedidos seguidos?
   6. cupom_corrida      — cupom de uso único usado N vezes em pedidos simultâneos?
   7. injecao            — script (XSS), SQL (com erro e cego) e NoSQL em campos, endereço e cabeçalhos
   8. limite_de_tentativas — login aceita dezenas de senhas erradas? O bloqueio cai trocando o IP informado?
   9. pagina_de_obrigado — a página de obrigado libera acesso só por causa do endereço (?status=approved)?
  10. webhook_falso      — um aviso de pagamento forjado, sem assinatura válida, marca o pedido como pago?
  11. webhook_repetido   — o mesmo aviso de pagamento, reenviado, é processado de novo?
  12. idor               — trocando o número de um pedido/conta, aparece o dado de outra pessoa?

Antes de cada teste o script manda um PEDIDO DE CONTROLE (normal, sem ataque). Se o controle
falha (servidor fora do ar, login de teste vencido, caminho errado), o resultado é
NAO_TESTADO — nunca PROTEGIDO. "Protegido" só é dito quando o ataque foi de fato tentado.

Só usa a biblioteca padrão do Python (não precisa instalar nada).

Uso:
    python3 testar-ataques.py --modelo > ficha-de-teste.json         # gera ficha de exemplo
    python3 testar-ataques.py --ficha ficha-de-teste.json --simular  # mostra o que faria, sem enviar
    python3 testar-ataques.py --ficha ficha-de-teste.json            # executa
    python3 testar-ataques.py --ficha f.json --somente cupom_corrida,injecao

TRAVA DE SEGURANÇA: sem confirmação, só roda contra o próprio computador (localhost) e
rede interna (10.x, 192.168.x, 172.16-31.x, nomes .test/.localhost/.local/.internal).
Qualquer outro endereço exige confirmação do endereço EXATO, que o agente SÓ pode passar
depois de o dono do sistema confirmar por escrito na conversa:
    --confirmo-teste <host>     o dono confirmou que é o ambiente de TESTE dele
    --autorizo-producao <host>  o dono autorizou testar a PRODUÇÃO dele
O script também recusa caminhos que apontem para outro endereço e não segue
redirecionamento para outro site.

Códigos de saída: 0 = nada vulnerável e tudo testado · 1 = achou VULNERAVEL
(ou SUSPEITO, com --reprovar-em-suspeita) · 2 = bloqueado pela trava ou ficha inválida ·
3 = algum teste não pôde ser feito (NAO_TESTADO / ERRO) — não é aprovação.
"""

import argparse
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------- trava de ambiente

NOMES_LOCAIS = {"localhost"}
SUFIXOS_RESERVADOS = (".localhost", ".test", ".local", ".internal")
PALAVRAS_DE_AMBIENTE_DE_TESTE = (
    "staging", "stage", "stg", "homolog", "homologacao", "hml", "test", "teste",
    "testing", "dev", "desenvolvimento", "preview", "sandbox", "qa", "demo",
)


def endereco_liberado_sem_confirmacao(host: str) -> bool:
    """Só o próprio computador e a rede interna passam sem confirmação do dono."""
    host = (host or "").lower().strip("[]")
    if host in NOMES_LOCAIS or host.endswith(SUFIXOS_RESERVADOS):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def nome_parece_de_teste(host: str) -> bool:
    return any(p in PALAVRAS_DE_AMBIENTE_DE_TESTE for p in re.split(r"[.\-]", (host or "").lower()))


# ---------------------------------------------------------------- envio de requisições

class ErroDeConfiguracao(Exception):
    """Problema na ficha: o teste não roda e o motivo vai para o relatório."""


class RedirecionamentoBloqueado(Exception):
    def __init__(self, codigo, destino):
        super().__init__(destino)
        self.codigo, self.destino = codigo, destino


class NaoSeguirParaOutroSite(urllib.request.HTTPRedirectHandler):
    def __init__(self, host_permitido):
        self.host_permitido = host_permitido

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destino = urllib.parse.urljoin(req.full_url, newurl)
        if (urllib.parse.urlparse(destino).hostname or "").lower() != self.host_permitido:
            raise RedirecionamentoBloqueado(code, destino)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def resolver_cabecalhos(cabecalhos):
    """Valores "env:NOME" vêm de variável de ambiente; "arquivo:caminho" vêm de um arquivo.
    Assim o cookie de login não precisa ficar escrito na ficha."""
    resolvidos = {}
    for chave, valor in (cabecalhos or {}).items():
        if isinstance(valor, str) and valor.startswith("env:"):
            nome = valor[4:]
            if nome not in os.environ:
                raise ErroDeConfiguracao(f"o cabeçalho {chave} pede a variável de ambiente {nome}, que não existe")
            valor = os.environ[nome]
        elif isinstance(valor, str) and valor.startswith("arquivo:"):
            caminho = Path(valor[8:]).expanduser()
            if not caminho.is_file():
                raise ErroDeConfiguracao(f"o cabeçalho {chave} pede o arquivo {caminho}, que não existe")
            valor = caminho.read_text().strip()
        resolvidos[chave] = valor
    return resolvidos


class Enviador:
    def __init__(self, base_url, cabecalhos, formato_padrao, maximo_de_requisicoes, simular, pausa):
        self.base_url = base_url.rstrip("/")
        self.host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        self.cabecalhos = cabecalhos or {}
        self.formato_padrao = formato_padrao
        self.maximo = maximo_de_requisicoes
        self.simular = simular
        self.pausa = pausa
        self.contador = 0
        self.trava = threading.Lock()
        self.abridor = urllib.request.build_opener(NaoSeguirParaOutroSite(self.host))

    def montar_url(self, caminho, parametros=None):
        if re.match(r"^[a-z][a-z0-9+.\-]*://", caminho or "", re.I) or (caminho or "").startswith("//"):
            url = caminho if not caminho.startswith("//") else "http:" + caminho
            if (urllib.parse.urlparse(url).hostname or "").lower() != self.host:
                raise ErroDeConfiguracao(
                    f"o caminho '{caminho}' aponta para outro endereço; a ficha só pode atacar {self.host}")
        else:
            url = self.base_url + ("" if (caminho or "").startswith("/") else "/") + (caminho or "")
        if parametros:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(parametros)
        return url

    def enviar(self, metodo, caminho, corpo=None, formato=None, cabecalhos_extra=None,
               parametros=None, corpo_bruto=None):
        with self.trava:
            if self.contador >= self.maximo:
                raise RuntimeError(f"limite de {self.maximo} requisições atingido (use --max-requisicoes)")
            self.contador += 1
        metodo = (metodo or "POST").upper()
        formato = formato or self.formato_padrao
        url = self.montar_url(caminho, parametros)
        cabecalhos = {"User-Agent": "cybersecurity-hacker-modo-c/2.0", **self.cabecalhos, **(cabecalhos_extra or {})}
        dados = None
        if corpo_bruto is not None:
            dados = corpo_bruto.encode() if isinstance(corpo_bruto, str) else corpo_bruto
            cabecalhos.setdefault("Content-Type", "application/json")
        elif corpo is not None and metodo != "GET":
            if formato == "form":
                dados = urllib.parse.urlencode(achatar_para_formulario(corpo)).encode()
                cabecalhos.setdefault("Content-Type", "application/x-www-form-urlencoded")
            else:
                dados = json.dumps(corpo).encode()
                cabecalhos.setdefault("Content-Type", "application/json")
        elif isinstance(corpo, dict) and corpo:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(achatar_para_formulario(corpo))

        if self.simular:
            mostrado = corpo_bruto if corpo_bruto is not None else json.dumps(corpo, ensure_ascii=False)
            print(f"  [simulação] {metodo} {url}  corpo={str(mostrado)[:200]}")
            return {"status": 0, "texto": "", "json": None, "tipo": "", "cabecalhos": {}, "simulado": True}

        pedido = urllib.request.Request(url, data=dados, method=metodo, headers=cabecalhos)
        recebidos = {}
        try:
            with self.abridor.open(pedido, timeout=20) as resposta:
                status, texto = resposta.status, resposta.read(200_000).decode("utf-8", "replace")
                recebidos = {k.lower(): v for k, v in resposta.headers.items()}
        except RedirecionamentoBloqueado as desvio:
            return {"status": desvio.codigo, "texto": "", "json": None, "tipo": "", "cabecalhos": {},
                    "redirecionamento_bloqueado": True, "destino": desvio.destino}
        except urllib.error.HTTPError as erro:
            status, texto = erro.code, erro.read(200_000).decode("utf-8", "replace")
            recebidos = {k.lower(): v for k, v in (erro.headers or {}).items()}
        except Exception as erro:  # rede, timeout, DNS
            return {"status": -1, "texto": str(erro), "json": None, "tipo": "", "cabecalhos": {}}
        finally:
            if self.pausa:
                time.sleep(self.pausa)
        try:
            corpo_json = json.loads(texto)
        except ValueError:
            corpo_json = None
        return {"status": status, "texto": texto, "json": corpo_json,
                "tipo": recebidos.get("content-type", "").lower(), "cabecalhos": recebidos}


def achatar_para_formulario(corpo):
    if not isinstance(corpo, dict):
        return {}
    return {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in corpo.items()}


def preencher_modelo(modelo, valores):
    """Troca {{CHAVE}} pelos valores. Se a string inteira é o marcador, usa o valor cru (número, dict)."""
    if isinstance(modelo, dict):
        return {k: preencher_modelo(v, valores) for k, v in modelo.items()}
    if isinstance(modelo, list):
        return [preencher_modelo(v, valores) for v in modelo]
    if isinstance(modelo, str):
        inteiro = re.fullmatch(r"\{\{(\w+)\}\}", modelo)
        if inteiro and inteiro.group(1) in valores:
            return valores[inteiro.group(1)]
        return re.sub(r"\{\{(\w+)\}\}", lambda m: str(valores.get(m.group(1), m.group(0))), modelo)
    return modelo


def trocar_campo(corpo, caminho_do_campo, valor):
    """Troca um campo (caminho tipo 'itens.0.preco') por um valor, numa cópia do corpo."""
    copia = json.loads(json.dumps(corpo))
    alvo, partes = copia, caminho_do_campo.split(".")
    for parte in partes[:-1]:
        alvo = alvo[int(parte)] if isinstance(alvo, list) else alvo.setdefault(parte, {})
    ultima = partes[-1]
    if isinstance(alvo, list):
        alvo[int(ultima)] = valor
    else:
        alvo[ultima] = valor
    return copia


def ler_valor(dados, caminho_do_campo):
    if dados is None or not caminho_do_campo:
        return None
    atual = dados
    for parte in caminho_do_campo.split("."):
        try:
            atual = atual[int(parte)] if isinstance(atual, list) else atual[parte]
        except (KeyError, IndexError, ValueError, TypeError):
            return None
    return atual


def ler_numero(valor):
    """Entende 497 · "497" · "1.497,00" · "R$ 1.497,00" · "1,497.00" · "49,70" · "0.5"."""
    if isinstance(valor, bool) or valor is None:
        return None
    if isinstance(valor, (int, float)):
        return float(valor)
    texto = re.sub(r"[^\d,.\-]", "", str(valor))
    if not re.search(r"\d", texto):
        return None
    if "," in texto and "." in texto:
        decimal = "," if texto.rfind(",") > texto.rfind(".") else "."
        milhar = "." if decimal == "," else ","
        texto = texto.replace(milhar, "").replace(decimal, ".")
    elif "," in texto:
        texto = texto.replace(".", "").replace(",", ".") if texto.count(",") == 1 else texto.replace(",", "")
    elif texto.count(".") > 1 or re.fullmatch(r"-?\d{1,3}\.\d{3}", texto):
        texto = texto.replace(".", "")
    try:
        return float(texto)
    except ValueError:
        return None


def ler_campo(dados, caminho_do_campo):
    return ler_numero(ler_valor(dados, caminho_do_campo))


def mascarar(texto, limite=300):
    texto = re.sub(r"[A-Za-z0-9_\-]{28,}", lambda m: m.group(0)[:6] + "****" + m.group(0)[-4:], texto or "")
    texto = re.sub(r"\s+", " ", texto)
    return texto[:limite]


def deu_certo(resposta):
    return 200 <= resposta["status"] < 300


RECUSA_EM_TEXTO = re.compile(
    r"inv[aá]lid|invalid|n[aã]o encontrad|not found|expirad|expired|n[aã]o permitid|not allowed|"
    r"unauthori|forbidden|negad|denied|recusad|rejected|j[aá] (?:foi )?usad|already (?:been )?used", re.I)


def parece_recusa(resposta):
    """Lê o erro como DADO: `"error": null` ou `"errors": []` não é recusa."""
    dados = resposta.get("json")
    if isinstance(dados, dict):
        for chave in ("error", "erro", "errors", "erros"):
            if dados.get(chave) not in (None, False, "", [], {}, 0):
                return True
        for chave in ("success", "sucesso", "ok", "valid", "valido", "válido"):
            if dados.get(chave) is False:
                return True
        return str(dados.get("status", "")).lower() in ("error", "erro", "fail", "failed", "invalid", "rejected")
    if dados is not None:
        return False
    return bool(RECUSA_EM_TEXTO.search(resposta.get("texto", "")))


def eh_pagina(resposta):
    tipo = resposta.get("tipo", "")
    if tipo:
        return "html" in tipo
    return resposta.get("texto", "").lstrip()[:1] == "<"


def resposta_invalida(resposta):
    """Pedido de ataque que não teve resposta utilizável (servidor caiu ou login venceu no meio)."""
    return resposta["status"] in (-1, 401, 407) or resposta.get("redirecionamento_bloqueado")


def problema_no_controle(resposta, exigir_sucesso=True, recusa_de_login_e_normal=False):
    """Confere o pedido normal, sem ataque. Devolve o motivo em linguagem leiga, ou None se está ok."""
    if resposta.get("simulado"):
        return None
    status = resposta["status"]
    if status == -1:
        return (f"o servidor não respondeu ({mascarar(resposta['texto'], 120)}). "
                "Ele está ligado? O endereço da ficha está certo?")
    if resposta.get("redirecionamento_bloqueado"):
        return f"o servidor mandou para outro site ({resposta['destino']}); o teste não segue para fora do alvo."
    if status in (401, 403, 407) and not recusa_de_login_e_normal:
        return (f"o servidor pediu login (código {status}) num pedido normal. O cookie ou token de teste "
                "da ficha venceu ou está errado: entre de novo com o usuário de teste e copie o novo.")
    if status in (404, 405):
        return f"o caminho ou o método da ficha não existe no servidor (código {status})."
    if status >= 500:
        return (f"o servidor deu erro (código {status}) com um pedido NORMAL, sem ataque. "
                "Corrija isso antes de testar.")
    if exigir_sucesso and not deu_certo(resposta):
        return (f"um pedido normal foi recusado (código {status}: {mascarar(resposta['texto'], 120)}). "
                "Confira o corpo da ficha (produto, cupom de teste ainda não usado, unidade do preço).")
    if exigir_sucesso and parece_recusa(resposta):
        return f"um pedido normal voltou com mensagem de erro ({mascarar(resposta['texto'], 120)}). Confira a ficha."
    return None


# ---------------------------------------------------------------- resultados

def resultado(teste, veredito, severidade, explicacao, evidencias):
    return {"teste": teste, "veredito": veredito, "severidade": severidade,
            "explicacao": explicacao, "evidencias": evidencias}


def nao_testado(teste, motivo, evidencias=None):
    return resultado(teste, "NAO_TESTADO", "-",
                     f"Não foi possível testar: {motivo} Nada foi provado — nem que está vulnerável, "
                     "nem que está protegido.", evidencias or [])


def simulado(teste):
    return resultado(teste, "SIMULADO", "-", "Simulação: nenhum pedido foi enviado.", [])


def consolidar(teste, achados, evidencias, vulneravel, suspeito, protegido, invalidas=0, total=0):
    if any(v == "VULNERAVEL" for v, _ in achados):
        provas = [e for v, e in achados if v == "VULNERAVEL"]
        return resultado(teste, "VULNERAVEL", vulneravel[0], vulneravel[1], provas[:8])
    if total and invalidas * 2 > total:
        return nao_testado(teste, f"{invalidas} de {total} pedidos do ataque ficaram sem resposta válida "
                                  "(o servidor caiu ou o login de teste venceu no meio do teste).", evidencias[:4])
    if any(v == "SUSPEITO" for v, _ in achados):
        provas = [e for v, e in achados if v == "SUSPEITO"]
        return resultado(teste, "SUSPEITO", suspeito[0], suspeito[1], provas[:8])
    if not evidencias:
        return simulado(teste)
    if invalidas:
        protegido += f" ({invalidas} pedido(s) ficaram sem resposta válida e não contam.)"
    return resultado(teste, "PROTEGIDO", "-", protegido, evidencias[:4])


def metodo(cfg, padrao="POST"):
    return cfg.get("metodo", padrao)


def extras(cfg):
    return resolver_cabecalhos(cfg.get("cabecalhos"))


# ---------------------------------------------------------------- testes de dinheiro

def testar_preco(enviador, cfg):
    corpo_base = cfg["corpo"]
    preco_real = float(cfg["preco_real"])
    campo_total = cfg.get("campo_total_resposta")
    controle = enviador.enviar(metodo(cfg), cfg["caminho"], corpo_base, cfg.get("formato"), extras(cfg))
    problema = problema_no_controle(controle)
    if problema:
        return nao_testado("preco", problema, [{"controle": controle["status"], "trecho": mascarar(controle["texto"])}])
    total_normal = ler_campo(controle["json"], campo_total)
    if not controle.get("simulado") and total_normal is not None and abs(total_normal - preco_real) > 0.01:
        return nao_testado("preco", f"o pedido normal custou {total_normal}, mas a ficha diz preco_real={preco_real}. "
                                    "Confira a unidade (a API usa centavos?) antes de testar.")
    valores_falsos = cfg.get("valores_falsos", [1, 0.01, 0, -1])
    campos = [(c, valores_falsos) for c in cfg.get("campos_de_preco", [])]
    campos += [(c, cfg.get("quantidades_falsas", [-1, 0, 0.5])) for c in cfg.get("campos_de_quantidade", [])]
    achados, evidencias, invalidas, total_enviado = [], [], 0, 0
    for campo, valores in campos:
        for valor in valores:
            r = enviador.enviar(metodo(cfg), cfg["caminho"], trocar_campo(corpo_base, campo, valor),
                                cfg.get("formato"), extras(cfg))
            if r.get("simulado"):
                continue
            total_enviado += 1
            if resposta_invalida(r):
                invalidas += 1
                continue
            total = ler_campo(r["json"], campo_total)
            linha = {"campo": campo, "valor_enviado": valor, "status": r["status"],
                     "total_na_resposta": total, "trecho": mascarar(r["texto"])}
            evidencias.append(linha)
            if not deu_certo(r) or parece_recusa(r):
                continue
            if total is not None and total < preco_real - 0.001:
                achados.append(("VULNERAVEL", linha))
            elif total is None:
                achados.append(("SUSPEITO", linha))
    if enviador.simular:
        return simulado("preco")
    return consolidar(
        "preco", achados, evidencias,
        vulneravel=("CRÍTICO", "O servidor aceitou um preço ou quantidade adulterados e o total caiu. "
                               "Qualquer pessoa pode comprar pagando quanto quiser."),
        suspeito=("ALTO", "O servidor respondeu 'ok' para um preço adulterado, mas a resposta não mostra o total. "
                          "Confirme olhando o pedido criado no painel ou no gateway de pagamento."),
        protegido="O servidor recusou ou ignorou todos os preços adulterados.",
        invalidas=invalidas, total=total_enviado)


def testar_troca_de_produto(enviador, cfg):
    preco_real = float(cfg["preco_real"])
    controle = enviador.enviar(metodo(cfg), cfg["caminho"], cfg["corpo"], cfg.get("formato"), extras(cfg))
    problema = problema_no_controle(controle)
    if problema:
        return nao_testado("troca_de_produto", problema)
    total_normal = ler_campo(controle["json"], cfg.get("campo_total_resposta"))
    if not controle.get("simulado") and total_normal is not None and abs(total_normal - preco_real) > 0.01:
        return nao_testado("troca_de_produto", f"o pedido normal custou {total_normal}, mas a ficha diz "
                                               f"preco_real={preco_real}. Confira a unidade do preço.")
    corpo = trocar_campo(cfg["corpo"], cfg["campo_produto"], cfg["id_produto_barato"])
    r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), extras(cfg))
    if r.get("simulado"):
        return simulado("troca_de_produto")
    if resposta_invalida(r):
        return nao_testado("troca_de_produto", "o pedido do ataque ficou sem resposta válida.")
    total = ler_campo(r["json"], cfg.get("campo_total_resposta"))
    entregue = r["texto"].find(str(cfg.get("marca_do_produto_caro", "\0"))) >= 0
    ev = [{"status": r["status"], "total": total, "trecho": mascarar(r["texto"])}]
    if deu_certo(r) and not parece_recusa(r) and entregue and total is not None and total < preco_real - 0.001:
        return resultado("troca_de_produto", "VULNERAVEL", "CRÍTICO",
                         "Mandando o ID do produto barato, o pedido saiu com o produto caro pelo preço do barato.", ev)
    if not deu_certo(r) or parece_recusa(r):
        return resultado("troca_de_produto", "PROTEGIDO", "-", "Troca recusada pelo servidor.", ev)
    if total is not None and total >= preco_real - 0.001:
        return resultado("troca_de_produto", "PROTEGIDO", "-", "O servidor cobrou o preço cheio do produto caro.", ev)
    return resultado("troca_de_produto", "INCONCLUSIVO", "MÉDIO",
                     "O servidor aceitou a troca; confira no pedido criado qual produto foi liberado e por quanto.", ev)


def testar_cupom_falso(enviador, cfg):
    controle_corpo = preencher_modelo(cfg["corpo"], {"CUPOM": cfg.get("cupom_valido", ""), "N": 0})
    controle = enviador.enviar(metodo(cfg), cfg["caminho"], controle_corpo, cfg.get("formato"), extras(cfg))
    problema = problema_no_controle(controle, exigir_sucesso=bool(cfg.get("cupom_valido")))
    if problema:
        return nao_testado("cupom_falso", problema)
    codigos = [f"FALSO{secrets.token_hex(3).upper()}", "TESTE100", "ADMIN", "100OFF", "' OR '1'='1"]
    achados, evidencias, invalidas, enviados = [], [], 0, 0
    total_sem_cupom = cfg.get("total_sem_cupom")
    for codigo in codigos:
        corpo = preencher_modelo(cfg["corpo"], {"CUPOM": codigo, "N": 0})
        r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), extras(cfg))
        if r.get("simulado"):
            continue
        enviados += 1
        if resposta_invalida(r):
            invalidas += 1
            continue
        total = ler_campo(r["json"], cfg.get("campo_total_resposta"))
        linha = {"cupom": codigo, "status": r["status"], "total": total, "trecho": mascarar(r["texto"])}
        evidencias.append(linha)
        if not deu_certo(r) or parece_recusa(r):
            continue
        if total is not None and total_sem_cupom is not None and total < float(total_sem_cupom) - 0.001:
            achados.append(("VULNERAVEL", linha))
        else:
            achados.append(("SUSPEITO", linha))
    if enviador.simular:
        return simulado("cupom_falso")
    return consolidar(
        "cupom_falso", achados, evidencias,
        vulneravel=("CRÍTICO", "Um cupom inventado deu desconto de verdade."),
        suspeito=("MÉDIO", "Um cupom inventado foi respondido como 'ok', sem mensagem de erro. Confira se o desconto entrou."),
        protegido="Todos os cupons inventados foram recusados.",
        invalidas=invalidas, total=enviados)


def testar_cupom_repetido(enviador, cfg):
    repeticoes = int(cfg.get("repeticoes", 5))
    totais, evidencias = [], []
    for i in range(repeticoes):
        corpo = preencher_modelo(cfg["corpo"], {"CUPOM": cfg["cupom_valido"], "N": i})
        r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), extras(cfg))
        if r.get("simulado"):
            continue
        if i == 0:
            problema = problema_no_controle(r)
            if problema:
                return nao_testado("cupom_repetido", "a primeira aplicação do cupom válido (que serve de controle) "
                                                     f"não funcionou: {problema}")
        if resposta_invalida(r):
            return nao_testado("cupom_repetido", "um dos pedidos ficou sem resposta válida no meio do teste.", evidencias)
        total = ler_campo(r["json"], cfg.get("campo_total_resposta"))
        totais.append(total)
        evidencias.append({"tentativa": i + 1, "status": r["status"], "total": total, "trecho": mascarar(r["texto"], 160)})
    if enviador.simular:
        return simulado("cupom_repetido")
    numericos = [t for t in totais if t is not None]
    if len(numericos) >= 2 and min(numericos[1:]) < numericos[0] - 0.001:
        return resultado("cupom_repetido", "VULNERAVEL", "CRÍTICO",
                         "Aplicar o mesmo cupom de novo baixou o preço outra vez. O desconto se acumula.", evidencias)
    if len(numericos) >= 2:
        return resultado("cupom_repetido", "PROTEGIDO", "-", "O total ficou igual nas repetições.", evidencias)
    return resultado("cupom_repetido", "INCONCLUSIVO", "MÉDIO",
                     "A resposta não traz o total; confira o carrinho manualmente.", evidencias)


def aceito(r):
    return r and deu_certo(r) and not parece_recusa(r)


def testar_cupom_reuso(enviador, cfg):
    """Mesmo cupom de uso único em pedidos SEGUIDOS (um depois do outro)."""
    pedidos = int(cfg.get("pedidos", 3))
    limite = int(cfg.get("limite_de_usos", 1))
    respostas = []
    for i in range(pedidos):
        corpo = preencher_modelo(cfg["corpo"], {"CUPOM": cfg["cupom_uso_unico"], "N": i})
        r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), extras(cfg))
        if r.get("simulado"):
            continue
        if i == 0:
            problema = problema_no_controle(r)
            if problema:
                return nao_testado("cupom_reuso", "o primeiro uso do cupom de teste (que serve de controle) não foi "
                                                  f"aceito: {problema} Se ele já foi gasto, crie um cupom novo.")
        respostas.append(r)
    if enviador.simular:
        return simulado("cupom_reuso")
    invalidas = sum(1 for r in respostas if resposta_invalida(r))
    aceitos = sum(1 for r in respostas if aceito(r))
    evidencias = [{"pedidos": pedidos, "aceitos": aceitos, "limite_de_usos": limite,
                   "status_recebidos": [r["status"] for r in respostas]}]
    if aceitos > limite:
        return resultado("cupom_reuso", "VULNERAVEL", "CRÍTICO",
                         f"O cupom podia ser usado {limite} vez(es), mas {aceitos} pedidos seguidos foram aceitos com ele.",
                         evidencias)
    if invalidas:
        return nao_testado("cupom_reuso", f"{invalidas} pedido(s) ficaram sem resposta válida.", evidencias)
    return resultado("cupom_reuso", "PROTEGIDO", "-", f"Só {aceitos} de {pedidos} pedidos seguidos foram aceitos.",
                     evidencias)


def testar_cupom_corrida(enviador, cfg):
    """Dispara N requisições ao MESMO TEMPO usando um cupom de uso limitado."""
    simultaneas = int(cfg.get("simultaneas", 20))
    limite = int(cfg.get("limite_de_usos", 1))
    # controle que NÃO gasta o cupom: um código inexistente só confirma que o servidor e o login respondem
    corpo_controle = preencher_modelo(cfg["corpo"], {"CUPOM": f"CONTROLE-{secrets.token_hex(4).upper()}", "N": "controle"})
    controle = enviador.enviar(metodo(cfg), cfg["caminho"], corpo_controle, cfg.get("formato"), extras(cfg))
    problema = problema_no_controle(controle, exigir_sucesso=False)
    if problema:
        return nao_testado("cupom_corrida", problema)
    respostas = [None] * simultaneas
    largada = threading.Barrier(simultaneas)
    cabecalhos = extras(cfg)

    def disparar(indice):
        corpo = preencher_modelo(cfg["corpo"], {"CUPOM": cfg["cupom_uso_unico"], "N": indice})
        try:
            largada.wait(timeout=10)
        except threading.BrokenBarrierError:
            pass
        respostas[indice] = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), cabecalhos)

    linhas = [threading.Thread(target=disparar, args=(i,)) for i in range(simultaneas)]
    for linha in linhas:
        linha.start()
    for linha in linhas:
        linha.join()
    if enviador.simular:
        return simulado("cupom_corrida")
    aceitas = [r for r in respostas if aceito(r)]
    invalidas = sum(1 for r in respostas if r is None or resposta_invalida(r))
    evidencias = [{"enviadas": simultaneas, "aceitas": len(aceitas), "limite_de_usos": limite,
                   "sem_resposta_valida": invalidas, "status_recebidos": sorted({r["status"] for r in respostas if r})}]
    if len(aceitas) > limite:
        return resultado("cupom_corrida", "VULNERAVEL", "CRÍTICO",
                         f"O cupom podia ser usado {limite} vez(es), mas {len(aceitas)} pedidos simultâneos foram aceitos. "
                         "Quem dispara vários pedidos ao mesmo tempo usa o cupom quantas vezes quiser.", evidencias)
    if invalidas * 2 > simultaneas:
        return nao_testado("cupom_corrida", "mais da metade dos pedidos simultâneos ficou sem resposta válida.", evidencias)
    if not aceitas:
        return nao_testado("cupom_corrida", "nenhum pedido foi aceito — o cupom de teste já estava gasto ou a ficha "
                                            "está errada. Crie um cupom de uso único novo e repita.", evidencias)
    return resultado("cupom_corrida", "PROTEGIDO", "-",
                     f"Só {len(aceitas)} de {simultaneas} pedidos simultâneos foram aceitos.", evidencias)


# ---------------------------------------------------------------- injeção

ERROS_DE_BANCO = re.compile(
    r"SQL syntax|mysql_|ORA-\d{5}|PostgreSQL.*ERROR|pg_query|SQLite|SQLSTATE|syntax error at or near|"
    r"unterminated quoted string|Unclosed quotation mark|MongoError|MongoServerError|CastError|\$where", re.I)
CHAVES_DE_SESSAO = re.compile(r'"(access_token|token|jwt|session|sessionId|refresh_token|id_token)"\s*:', re.I)


def semelhantes(a, b):
    if a["status"] != b["status"]:
        return False
    return abs(len(a["texto"]) - len(b["texto"])) <= max(20, int(0.05 * max(len(a["texto"]), len(b["texto"]))))


def testar_injecao(enviador, cfg):
    marca = "chx" + secrets.token_hex(4)
    xss = [f'"><script>alert("{marca}")</script>', f"<img src=x onerror=alert('{marca}')>",
           f"javascript:alert('{marca}')"]
    sql = ["' OR '1'='1' -- ", "admin'-- ", "\" OR \"\"=\""]
    nosql = [{"$ne": None}, {"$gt": ""}]
    eh_login = bool(cfg.get("eh_login", False))
    formato = cfg.get("formato") or enviador.formato_padrao
    corpo_base = preencher_modelo(cfg.get("corpo"), cfg.get("valores_normais", {})) if cfg.get("corpo") is not None else None
    parametros_base = dict(cfg.get("parametros_de_endereco") or {})
    cabecalhos_base = extras(cfg)

    def pedir(corpo=corpo_base, parametros=None, cabecalhos=None):
        return enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"),
                               {**cabecalhos_base, **(cabecalhos or {})}, parametros or parametros_base or None)

    referencia = pedir()
    problema = problema_no_controle(referencia, exigir_sucesso=False, recusa_de_login_e_normal=eh_login)
    if problema:
        return nao_testado("injecao", problema)

    alvos = [("corpo", c) for c in cfg.get("campos", [])]
    alvos += [("endereco", p) for p in parametros_base]
    alvos += [("cabecalho", h) for h in cfg.get("cabecalhos_para_testar", [])]

    def com_carga(alvo, carga):
        tipo, nome = alvo
        if tipo == "corpo":
            return pedir(corpo=trocar_campo(corpo_base, nome, carga))
        if tipo == "endereco":
            return pedir(parametros={**parametros_base, nome: carga})
        return pedir(cabecalhos={nome: str(carga)})

    def valor_normal(alvo):
        tipo, nome = alvo
        if tipo == "corpo":
            return str(ler_valor(corpo_base, nome) or "")
        if tipo == "endereco":
            return str(parametros_base.get(nome, ""))
        return ""

    achados, evidencias, invalidas, enviados, ecos_em_dados = [], [], 0, 0, []
    for alvo in alvos:
        tentativas = [("xss", p) for p in xss] + [("sql", p) for p in sql]
        if alvo[0] == "corpo" and formato == "json":
            tentativas += [("nosql", p) for p in nosql]
        for tipo, carga in tentativas:
            r = com_carga(alvo, carga)
            if r.get("simulado"):
                continue
            enviados += 1
            if r["status"] == -1 or r.get("redirecionamento_bloqueado"):
                invalidas += 1
                continue
            linha = {"onde": f"{alvo[0]}:{alvo[1]}", "tipo": tipo, "carga": carga, "status": r["status"],
                     "trecho": mascarar(r["texto"], 200)}
            refletida = tipo == "xss" and isinstance(carga, str) and carga in r["texto"]
            if refletida and eh_pagina(r):
                achados.append(("VULNERAVEL", {**linha, "motivo": "script devolvido numa PÁGINA sem ser neutralizado (XSS refletido)"}))
            elif refletida:
                ecos_em_dados.append(linha["onde"])
            elif ERROS_DE_BANCO.search(r["texto"]) and not ERROS_DE_BANCO.search(referencia["texto"]):
                achados.append(("VULNERAVEL", {**linha, "motivo": "mensagem de erro do banco de dados vazou — a carga chegou na consulta"}))
            elif eh_login and tipo in ("sql", "nosql") and deu_certo(r) and not deu_certo(referencia) \
                    and CHAVES_DE_SESSAO.search(r["texto"]):
                achados.append(("VULNERAVEL", {**linha, "motivo": "login aceito sem senha certa (bypass de autenticação)"}))
            elif r["status"] >= 500 and referencia["status"] < 500:
                achados.append(("SUSPEITO", {**linha, "motivo": "servidor quebrou (erro 500) com a carga — tratar entrada"}))
            evidencias.append(linha)

        # SQL injection cega: condição verdadeira devolve o normal; condição falsa muda a resposta
        if alvo[0] in ("corpo", "endereco") and not enviador.simular:
            normal = valor_normal(alvo)
            pares = [(normal + "' AND '1'='1", normal + "' AND '1'='2")]
            if re.fullmatch(r"-?\d+", normal):
                pares.append((normal + " AND 1=1", normal + " AND 1=2"))
            for verdadeira, falsa in pares:
                rv, rf, rv2 = com_carga(alvo, verdadeira), com_carga(alvo, falsa), com_carga(alvo, verdadeira)
                enviados += 3
                if semelhantes(rv, referencia) and semelhantes(rv2, referencia) and not semelhantes(rf, referencia):
                    achados.append(("SUSPEITO", {"onde": f"{alvo[0]}:{alvo[1]}", "tipo": "sql_cego",
                                                 "carga": [verdadeira, falsa],
                                                 "status": [rv["status"], rf["status"]],
                                                 "tamanho": [len(rv["texto"]), len(rf["texto"])],
                                                 "motivo": "a resposta muda conforme uma condição verdadeira ou falsa "
                                                           "colada no campo (sinal de SQL injection cega)"}))
    if enviador.simular:
        return simulado("injecao")
    protegido = ("Nenhuma carga foi refletida numa página, nenhum erro de banco novo vazou, nenhum login foi burlado "
                 "e as condições verdadeiro/falso não mudaram a resposta. Isso cobre XSS REFLETIDO; XSS ARMAZENADO "
                 "(comentário que aparece para outros) precisa de conferência na página onde o dado é exibido.")
    if ecos_em_dados:
        protegido += (f" Observação: {', '.join(sorted(set(ecos_em_dados)))} devolve o texto recebido como DADO (não "
                      "página). Isso não é XSS por si só; vira XSS se a tela inserir esse dado como HTML.")
    return consolidar(
        "injecao", achados, evidencias[:12],
        vulneravel=("CRÍTICO", "Um texto malicioso digitado no formulário foi executado ou chegou no banco de dados."),
        suspeito=("ALTO", "O servidor reagiu de um jeito que indica que o texto malicioso chegou onde não devia "
                          "(erro 500 ou resposta que muda com verdadeiro/falso). Não prova a invasão; trate a entrada."),
        protegido=protegido, invalidas=invalidas, total=enviados)


# ---------------------------------------------------------------- login

SINAIS_DE_BLOQUEIO = re.compile(
    r"too many|rate.?limit|muitas tentativas|tente novamente|try again|aguarde|captcha|bloquead|locked|"
    r"temporarily|temporariamente|demasiad|slow down|retry later", re.I)


def foi_bloqueado(r):
    return r["status"] in (423, 429) or "retry-after" in r.get("cabecalhos", {}) or \
        bool(SINAIS_DE_BLOQUEIO.search(r.get("texto", "")))


def testar_limite_de_tentativas(enviador, cfg):
    tentativas = int(cfg.get("tentativas", 30))
    status, bloqueou = [], False
    for i in range(tentativas):
        corpo = preencher_modelo(cfg["corpo"], {"SENHA": f"senha-errada-{i}-{secrets.token_hex(2)}", "N": i})
        r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"), extras(cfg))
        if r.get("simulado"):
            continue
        if i == 0:
            problema = problema_no_controle(r, exigir_sucesso=False, recusa_de_login_e_normal=True)
            if problema:
                return nao_testado("limite_de_tentativas", problema)
        if r["status"] == -1:
            return nao_testado("limite_de_tentativas", "o servidor parou de responder no meio do teste.",
                               [{"tentativas_feitas": len(status)}])
        status.append(r["status"])
        if foi_bloqueado(r):
            bloqueou = True
            break
    if enviador.simular or not status:
        return simulado("limite_de_tentativas")
    ev = [{"tentativas_feitas": len(status), "status_recebidos": sorted(set(status))}]
    aviso = " Atenção: o usuário de teste pode ter ficado bloqueado por alguns minutos."
    if not bloqueou:
        return resultado("limite_de_tentativas", "VULNERAVEL", "ALTO",
                         f"{len(status)} senhas erradas seguidas e nenhum bloqueio. Um robô pode testar milhares de "
                         "senhas." + aviso, ev)
    # o bloqueio existe: ele cai se o atacante disser que é outro IP?
    contornou = []
    for k in range(3):
        ip = f"203.0.113.{10 + k}"
        corpo = preencher_modelo(cfg["corpo"], {"SENHA": f"senha-errada-ip-{k}-{secrets.token_hex(2)}", "N": 100 + k})
        r = enviador.enviar(metodo(cfg), cfg["caminho"], corpo, cfg.get("formato"),
                            {**extras(cfg), "X-Forwarded-For": ip, "X-Real-IP": ip})
        if r["status"] != -1 and not foi_bloqueado(r):
            contornou.append({"ip_informado": ip, "status": r["status"]})
    ev.append({"teste_de_contorno": contornou or "o bloqueio continuou ao trocar o IP informado"})
    if contornou:
        return resultado("limite_de_tentativas", "VULNERAVEL", "ALTO",
                         f"O login bloqueia depois de {len(status)} tentativas, mas o bloqueio é contornado trocando o "
                         "cabeçalho X-Forwarded-For: o servidor acredita no IP que o próprio atacante informa." + aviso, ev)
    return resultado("limite_de_tentativas", "PROTEGIDO", "-",
                     f"Bloqueou após {len(status)} tentativas, e trocar o IP informado não liberou." + aviso, ev)


# ---------------------------------------------------------------- acesso e pagamento confirmado

def testar_pagina_de_obrigado(enviador, cfg):
    marca = cfg["marca_de_acesso"]
    controle = enviador.enviar("GET", cfg["caminho_de_controle"], None, None, extras(cfg))
    problema = problema_no_controle(controle)
    if problema:
        return nao_testado("pagina_de_obrigado", problema)
    if not controle.get("simulado") and marca in controle["texto"]:
        return nao_testado("pagina_de_obrigado", "o pedido de teste já aparece liberado SEM o truque. "
                                                 "Use um pedido que ainda NÃO foi pago.")
    r = enviador.enviar("GET", cfg["caminho"], None, None, extras(cfg))
    if r.get("simulado"):
        return simulado("pagina_de_obrigado")
    if resposta_invalida(r):
        return nao_testado("pagina_de_obrigado", "o pedido do ataque ficou sem resposta válida.")
    ev = [{"status": r["status"], "trecho": mascarar(r["texto"])}]
    if deu_certo(r) and marca in r["texto"]:
        return resultado("pagina_de_obrigado", "VULNERAVEL", "CRÍTICO",
                         "A página de obrigado liberou o acesso só por causa do endereço, sem pagamento. "
                         "Qualquer pessoa que descobrir o endereço entra de graça.", ev)
    return resultado("pagina_de_obrigado", "PROTEGIDO", "-",
                     "Mudar o endereço da página de obrigado não liberou o acesso.", ev)


def estado_atual(enviador, cfg_verificacao, cabecalhos):
    r = enviador.enviar("GET", cfg_verificacao["caminho"], None, None, cabecalhos)
    return r, ler_valor(r["json"], cfg_verificacao["campo"])


def testar_webhook_falso(enviador, cfg):
    verificacao = cfg.get("verificacao")
    cabecalhos_conta = resolver_cabecalhos(cfg.get("cabecalhos_da_verificacao")) if cfg.get("cabecalhos_da_verificacao") else {}
    if verificacao:
        r0, antes = estado_atual(enviador, verificacao, cabecalhos_conta)
        problema = problema_no_controle(r0)
        if problema:
            return nao_testado("webhook_falso", f"a consulta do pedido (controle) falhou: {problema}")
        if not r0.get("simulado") and str(antes) == str(verificacao["valor_quando_pago"]):
            return nao_testado("webhook_falso", "o pedido de teste já consta como pago. Use um pedido pendente.")
    r = enviador.enviar("POST", cfg["caminho"], cfg.get("corpo"), cfg.get("formato"),
                        resolver_cabecalhos(cfg.get("cabecalhos")), corpo_bruto=cfg.get("corpo_bruto"))
    if r.get("simulado"):
        return simulado("webhook_falso")
    if r["status"] == -1:
        return nao_testado("webhook_falso", "o endereço do webhook não respondeu.")
    ev = [{"status_do_webhook": r["status"], "trecho": mascarar(r["texto"], 160)}]
    if verificacao:
        r1, depois = estado_atual(enviador, verificacao, cabecalhos_conta)
        ev.append({"estado_depois": depois})
        if str(depois) == str(verificacao["valor_quando_pago"]):
            return resultado("webhook_falso", "VULNERAVEL", "CRÍTICO",
                             "Um aviso de pagamento FALSO (sem assinatura válida) foi aceito e o pedido virou pago. "
                             "Qualquer pessoa pode liberar produto sem pagar.", ev)
        return resultado("webhook_falso", "PROTEGIDO", "-",
                         "O aviso de pagamento falso não mudou o pedido.", ev)
    if deu_certo(r) and not parece_recusa(r):
        return resultado("webhook_falso", "SUSPEITO", "ALTO",
                         "O servidor respondeu 'ok' a um aviso de pagamento falso. Confira no painel se o pedido "
                         "mudou para pago (ou preencha 'verificacao' na ficha para o script conferir).", ev)
    return resultado("webhook_falso", "PROTEGIDO", "-", "O aviso de pagamento falso foi recusado.", ev)


def testar_webhook_repetido(enviador, cfg):
    verificacao = cfg.get("verificacao")
    if not verificacao:
        return nao_testado("webhook_repetido", "a ficha precisa de 'verificacao': um endereço que mostre o efeito do "
                                               "pagamento (créditos, acessos, comissões) para contar se somou duas vezes.")
    cabecalhos_conta = resolver_cabecalhos(cfg.get("cabecalhos_da_verificacao")) if cfg.get("cabecalhos_da_verificacao") else {}
    r0, antes = estado_atual(enviador, verificacao, cabecalhos_conta)
    problema = problema_no_controle(r0)
    if problema:
        return nao_testado("webhook_repetido", f"a consulta do efeito (controle) falhou: {problema}")

    def reenviar():
        return enviador.enviar("POST", cfg["caminho"], cfg.get("corpo"), cfg.get("formato"),
                               resolver_cabecalhos(cfg.get("cabecalhos")), corpo_bruto=cfg.get("corpo_bruto"))

    primeiro = reenviar()
    if primeiro.get("simulado"):
        for _ in range(int(cfg.get("repeticoes", 3)) - 1):
            reenviar()
        return simulado("webhook_repetido")
    if not deu_certo(primeiro):
        return nao_testado("webhook_repetido", f"o servidor recusou o aviso ORIGINAL (código {primeiro['status']}). "
                                               "A assinatura capturada pode ter expirado: capture um aviso novo no sandbox.")
    _, depois_do_primeiro = estado_atual(enviador, verificacao, cabecalhos_conta)
    a, b = ler_numero(antes), ler_numero(depois_do_primeiro)
    if a is None or b is None or b == a:
        return nao_testado("webhook_repetido", "o primeiro aviso não teve efeito visível na 'verificacao'. "
                                               "Confira o campo indicado ou use um evento ainda não processado.")
    for _ in range(int(cfg.get("repeticoes", 3)) - 1):
        reenviar()
    _, no_fim = estado_atual(enviador, verificacao, cabecalhos_conta)
    c = ler_numero(no_fim)
    ev = [{"antes": a, "depois_do_primeiro": b, "depois_das_repeticoes": c}]
    if c is not None and c > b:
        return resultado("webhook_repetido", "VULNERAVEL", "CRÍTICO",
                         "O mesmo aviso de pagamento, reenviado, foi processado de novo: o efeito somou outra vez "
                         "(acesso, crédito ou comissão em dobro). Os gateways reenviam avisos de propósito.", ev)
    return resultado("webhook_repetido", "PROTEGIDO", "-", "Reenviar o mesmo aviso não repetiu o efeito.", ev)


def testar_idor(enviador, cfg):
    def abrir(identificador):
        caminho = preencher_modelo(cfg["caminho"], {"ID": identificador})
        return enviador.enviar(metodo(cfg, "GET"), caminho, None, cfg.get("formato"), extras(cfg))

    proprio = abrir(cfg["id_proprio"])
    problema = problema_no_controle(proprio)
    if problema:
        return nao_testado("idor", f"o seu PRÓPRIO registro não abriu (controle): {problema}")
    achados, evidencias = [], []
    for outro in cfg["ids_de_outros"]:
        r = abrir(outro)
        if r.get("simulado"):
            continue
        linha = {"id": outro, "status": r["status"], "trecho": mascarar(r["texto"], 200)}
        evidencias.append(linha)
        if not aceito(r) or r["texto"] == proprio["texto"]:
            continue
        marca = cfg.get("marca_de_outro")
        if marca and marca in r["texto"]:
            achados.append(("VULNERAVEL", linha))
        elif not marca:
            achados.append(("SUSPEITO", linha))
    if enviador.simular:
        return simulado("idor")
    return consolidar(
        "idor", achados, evidencias,
        vulneravel=("CRÍTICO", "Trocando o número no endereço, apareceu o dado de outra pessoa. Qualquer cliente "
                               "logado consegue ver (ou alterar) pedidos e contas alheios."),
        suspeito=("ALTO", "O registro de outra pessoa abriu com sucesso. Confira o conteúdo: se for o dado dela, "
                          "é vazamento."),
        protegido="Os registros de outras pessoas não abriram.")


TESTES = {
    "preco": testar_preco,
    "troca_de_produto": testar_troca_de_produto,
    "cupom_falso": testar_cupom_falso,
    "cupom_repetido": testar_cupom_repetido,
    "cupom_reuso": testar_cupom_reuso,
    "cupom_corrida": testar_cupom_corrida,
    "injecao": testar_injecao,
    "limite_de_tentativas": testar_limite_de_tentativas,
    "pagina_de_obrigado": testar_pagina_de_obrigado,
    "webhook_falso": testar_webhook_falso,
    "webhook_repetido": testar_webhook_repetido,
    "idor": testar_idor,
}

FICHA_MODELO = {
    "_leia_me": "Preencha com os caminhos REAIS do seu sistema de TESTE. Apague os testes que não se aplicam. "
                "{{CUPOM}}, {{SENHA}}, {{N}} e {{ID}} são trocados automaticamente ({{N}} = número da tentativa, "
                "útil para criar um carrinho/pedido novo a cada envio). Valores de preço na MESMA unidade da API "
                "(se a API usa centavos, 49700 = R$ 497). O cookie NÃO fica escrito aqui: 'env:COOKIE_DE_TESTE' "
                "lê da variável de ambiente (export COOKIE_DE_TESTE='sessao=...') e 'arquivo:~/cookie.txt' lê de um arquivo.",
    "base_url": "http://localhost:3000",
    "formato_padrao": "json",
    "cabecalhos": {"Cookie": "env:COOKIE_DE_TESTE"},
    "testes": {
        "preco": {
            "metodo": "POST", "caminho": "/api/checkout",
            "corpo": {"produto_id": "curso-x", "quantidade": 1, "preco": 497},
            "campos_de_preco": ["preco"], "campos_de_quantidade": ["quantidade"],
            "preco_real": 497, "campo_total_resposta": "pedido.total",
        },
        "troca_de_produto": {
            "metodo": "POST", "caminho": "/api/checkout",
            "corpo": {"produto_id": "curso-x", "price_id": "price_caro"},
            "campo_produto": "price_id", "id_produto_barato": "price_ebook_barato",
            "preco_real": 497, "campo_total_resposta": "pedido.total", "marca_do_produto_caro": "curso-x",
        },
        "cupom_falso": {
            "metodo": "POST", "caminho": "/api/carrinho/cupom",
            "corpo": {"carrinho_id": "carrinho-teste", "codigo": "{{CUPOM}}"},
            "total_sem_cupom": 497, "campo_total_resposta": "carrinho.total",
        },
        "cupom_repetido": {
            "metodo": "POST", "caminho": "/api/carrinho/cupom",
            "corpo": {"carrinho_id": "carrinho-teste-2", "codigo": "{{CUPOM}}"},
            "cupom_valido": "BLACK50", "repeticoes": 5, "campo_total_resposta": "carrinho.total",
        },
        "cupom_reuso": {
            "metodo": "POST", "caminho": "/api/checkout",
            "corpo": {"produto_id": "curso-x", "codigo": "{{CUPOM}}", "pedido_ref": "reuso-{{N}}"},
            "cupom_uso_unico": "CUPOM-UNICO-SEQ", "limite_de_usos": 1, "pedidos": 3,
        },
        "cupom_corrida": {
            "metodo": "POST", "caminho": "/api/checkout",
            "corpo": {"produto_id": "curso-x", "codigo": "{{CUPOM}}", "pedido_ref": "corrida-{{N}}"},
            "cupom_uso_unico": "CUPOM-UNICO-TESTE", "limite_de_usos": 1, "simultaneas": 20,
        },
        "injecao": {
            "metodo": "POST", "caminho": "/api/login", "eh_login": True,
            "corpo": {"email": "{{EMAIL}}", "senha": "{{SENHA}}"},
            "valores_normais": {"EMAIL": "naoexiste@teste.com", "SENHA": "senha-errada"},
            "campos": ["email", "senha"],
            "_opcional": "parametros_de_endereco: {\"q\": \"curso\"} testa ?q=; cabecalhos_para_testar: [\"X-Origem\"]",
        },
        "limite_de_tentativas": {
            "metodo": "POST", "caminho": "/api/login",
            "corpo": {"email": "usuario-de-teste@teste.com", "senha": "{{SENHA}}"},
            "tentativas": 30,
        },
        "pagina_de_obrigado": {
            "caminho": "/obrigado?pedido=PEDIDO-NAO-PAGO&status=approved",
            "caminho_de_controle": "/obrigado?pedido=PEDIDO-NAO-PAGO",
            "marca_de_acesso": "Acessar área de membros",
        },
        "webhook_falso": {
            "caminho": "/api/webhooks/pagamento",
            "corpo": {"evento": "payment.approved", "pedido": "PEDIDO-PENDENTE"},
            "cabecalhos": {"X-Assinatura": "assinatura-inventada"},
            "verificacao": {"caminho": "/api/pedidos/PEDIDO-PENDENTE", "campo": "pedido.status",
                            "valor_quando_pago": "pago"},
        },
        "webhook_repetido": {
            "_leia_me": "Cole o aviso REAL capturado no sandbox do gateway (corpo exato e cabeçalho de assinatura).",
            "caminho": "/api/webhooks/pagamento",
            "corpo_bruto": "{\"id\":\"evt_do_sandbox\",\"type\":\"payment.approved\"}",
            "cabecalhos": {"X-Assinatura": "env:ASSINATURA_CAPTURADA"},
            "repeticoes": 3,
            "verificacao": {"caminho": "/api/minha-conta", "campo": "creditos"},
        },
        "idor": {
            "caminho": "/api/pedidos/{{ID}}", "id_proprio": "MEU-PEDIDO",
            "ids_de_outros": ["PEDIDO-DE-OUTRO-USUARIO-DE-TESTE"], "marca_de_outro": "email-do-outro@teste.com",
        },
    },
}


ROTULOS = {"VULNERAVEL": "🔴 VULNERÁVEL", "SUSPEITO": "🟡 SUSPEITO", "PROTEGIDO": "🟢 PROTEGIDO",
           "INCONCLUSIVO": "⚪ INCONCLUSIVO", "NAO_TESTADO": "⚪ NÃO FOI POSSÍVEL TESTAR", "SIMULADO": "⚪ SIMULADO",
           "ERRO": "⚫ ERRO"}


def escrever_relatorio(resultados, pasta, base_url):
    pasta.mkdir(parents=True, exist_ok=True)
    (pasta / "resultado-modo-c.json").write_text(json.dumps(resultados, ensure_ascii=False, indent=2))
    linhas = ["# Modo C — Testes ativos\n", f"Alvo: `{base_url}`  ", f"Data: {time.strftime('%Y-%m-%d %H:%M')}\n",
              "| Teste | Resultado | Severidade | O que significa |", "|---|---|---|---|"]
    for r in resultados:
        linhas.append(f"| {r['teste']} | {ROTULOS.get(r['veredito'], r['veredito'])} | {r['severidade']} | {r['explicacao']} |")
    pendentes = [r for r in resultados if r["veredito"] in ("NAO_TESTADO", "ERRO", "INCONCLUSIVO")]
    if pendentes:
        linhas.append("\n## Não foi possível testar\n")
        linhas.append("Estes testes NÃO provam que o sistema está protegido. Resolva o motivo e rode de novo:\n")
        linhas += [f"- **{r['teste']}** — {r['explicacao']}" for r in pendentes]
    linhas.append("\n## Evidências\n")
    for r in resultados:
        linhas.append(f"### {r['teste']} — {r['veredito']}\n```json\n{json.dumps(r['evidencias'], ensure_ascii=False, indent=2)[:3000]}\n```\n")
    (pasta / "resultado-modo-c.md").write_text("\n".join(linhas))
    return pasta / "resultado-modo-c.md"


def main():
    p = argparse.ArgumentParser(description="MODO C — testes ativos (só ambiente de teste)")
    p.add_argument("--ficha", help="arquivo JSON com a ficha de teste")
    p.add_argument("--modelo", action="store_true", help="imprime uma ficha de exemplo")
    p.add_argument("--simular", action="store_true", help="mostra as requisições sem enviar")
    p.add_argument("--somente", help="lista de testes separados por vírgula")
    p.add_argument("--saida", default="relatorio-seguranca-modo-c", help="pasta do relatório")
    p.add_argument("--max-requisicoes", type=int, default=400)
    p.add_argument("--pausa", type=float, default=0.0, help="segundos entre requisições sequenciais")
    p.add_argument("--confirmo-teste", metavar="HOST",
                   help="host exato que o DONO confirmou por escrito ser o ambiente de TESTE dele")
    p.add_argument("--autorizo-producao", metavar="HOST", help="host exato, só com autorização escrita do dono")
    p.add_argument("--reprovar-em-suspeita", action="store_true", help="código de saída 1 também para SUSPEITO")
    a = p.parse_args()

    if a.modelo:
        print(json.dumps(FICHA_MODELO, ensure_ascii=False, indent=2))
        return 0
    if not a.ficha:
        p.error("informe --ficha (ou --modelo para gerar uma)")

    ficha = json.loads(Path(a.ficha).read_text())
    base_url = ficha["base_url"]
    host = (urllib.parse.urlparse(base_url).hostname or "").lower()
    if not endereco_liberado_sem_confirmacao(host):
        if a.autorizo_producao == host:
            print(f"⚠️  Rodando contra '{host}' com autorização explícita de PRODUÇÃO.", file=sys.stderr)
        elif a.confirmo_teste == host:
            print(f"ℹ️  Rodando contra '{host}', confirmado pelo dono como ambiente de teste.", file=sys.stderr)
        else:
            dica = (" O nome parece de teste, mas um nome não prova que o sistema é SEU nem que é de teste."
                    if nome_parece_de_teste(host) else "")
            print(f"⛔ BLOQUEADO: '{host}' não é o seu computador nem a sua rede interna.{dica}\n"
                  f"   Estes testes criam pedidos, consomem cupons e disparam alertas.\n"
                  f"   Se o DONO confirmou por escrito que é o ambiente de TESTE dele:  --confirmo-teste {host}\n"
                  f"   Se o DONO autorizou por escrito testar a PRODUÇÃO dele:        --autorizo-producao {host}\n"
                  f"   Nunca teste sistema de outra pessoa ou empresa.", file=sys.stderr)
            return 2

    try:
        cabecalhos = resolver_cabecalhos(ficha.get("cabecalhos"))
    except ErroDeConfiguracao as erro:
        print(f"⛔ Ficha inválida: {erro}", file=sys.stderr)
        return 2
    enviador = Enviador(base_url, cabecalhos, ficha.get("formato_padrao", "json"), a.max_requisicoes, a.simular, a.pausa)
    escolhidos = a.somente.split(",") if a.somente else list(ficha.get("testes", {}).keys())
    resultados = []
    for nome in escolhidos:
        nome = nome.strip()
        if nome.startswith("_") or nome not in ficha.get("testes", {}):
            continue
        if nome not in TESTES:
            print(f"(ignorando teste desconhecido: {nome})", file=sys.stderr)
            continue
        print(f"▶ {nome}", file=sys.stderr)
        cfg = ficha["testes"][nome]
        try:
            resultados.append(TESTES[nome](enviador, cfg))
            metodo_usado = cfg.get("metodo", "GET" if nome in ("pagina_de_obrigado", "idor") else "POST")
            resultados[-1]["alvo"] = f"{metodo_usado} {cfg.get('caminho', '')}"
        except ErroDeConfiguracao as erro:
            resultados.append(resultado(nome, "ERRO", "-", f"Ficha inválida: {erro}", []))
        except Exception as erro:
            resultados.append(resultado(nome, "ERRO", "-", f"Falha ao executar: {erro}", []))
    if a.simular:
        print(f"\nSimulação concluída: {enviador.contador} requisições seriam enviadas.")
        return 0
    caminho = escrever_relatorio(resultados, Path(a.saida), base_url)
    for r in resultados:
        print(f"{r['veredito']:<13} {r['severidade']:<8} {r['teste']}")
    print(f"\nRelatório: {caminho.resolve()}")
    vereditos = {r["veredito"] for r in resultados}
    if "VULNERAVEL" in vereditos or (a.reprovar_em_suspeita and "SUSPEITO" in vereditos):
        return 1
    if vereditos & {"NAO_TESTADO", "ERRO", "INCONCLUSIVO"}:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

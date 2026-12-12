#!/usr/bin/env python3
"""
Loja de treino do MODO C — servidor de teste com falhas plantadas de propósito.

Serve para provar que os scripts da skill enxergam cada golpe:
    --modo vulneravel   cada golpe funciona (o script tem que dizer VULNERAVEL)
    --modo consertada   cada golpe é barrado (o script tem que dizer PROTEGIDO)

Roda só em 127.0.0.1. Só biblioteca padrão. NUNCA use este código como modelo de loja real.

    python3 testes/loja-de-treino.py --modo vulneravel --porta 8901
"""

import argparse
import hashlib
import hmac
import html
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEGREDO_DO_WEBHOOK = b"segredo-de-teste"
COOKIE_VALIDO = "sessao=token-do-aluno"
PRECOS = {"price_caro": 497.0, "price_ebook_barato": 27.0}
PRODUTO_DO_PRECO = {"price_caro": "curso-x", "price_ebook_barato": "ebook-barato"}
CATALOGO = {"curso-x": 497.0, "ebook-barato": 27.0}
USUARIOS = {"aluno@teste.com": "senha-certa-123", "outro@teste.com": "senha-do-outro-456"}


def formatar_brasileiro(valor):
    inteiro, centavos = f"{valor:.2f}".split(".")
    grupos = []
    while len(inteiro) > 3:
        grupos.insert(0, inteiro[-3:])
        inteiro = inteiro[:-3]
    grupos.insert(0, inteiro)
    return ".".join(grupos) + "," + centavos


class Estado:
    def __init__(self):
        self.trava = threading.Lock()
        self.carrinhos = {}
        self.cupons_usados = set()          # loja consertada: uso único global
        self.cupons_usados_por_pedido = set()  # loja vulnerável: (cupom, pedido_ref)
        self.falhas_de_login = {}
        self.falhas_por_ip = {}
        self.eventos_processados = set()
        self.creditos = 0
        self.pedidos = {
            "pedido-nao-pago-1": {"dono": "aluno@teste.com", "status": "pendente", "produto": "curso-x"},
            "pedido-nao-pago-2": {"dono": "aluno@teste.com", "status": "pendente", "produto": "curso-x"},
            "pedido-webhook-3": {"dono": "aluno@teste.com", "status": "pendente", "produto": "curso-x"},
            "pedido-do-aluno": {"dono": "aluno@teste.com", "status": "pago", "produto": "curso-x"},
            "pedido-do-outro": {"dono": "outro@teste.com", "status": "pago", "produto": "curso-x",
                                "email_do_comprador": "outro@teste.com"},
        }


def criar_manipulador(modo, estado):
    vulneravel = modo == "vulneravel"

    class Manipulador(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        # ------------------------------------------------------------ utilidades
        def responder(self, status, corpo, tipo="application/json", cabecalhos=None):
            dados = (json.dumps(corpo, ensure_ascii=False) if tipo == "application/json" else corpo).encode()
            self.send_response(status)
            self.send_header("Content-Type", f"{tipo}; charset=utf-8")
            for chave, valor in (cabecalhos or {}).items():
                self.send_header(chave, valor)
            self.send_header("Content-Length", str(len(dados)))
            self.end_headers()
            self.wfile.write(dados)

        def ler_corpo(self):
            bruto = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            tipo = self.headers.get("Content-Type", "")
            if "json" in tipo:
                try:
                    return bruto, json.loads(bruto or b"{}")
                except ValueError:
                    return bruto, None
            return bruto, {k: v[0] for k, v in urllib.parse.parse_qs(bruto.decode()).items()}

        def logado(self):
            return COOKIE_VALIDO in (self.headers.get("Cookie") or "")

        def pagina(self, titulo, conteudo):
            return (f"<!doctype html><html><head><title>{titulo}</title></head><body>{conteudo}"
                    "<footer>Loja de treino — Banco de dados: SQLite</footer></body></html>")

        # ------------------------------------------------------------ GET
        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            consulta = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}

            if url.path == "/obrigado":
                pedido = estado.pedidos.get(consulta.get("pedido", ""))
                if pedido is None:
                    return self.responder(404, self.pagina("Pedido", "Pedido não encontrado"), "text/html")
                liberado = consulta.get("status") == "approved" if vulneravel else pedido["status"] == "pago"
                texto = "Acesso liberado: área de membros" if liberado else "Aguardando pagamento"
                return self.responder(200, self.pagina("Obrigado", texto), "text/html")

            if url.path.startswith("/api/pedidos/"):
                if not self.logado():
                    return self.responder(401, {"error": "login necessário"})
                pedido = estado.pedidos.get(url.path.rsplit("/", 1)[-1])
                if pedido is None or (not vulneravel and pedido["dono"] != "aluno@teste.com"):
                    return self.responder(404, {"error": "não encontrado"})
                return self.responder(200, {"pedido": pedido, "error": None})

            if url.path == "/api/minha-conta":
                if not self.logado():
                    return self.responder(401, {"error": "login necessário"})
                return self.responder(200, {"creditos": estado.creditos, "error": None})

            if url.path == "/api/busca":
                termo = consulta.get("q", "")
                mostrado = termo if vulneravel else html.escape(termo)
                return self.responder(200, self.pagina("Busca", f"Resultados para: {mostrado}"), "text/html")

            if url.path == "/api/produtos":
                categoria = consulta.get("categoria", "")
                todos = [{"id": k, "preco": v} for k, v in CATALOGO.items()]
                if vulneravel:  # imita um WHERE montado por concatenação
                    if categoria.endswith("' AND '1'='2"):
                        lista = []
                    elif categoria in ("cursos", "cursos' AND '1'='1"):
                        lista = todos
                    else:
                        lista = []
                else:
                    lista = todos if categoria == "cursos" else []
                return self.responder(200, {"produtos": lista, "error": None})

            if url.path == "/redirecionar":
                self.send_response(302)
                self.send_header("Location", "http://site-de-terceiro.invalid/")
                self.end_headers()
                return

            # mini site publicado para o caçador de chaves
            if url.path in ("/site", "/site/"):
                return self.responder(200, "<html><head><script src='/site/app.js'></script></head>"
                                           "<body>loja</body></html>", "text/html")
            if url.path == "/site/app.js":
                return self.responder(200, "const carregar = () => import('/site/chunks/pagamento.js');",
                                      "application/javascript")
            if url.path == "/site/chunks/pagamento.js":
                chave = "sk_live_" + "51ABCDEFGHIJKLMNOPQRSTUVWX"
                return self.responder(200, f"const stripe = '{chave}';", "application/javascript")
            if url.path == "/backup.sql":
                return self.responder(200, "-- MySQL dump\nINSERT INTO usuarios VALUES (1,'a@b.com','hash');",
                                      "text/plain")

            return self.responder(404, self.pagina("404", "Página não encontrada"), "text/html")

        # ------------------------------------------------------------ POST
        def do_POST(self):
            url = urllib.parse.urlparse(self.path)
            bruto, corpo = self.ler_corpo()

            if url.path == "/api/eco":  # API de dados que devolve o que recebeu: NÃO é XSS
                return self.responder(200, {"recebido": corpo, "error": None})

            if url.path == "/contato":
                nome = str((corpo or {}).get("nome", ""))
                mostrado = nome if vulneravel else html.escape(nome)
                return self.responder(200, self.pagina("Contato", f"Obrigado, {mostrado}!"), "text/html")

            if url.path in ("/api/login", "/api/login2"):
                return self.login(corpo or {}, url.path == "/api/login2")

            if url.path == "/api/webhook":
                return self.webhook(bruto, corpo or {})

            if not self.logado():
                return self.responder(401, {"error": "login necessário"})

            if url.path == "/api/checkout":
                return self.checkout(corpo or {})
            if url.path == "/api/carrinho/cupom":
                return self.cupom_no_carrinho(corpo or {})
            return self.responder(404, {"error": "rota desconhecida"})

        def checkout(self, corpo):
            produto = corpo.get("produto_id")
            if produto not in CATALOGO:
                return self.responder(400, {"error": "produto inválido"})
            quantidade = corpo.get("quantidade", 1)
            if vulneravel:
                if "preco" in corpo:
                    preco = float(corpo["preco"])
                elif corpo.get("price_id") in PRECOS:
                    preco = PRECOS[corpo["price_id"]]
                else:
                    preco = CATALOGO[produto]
                total = preco * float(quantidade)
            else:
                if not isinstance(quantidade, int) or isinstance(quantidade, bool) or quantidade < 1:
                    return self.responder(400, {"error": "quantidade inválida"})
                if "price_id" in corpo and PRODUTO_DO_PRECO.get(corpo["price_id"]) != produto:
                    return self.responder(400, {"error": "preço não corresponde ao produto"})
                total = CATALOGO[produto] * quantidade

            codigo = corpo.get("codigo")
            if codigo:
                if codigo not in ("CUPOM-UNICO-TESTE", "UNICO-SEQ-TESTE"):
                    return self.responder(400, {"error": "cupom inválido"})
                if vulneravel:  # confere e marca separado, e por pedido: aceita reuso e corrida
                    chave = (codigo, corpo.get("pedido_ref"))
                    if chave in estado.cupons_usados_por_pedido:
                        return self.responder(400, {"error": "cupom já usado"})
                    time.sleep(0.05)
                    estado.cupons_usados_por_pedido.add(chave)
                else:
                    with estado.trava:
                        if codigo in estado.cupons_usados:
                            return self.responder(400, {"error": "cupom já usado"})
                        estado.cupons_usados.add(codigo)
                total = total * 0.5
            return self.responder(200, {"pedido": {"total": round(total, 2), "produto": produto}, "error": None})

        def cupom_no_carrinho(self, corpo):
            carrinho = estado.carrinhos.setdefault(corpo.get("carrinho_id", "?"), {"total": 1497.0, "cupons": []})
            codigo = corpo.get("codigo", "")
            if vulneravel:
                if codigo == "BLACK50":
                    carrinho["total"] *= 0.5
                elif codigo:
                    carrinho["total"] *= 0.9  # aceita qualquer cupom inventado
            else:
                if codigo != "BLACK50":
                    return self.responder(400, {"error": "cupom inválido"})
                if codigo not in carrinho["cupons"]:
                    carrinho["cupons"].append(codigo)
                    carrinho["total"] = 1497.0 * 0.5
            return self.responder(200, {"carrinho": {"total": formatar_brasileiro(carrinho["total"])}, "error": None})

        def login(self, corpo, limite_por_ip):
            email, senha = corpo.get("email"), corpo.get("senha")
            ip = self.headers.get("X-Forwarded-For", self.client_address[0])
            if vulneravel:
                if limite_por_ip:
                    estado.falhas_por_ip[ip] = estado.falhas_por_ip.get(ip, 0) + 1
                    if estado.falhas_por_ip[ip] > 5:
                        return self.responder(429, {"error": "muitas tentativas"})
                if isinstance(senha, dict) or isinstance(email, dict):
                    return self.responder(200, {"token": "token-de-sessao", "error": None})
                texto = f"{email}{senha}"
                if "OR '1'='1" in texto or "admin'--" in texto or 'OR ""="' in texto:
                    return self.responder(200, {"token": "token-de-sessao", "error": None})
                if texto.count("'") % 2 == 1:
                    return self.responder(500, {"error": 'SQLite error: unrecognized token: "\'"'})
                if USUARIOS.get(email) == senha:
                    return self.responder(200, {"token": "token-de-sessao", "error": None})
                return self.responder(401, {"error": "credenciais inválidas"})
            # consertada: limite por conta (trocar cabeçalho de IP não adianta)
            chave = str(email)
            if estado.falhas_de_login.get(chave, 0) >= 5:
                return self.responder(429, {"error": "muitas tentativas, tente novamente em 15 minutos"},
                                      cabecalhos={"Retry-After": "900"})
            if isinstance(email, str) and isinstance(senha, str) and USUARIOS.get(email) == senha:
                return self.responder(200, {"token": "token-de-sessao", "error": None})
            estado.falhas_de_login[chave] = estado.falhas_de_login.get(chave, 0) + 1
            return self.responder(401, {"error": "credenciais inválidas"})

        def webhook(self, bruto, corpo):
            if not vulneravel:
                esperado = hmac.new(SEGREDO_DO_WEBHOOK, bruto, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(esperado, self.headers.get("X-Assinatura", "")):
                    return self.responder(401, {"error": "assinatura inválida"})
                with estado.trava:
                    if corpo.get("evento_id") in estado.eventos_processados:
                        return self.responder(200, {"ok": True, "duplicado": True})
                    estado.eventos_processados.add(corpo.get("evento_id"))
            pedido = estado.pedidos.get(corpo.get("pedido"))
            if pedido and corpo.get("status") == "approved":
                pedido["status"] = "pago"
                estado.creditos += 1
            return self.responder(200, {"ok": True})

    return Manipulador


def iniciar(modo, porta):
    servidor = ThreadingHTTPServer(("127.0.0.1", porta), criar_manipulador(modo, Estado()))
    servidor.daemon_threads = True
    return servidor


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Loja de treino do MODO C (só 127.0.0.1)")
    p.add_argument("--modo", choices=["vulneravel", "consertada"], required=True)
    p.add_argument("--porta", type=int, default=8901)
    a = p.parse_args()
    print(f"Loja de treino ({a.modo}) em http://127.0.0.1:{a.porta}")
    iniciar(a.modo, a.porta).serve_forever()

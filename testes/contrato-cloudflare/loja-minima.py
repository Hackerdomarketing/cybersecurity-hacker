"""Loja mínima usada só no teste de contrato com a skill do Cloudflare. Os defeitos são de propósito."""
import hashlib
import hmac

CATALOGO = {"curso-x": 497.0}
PEDIDOS = {"p1": {"dono": "ana@teste.com", "status": "pendente"}}
SEGREDO = b"segredo-de-teste"


def registrar(*args):
    return None


def checkout(corpo):
    produto = corpo.get("produto", "curso-x")
    preco = float(corpo["preco"]) if "preco" in corpo else CATALOGO[produto]
    return {"produto": produto, "total": preco}


def webhook(bruto, corpo, cabecalhos, modo):
    if modo == "consertada":
        esperado = hmac.new(SEGREDO, bruto, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(esperado, cabecalhos.get("X-Assinatura", "")):
            return 401
    PEDIDOS[corpo["pedido"]]["status"] = "pago"
    return 200


def ver_pedido(usuario, pedido_id):
    return PEDIDOS.get(pedido_id)

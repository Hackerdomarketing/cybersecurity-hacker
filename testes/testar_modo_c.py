#!/usr/bin/env python3
"""
Testes do MODO C contra a loja de treino.

    python3 -m unittest testes/testar_modo_c.py -v      (a partir da pasta da skill)

Cada caso sobe a loja em 127.0.0.1, monta a ficha, roda scripts/testar-ataques.py
como o usuário rodaria e confere o veredito de cada teste.
"""

import hashlib
import hmac
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PASTA_DA_SKILL = Path(__file__).resolve().parent.parent
SCRIPT = PASTA_DA_SKILL / "scripts" / "testar-ataques.py"


def carregar_loja():
    especificacao = importlib.util.spec_from_file_location("loja", Path(__file__).parent / "loja-de-treino.py")
    modulo = importlib.util.module_from_spec(especificacao)
    especificacao.loader.exec_module(modulo)
    return modulo


LOJA = carregar_loja()


def subir_loja(modo):
    servidor = LOJA.iniciar(modo, 0)
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    return servidor, f"http://127.0.0.1:{servidor.server_address[1]}"


def evento_assinado(evento_id, pedido):
    corpo = {"evento_id": evento_id, "pedido": pedido, "status": "approved"}
    bruto = json.dumps(corpo, separators=(",", ":")).encode()
    assinatura = hmac.new(LOJA.SEGREDO_DO_WEBHOOK, bruto, hashlib.sha256).hexdigest()
    return corpo, assinatura


def ficha_completa(base_url, cookie=LOJA.COOKIE_VALIDO):
    evento, assinatura = evento_assinado("evt-repetido-1", "pedido-webhook-3")
    return {
        "base_url": base_url,
        "formato_padrao": "json",
        "cabecalhos": {"Cookie": cookie},
        "testes": {
            "preco": {
                "caminho": "/api/checkout", "corpo": {"produto_id": "curso-x", "quantidade": 1, "preco": 497},
                "campos_de_preco": ["preco"], "campos_de_quantidade": ["quantidade"],
                "preco_real": 497, "campo_total_resposta": "pedido.total"},
            "troca_de_produto": {
                "caminho": "/api/checkout", "corpo": {"produto_id": "curso-x", "price_id": "price_caro"},
                "campo_produto": "price_id", "id_produto_barato": "price_ebook_barato",
                "preco_real": 497, "campo_total_resposta": "pedido.total", "marca_do_produto_caro": "curso-x"},
            "cupom_falso": {
                "caminho": "/api/carrinho/cupom", "corpo": {"carrinho_id": "carrinho-falso", "codigo": "{{CUPOM}}"},
                "total_sem_cupom": 1497, "campo_total_resposta": "carrinho.total"},
            "cupom_repetido": {
                "caminho": "/api/carrinho/cupom", "corpo": {"carrinho_id": "carrinho-repetido", "codigo": "{{CUPOM}}"},
                "cupom_valido": "BLACK50", "repeticoes": 4, "campo_total_resposta": "carrinho.total"},
            "cupom_reuso": {
                "caminho": "/api/checkout",
                "corpo": {"produto_id": "curso-x", "quantidade": 1, "codigo": "{{CUPOM}}", "pedido_ref": "seq-{{N}}"},
                "cupom_uso_unico": "UNICO-SEQ-TESTE", "limite_de_usos": 1, "pedidos": 3},
            "cupom_corrida": {
                "caminho": "/api/checkout",
                "corpo": {"produto_id": "curso-x", "quantidade": 1, "codigo": "{{CUPOM}}", "pedido_ref": "corrida-{{N}}"},
                "cupom_uso_unico": "CUPOM-UNICO-TESTE", "limite_de_usos": 1, "simultaneas": 10},
            "injecao": {
                "caminho": "/api/login", "eh_login": True,
                "corpo": {"email": "{{EMAIL}}", "senha": "{{SENHA}}"},
                "valores_normais": {"EMAIL": "naoexiste@teste.com", "SENHA": "senha-errada"},
                "campos": ["email", "senha"]},
            "limite_de_tentativas": {
                "caminho": "/api/login", "corpo": {"email": "aluno@teste.com", "senha": "{{SENHA}}"},
                "tentativas": 12},
            "pagina_de_obrigado": {
                "caminho": "/obrigado?pedido=pedido-nao-pago-1&status=approved",
                "caminho_de_controle": "/obrigado?pedido=pedido-nao-pago-1",
                "marca_de_acesso": "Acesso liberado"},
            "webhook_falso": {
                "caminho": "/api/webhook",
                "corpo": {"evento_id": "evt-forjado-1", "pedido": "pedido-nao-pago-2", "status": "approved"},
                "cabecalhos": {"X-Assinatura": "assinatura-inventada"},
                "verificacao": {"caminho": "/api/pedidos/pedido-nao-pago-2", "campo": "pedido.status",
                                "valor_quando_pago": "pago"}},
            "webhook_repetido": {
                "caminho": "/api/webhook", "corpo_bruto": json.dumps(evento, separators=(",", ":")),
                "cabecalhos": {"X-Assinatura": assinatura}, "repeticoes": 3,
                "verificacao": {"caminho": "/api/minha-conta", "campo": "creditos"}},
            "idor": {
                "caminho": "/api/pedidos/{{ID}}", "id_proprio": "pedido-do-aluno",
                "ids_de_outros": ["pedido-do-outro"], "marca_de_outro": "outro@teste.com"},
        },
    }


def rodar(ficha, *extras):
    with tempfile.TemporaryDirectory() as pasta:
        arquivo = Path(pasta) / "ficha.json"
        arquivo.write_text(json.dumps(ficha))
        saida = Path(pasta) / "saida"
        processo = subprocess.run([sys.executable, str(SCRIPT), "--ficha", str(arquivo), "--saida", str(saida), *extras],
                                  capture_output=True, text=True, timeout=180)
        resultado = saida / "resultado-modo-c.json"
        if not resultado.exists():
            raise AssertionError(f"o script não gerou resultado:\n{processo.stdout}\n{processo.stderr}")
        return {r["teste"]: r for r in json.loads(resultado.read_text())}, processo.returncode


class LojaVulneravel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor, cls.url = subir_loja("vulneravel")
        cls.resultados, cls.codigo_de_saida = rodar(ficha_completa(cls.url))

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()

    def veredito(self, teste):
        return self.resultados[teste]["veredito"]

    def test_cada_golpe_e_detectado(self):
        for teste in ("preco", "troca_de_produto", "cupom_falso", "cupom_repetido", "cupom_reuso", "cupom_corrida",
                      "injecao", "limite_de_tentativas", "pagina_de_obrigado", "webhook_falso",
                      "webhook_repetido", "idor"):
            with self.subTest(teste=teste):
                self.assertEqual(self.veredito(teste), "VULNERAVEL", self.resultados[teste]["explicacao"])

    def test_codigo_de_saida_reprova(self):
        self.assertEqual(self.codigo_de_saida, 1)


class LojaVulneravelCasosEspeciais(unittest.TestCase):
    """Golpes que dependem de um formulário HTML, de parâmetro de endereço ou de cabeçalho."""

    @classmethod
    def setUpClass(cls):
        cls.servidor, cls.url = subir_loja("vulneravel")

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()

    def test_xss_refletido_em_pagina(self):
        ficha = {"base_url": self.url, "formato_padrao": "form", "testes": {"injecao": {
            "caminho": "/contato", "corpo": {"nome": "Maria"}, "campos": ["nome"]}}}
        self.assertEqual(rodar(ficha)[0]["injecao"]["veredito"], "VULNERAVEL")

    def test_xss_em_parametro_de_endereco(self):
        ficha = {"base_url": self.url, "testes": {"injecao": {
            "metodo": "GET", "caminho": "/api/busca", "corpo": None, "campos": [],
            "parametros_de_endereco": {"q": "curso"}}}}
        self.assertEqual(rodar(ficha)[0]["injecao"]["veredito"], "VULNERAVEL")

    def test_sql_cego_por_diferenca(self):
        ficha = {"base_url": self.url, "testes": {"injecao": {
            "metodo": "GET", "caminho": "/api/produtos", "corpo": None, "campos": [],
            "parametros_de_endereco": {"categoria": "cursos"}}}}
        self.assertIn(rodar(ficha)[0]["injecao"]["veredito"], ("SUSPEITO", "VULNERAVEL"))

    def test_bloqueio_contornavel_trocando_ip(self):
        ficha = {"base_url": self.url, "testes": {"limite_de_tentativas": {
            "caminho": "/api/login2", "corpo": {"email": "aluno@teste.com", "senha": "{{SENHA}}"},
            "tentativas": 10}}}
        resultado = rodar(ficha)[0]["limite_de_tentativas"]
        self.assertEqual(resultado["veredito"], "VULNERAVEL")
        self.assertIn("X-Forwarded-For", resultado["explicacao"])


class LojaConsertada(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor, cls.url = subir_loja("consertada")
        cls.resultados, cls.codigo_de_saida = rodar(ficha_completa(cls.url))

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()

    def test_nenhum_alarme_falso(self):
        for teste, r in self.resultados.items():
            with self.subTest(teste=teste):
                self.assertEqual(r["veredito"], "PROTEGIDO", f"{r['explicacao']} | {r['evidencias'][:2]}")

    def test_codigo_de_saida_aprova(self):
        self.assertEqual(self.codigo_de_saida, 0)

    def test_pagina_que_sempre_cita_sqlite_nao_e_vazamento(self):
        ficha = {"base_url": self.url, "formato_padrao": "form", "testes": {"injecao": {
            "caminho": "/contato", "corpo": {"nome": "Maria"}, "campos": ["nome"]}}}
        self.assertEqual(rodar(ficha)[0]["injecao"]["veredito"], "PROTEGIDO")

    def test_api_de_dados_que_devolve_o_texto_nao_e_xss(self):
        ficha = {"base_url": self.url, "testes": {"injecao": {
            "caminho": "/api/eco", "corpo": {"comentario": "oi"}, "campos": ["comentario"]}}}
        self.assertNotEqual(rodar(ficha)[0]["injecao"]["veredito"], "VULNERAVEL")

    def test_trocar_ip_nao_contorna_o_bloqueio(self):
        ficha = {"base_url": self.url, "testes": {"limite_de_tentativas": {
            "caminho": "/api/login", "corpo": {"email": "outro@teste.com", "senha": "{{SENHA}}"},
            "tentativas": 10}}}
        self.assertEqual(rodar(ficha)[0]["limite_de_tentativas"]["veredito"], "PROTEGIDO")


class NuncaDizerProtegidoSemTestar(unittest.TestCase):
    def test_servidor_desligado(self):
        servidor, url = subir_loja("consertada")
        servidor.shutdown()
        servidor.server_close()
        resultados, codigo = rodar(ficha_completa(url))
        for teste, r in resultados.items():
            with self.subTest(teste=teste):
                self.assertEqual(r["veredito"], "NAO_TESTADO", r["explicacao"])

    def test_login_de_teste_vencido(self):
        servidor, url = subir_loja("consertada")
        try:
            resultados, _ = rodar(ficha_completa(url, cookie="sessao=vencida"))
        finally:
            servidor.shutdown()
        for teste in ("preco", "troca_de_produto", "cupom_falso", "cupom_repetido", "cupom_reuso",
                      "cupom_corrida", "idor"):
            with self.subTest(teste=teste):
                self.assertEqual(resultados[teste]["veredito"], "NAO_TESTADO", resultados[teste]["explicacao"])


class Trava(unittest.TestCase):
    def carregar_script(self):
        especificacao = importlib.util.spec_from_file_location("ataques", SCRIPT)
        modulo = importlib.util.module_from_spec(especificacao)
        especificacao.loader.exec_module(modulo)
        return modulo

    def test_so_o_proprio_computador_e_a_rede_interna_passam_sozinhos(self):
        m = self.carregar_script()
        for host in ("localhost", "127.0.0.1", "10.0.0.5", "192.168.1.20", "loja.test", "app.localhost"):
            with self.subTest(host=host):
                self.assertTrue(m.endereco_liberado_sem_confirmacao(host))
        for host in ("demo.empresa.com", "staging.minhaloja.com.br", "test.algo.com.br", "minhaloja.com.br"):
            with self.subTest(host=host):
                self.assertFalse(m.endereco_liberado_sem_confirmacao(host))

    def test_endereco_de_teste_de_terceiro_exige_confirmacao(self):
        ficha = {"base_url": "https://staging.empresa-de-outra-pessoa.com", "testes": {"preco": {
            "caminho": "/x", "corpo": {}, "preco_real": 1}}}
        with tempfile.TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "f.json"
            arquivo.write_text(json.dumps(ficha))
            processo = subprocess.run([sys.executable, str(SCRIPT), "--ficha", str(arquivo), "--simular"],
                                      capture_output=True, text=True)
        self.assertEqual(processo.returncode, 2)
        self.assertIn("--confirmo-teste", processo.stderr)

    def test_caminho_com_endereco_de_outro_site_e_recusado(self):
        servidor, url = subir_loja("consertada")
        try:
            ficha = {"base_url": url, "testes": {"preco": {
                "caminho": "http://site-de-terceiro.invalid/api", "corpo": {"preco": 1}, "preco_real": 1}}}
            resultados, _ = rodar(ficha)
        finally:
            servidor.shutdown()
        self.assertEqual(resultados["preco"]["veredito"], "ERRO")
        self.assertIn("outro endereço", resultados["preco"]["explicacao"])

    def test_nao_segue_redirecionamento_para_outro_site(self):
        servidor, url = subir_loja("consertada")
        try:
            m = self.carregar_script()
            enviador = m.Enviador(url, {}, "json", 10, False, 0)
            resposta = enviador.enviar("GET", "/redirecionar")
        finally:
            servidor.shutdown()
        self.assertEqual(resposta["status"], 302)
        self.assertTrue(resposta.get("redirecionamento_bloqueado"))

    def test_cookie_lido_de_variavel_de_ambiente(self):
        m = self.carregar_script()
        import os
        os.environ["COOKIE_TESTE_UNITARIO"] = "sessao=abc"
        self.assertEqual(m.resolver_cabecalhos({"Cookie": "env:COOKIE_TESTE_UNITARIO"}), {"Cookie": "sessao=abc"})

    def test_numero_no_formato_brasileiro(self):
        m = self.carregar_script()
        for texto, esperado in (("1.497,00", 1497.0), ("R$ 1.497,00", 1497.0), ("1,497.00", 1497.0),
                                ("497", 497.0), (497, 497.0), ("49,70", 49.7), ("0,5", 0.5)):
            with self.subTest(texto=texto):
                self.assertAlmostEqual(m.ler_numero(texto), esperado)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Testes do caçador de chaves.  python3 -m unittest testes/testar_chaves.py -v  (na pasta da skill)"""

import importlib.util
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PASTA_DA_SKILL = Path(__file__).resolve().parent.parent
SCRIPT = PASTA_DA_SKILL / "scripts" / "procurar-chaves-expostas.py"


def carregar(caminho, nome):
    especificacao = importlib.util.spec_from_file_location(nome, caminho)
    modulo = importlib.util.module_from_spec(especificacao)
    especificacao.loader.exec_module(modulo)
    return modulo


LOJA = carregar(Path(__file__).parent / "loja-de-treino.py", "loja")
CHAVES = carregar(SCRIPT, "chaves")


def rodar(*argumentos):
    return subprocess.run([sys.executable, str(SCRIPT), *argumentos], capture_output=True, text=True, timeout=120)


class Pasta(unittest.TestCase):
    def setUp(self):
        self.pasta_temporaria = tempfile.TemporaryDirectory()
        self.pasta = Path(self.pasta_temporaria.name)

    def tearDown(self):
        self.pasta_temporaria.cleanup()

    def escrever(self, relativo, texto):
        arquivo = self.pasta / relativo
        arquivo.parent.mkdir(parents=True, exist_ok=True)
        arquivo.write_text(texto)

    def achados(self):
        resultado = []
        CHAVES.varrer_pasta(self.pasta, resultado)
        return resultado

    def test_segredo_sem_aspas_no_formato_env_em_arquivo_publico(self):
        self.escrever("public/config.txt", "JWT_SECRET=k8Jd9sLq2mZx7Rt4Vb1Nc6Yh\n")
        tipos = [a["tipo"] for a in self.achados()]
        self.assertIn("Segredo em formato .env", tipos)

    def test_env_de_exemplo_com_valor_real(self):
        self.escrever(".env.example", "STRIPE_SECRET_KEY=k8Jd9sLq2mZx7Rt4Vb1Nc6Yh\nOUTRA_CHAVE=sua-chave-aqui\n")
        achados = [a for a in self.achados() if a["tipo"] == "Segredo em formato .env"]
        self.assertEqual(len(achados), 1)

    def test_env_local_fora_do_git_nao_vira_alarme(self):
        self.escrever(".env", "JWT_SECRET=k8Jd9sLq2mZx7Rt4Vb1Nc6Yh\n")
        self.assertEqual([a for a in self.achados() if a["severidade"] in ("CRÍTICO", "ALTO")], [])

    def test_prefixo_publico_nao_confunde_task_com_sk(self):
        self.escrever(".env", "NEXT_PUBLIC_TASK_LIST=abc\nNEXT_PUBLIC_DESK_ID=1\nVITE_RISK_LEVEL=2\n")
        self.assertEqual([a for a in self.achados() if a["tipo"] == "Segredo com prefixo público"], [])

    def test_prefixo_publico_pega_segredo_de_verdade(self):
        self.escrever(".env", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=x\nVITE_STRIPE_SK=y\nNEXT_PUBLIC_MAPBOX_TOKEN=z\n")
        por_nome = {a["valor"]: a["severidade"] for a in self.achados() if a["tipo"] == "Segredo com prefixo público"}
        self.assertEqual(por_nome.get("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"), "CRÍTICO")
        self.assertEqual(por_nome.get("VITE_STRIPE_SK"), "CRÍTICO")
        self.assertEqual(por_nome.get("NEXT_PUBLIC_MAPBOX_TOKEN"), "MÉDIO")

    def test_cache_do_next_e_ignorado(self):
        chave_falsa = "sk_live_" + "51ABCDEFGHIJKLMNOPQRSTUVWX"
        self.escrever(".next/cache/x.js", f"const k = '{chave_falsa}';")
        self.assertEqual(self.achados(), [])

    def test_novos_fabricantes(self):
        exemplos = {
            "npm": "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
            "GitLab": "glpat-" + "aB3dE5gH7jK9mN1pQ3sT",
            "Asaas": "$aact_" + "YTU5YTE0M2M2N2I4MTliNzk0YTI5N2U5MzdjNWZmNDQ6OjAwMDA",
            "Telegram": "123456789:AA" + "Fh3kL9mN2pQ5rS8tU1vW4xY7zA0bC3dE6",
            "Brevo": "xkeysib-" + "a" * 64 + "-" + "B" * 16,
        }
        for nome, valor in exemplos.items():
            with self.subTest(fabricante=nome):
                self.escrever("src/config.js", f"const chave = '{valor}';\n")
                tipos = " ".join(a["tipo"] for a in self.achados())
                self.assertIn(nome, tipos)

    def test_saida_em_pasta_que_nao_existe(self):
        self.escrever("a.txt", "nada aqui")
        destino = self.pasta / "relatorio" / "sub" / "chaves.md"
        processo = rodar("--pasta", str(self.pasta), "--sem-historico", "--saida", str(destino))
        self.assertTrue(destino.exists(), processo.stderr)


class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = LOJA.iniciar("consertada", 0)
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.servidor.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()

    def test_segue_arquivos_carregados_depois_e_acha_backup(self):
        achados = []
        CHAVES.varrer_site(self.url + "/site/", achados, 20)
        tipos = [a["tipo"] for a in achados]
        self.assertIn("Stripe secreta", tipos)
        self.assertTrue(any("backup.sql" in t for t in tipos), tipos)


if __name__ == "__main__":
    unittest.main(verbosity=2)

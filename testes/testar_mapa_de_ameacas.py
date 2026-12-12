"""
Testes de scripts/gerar-mapa-de-ameacas.py (ponte do MODO A para a skill do Cloudflare).

    python3 -m unittest discover -s testes -p 'testar_*.py'
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
GERAR = SKILL / "scripts" / "gerar-mapa-de-ameacas.py"
CONTEXTO = SKILL / "assets" / "contexto-brasil-para-cloudflare.md"


def leitor_do_cloudflare():
    """org-context.cjs da skill do Cloudflare instalada (loja de plugins ou pasta solta), ou None."""
    saida = subprocess.run([sys.executable, str(SKILL / "scripts" / "parceiro-cloudflare.py"), "localizar", "--json"],
                           capture_output=True, text=True)
    try:
        estado = json.loads(saida.stdout)
    except ValueError:
        return None
    return Path(estado["principal"]["pasta"]) / "org-context.cjs" if estado.get("pode_usar") else None


LEITOR_DO_CLOUDFLARE = leitor_do_cloudflare()

RASCUNHO = """# Threat model: loja
<!-- threat-model-format: 1 -->

## System
Python shop.

## Principals
- P1 Anonymous visitor: anyone. Controls: bodies. Trusted for: nothing.
- P2 Payment provider: Hotmart. Controls: webhook body. Trusted for: status after the token check.

## Assets
- A1 Orders: a product without paying.

## Wanted
- W1 Order paid without payment. Where: S2. Why: revenue. (assumed)

## Not wanted

## Validation
- V1 Run the unit tests. (assumed)

## Surfaces
### S1 Checkout
- paths: `api/loja.py`
- reached by: P1
- invariants:
  - I1 Price from the catalog. Enforced: `api/loja.py` `checkout`.

### S2 Webhook
- paths: `api/hotmart.ts`
- reached by: P2
- invariants:
  - I2 Token compared first. Enforced: `api/hotmart.ts` `postback`.
"""

RESPOSTAS = {
    "sistema": "Loja do Curso X", "descricao": "Vende o curso X.",
    "fatos_de_implantacao": [{"fato": "Aberta na internet", "confirmado_pelo_dono": True},
                             {"fato": "Não é multi-cliente", "confirmado_pelo_dono": False}],
    "quem_usa": [{"id": "P1", "nome": "Visitante", "quem": "qualquer pessoa", "controla": "carrinho",
                  "confiavel_para": "nada"},
                 {"nome": "Aluno", "quem": "quem comprou", "controla": "a conta", "confiavel_para": "os próprios pedidos"}],
    "o_que_proteger": [{"bem": "Dados dos alunos", "perda": "multa da LGPD"}],
    "desastres": [{"o_que": "Comprar sem pagar", "superficies": ["S1", "S2"], "por_que": "receita"},
                  {"o_que": "Ver pedido de outro aluno", "por_que": "LGPD", "confirmado_pelo_dono": False}],
    "nao_reportar": [{"o_que": "Cabeçalhos no painel interno", "motivo": "só na VPN", "fonte": "dono, 2026-12-12"}],
    "prova_exigida": ["Mostrar o pedido e o caminho até a gravação"],
    "plataformas": ["pix"],
}


class MapaDeAmeacas(unittest.TestCase):
    def setUp(self):
        self.pasta = Path(tempfile.mkdtemp())
        self.projeto = self.pasta / "projeto"
        (self.projeto / "api").mkdir(parents=True)
        (self.projeto / "api" / "loja.py").write_text("def checkout(corpo):\n    return corpo\n")
        (self.projeto / "api" / "hotmart.ts").write_text('const hottok = req.headers["x-hotmart-hottok"];\n')
        (self.projeto / "package.json").write_text('{"dependencies": {"mercadopago": "2.0.0"}}')
        (self.pasta / "rascunho.md").write_text(RASCUNHO)
        (self.pasta / "respostas.json").write_text(json.dumps(RESPOSTAS, ensure_ascii=False))

    def tearDown(self):
        shutil.rmtree(self.pasta)

    def gerar(self, *extra, rascunho=True):
        args = [sys.executable, GERAR, "--respostas", self.pasta / "respostas.json", "--projeto", self.projeto]
        if rascunho:
            args += ["--rascunho", self.pasta / "rascunho.md"]
        return subprocess.run([str(a) for a in args + list(extra)], capture_output=True, text=True, timeout=300)

    def test_formato_oficial_com_os_ids_do_rascunho(self):
        processo = self.gerar()
        self.assertEqual(processo.returncode, 0, processo.stderr)
        mapa = (self.projeto / "THREAT-MODEL.md").read_text()
        self.assertIn("<!-- threat-model-format: 1 -->", mapa)
        for secao in ("## System", "## Principals", "## Assets", "## Wanted", "## Not wanted", "## Validation",
                      "## Surfaces"):
            self.assertIn(secao, mapa)
        self.assertIn("- P1 Visitante: qualquer pessoa.", mapa, "o dono troca o P1 do rascunho")
        self.assertIn("- P2 Payment provider", mapa, "o P2 do rascunho continua (as Surfaces apontam para ele)")
        self.assertIn("- P3 Aluno", mapa)
        self.assertIn("- A2 Dados dos alunos", mapa)
        self.assertIn("- W1 Comprar sem pagar. Where: S1, S2.", mapa, "o desastre do dono vem primeiro")
        self.assertIn("- W3 Order paid without payment", mapa)
        self.assertIn("- N1 Cabeçalhos no painel interno.\n  Reason: só na VPN. Source: dono, 2026-12-12.", mapa)
        self.assertIn("### S2 Webhook", mapa)

    def test_marca_o_que_o_dono_nao_confirmou(self):
        processo = self.gerar()
        mapa = (self.projeto / "THREAT-MODEL.md").read_text()
        self.assertIn("Deployment fact: Não é multi-cliente (assumed)", mapa)
        self.assertIn("Ver pedido de outro aluno. Where: (a definir). Why: LGPD. (assumed)", mapa)
        self.assertNotIn("Comprar sem pagar. Where: S1, S2. Why: receita. (assumed)", mapa)
        self.assertIn("não aponta para nenhuma superfície", processo.stdout)

    def test_nunca_sobrescreve_o_arquivo_do_dono(self):
        (self.projeto / "THREAT-MODEL.md").write_text("# Threat model: do dono\n")
        processo = self.gerar()
        self.assertEqual((self.projeto / "THREAT-MODEL.md").read_text(), "# Threat model: do dono\n")
        self.assertTrue((self.projeto / "THREAT-MODEL.proposta.md").exists())
        self.assertIn("já existe", processo.stdout)

    def test_contexto_so_com_as_plataformas_do_projeto(self):
        self.gerar()
        contexto = (self.projeto / ".security-audit" / "context.md").read_text()
        for tema in ("## Hotmart webhook", "## Mercado Pago notification", "## Pix charge and confirmation"):
            self.assertIn(tema, contexto)
        for tema in ("## Kiwify", "## WhatsApp", "## Asaas"):
            self.assertNotIn(tema, contexto)
        self.assertEqual(contexto.count("Signals:"), contexto.count("\n## "))

    def test_sem_rascunho_avisa_que_faltam_as_superficies(self):
        processo = self.gerar(rascunho=False)
        self.assertEqual(processo.returncode, 0, processo.stderr)
        self.assertIn("sem Surfaces", processo.stdout)
        self.assertIn("Threat model draft", (self.projeto / "THREAT-MODEL.md").read_text())

    @unittest.skipUnless(LEITOR_DO_CLOUDFLARE, "skill do Cloudflare ou Node.js 18+ não instalados")
    def test_o_leitor_do_cloudflare_aceita_todos_os_temas(self):
        codigo = ("const oc=require(process.argv[1]);const fs=require('fs');"
                  "const c=oc.fromText('context.md',fs.readFileSync(process.argv[2],'utf8'));"
                  "console.log(JSON.stringify({temas:c.topics.length,ignorados:c.skipped}))")
        saida = subprocess.run(["node", "-e", codigo, str(LEITOR_DO_CLOUDFLARE), str(CONTEXTO)],
                               capture_output=True, text=True)
        resultado = json.loads(saida.stdout)
        self.assertEqual(resultado["ignorados"], [])
        self.assertEqual(resultado["temas"], CONTEXTO.read_text().count("\nSignals:"))


if __name__ == "__main__":
    unittest.main()

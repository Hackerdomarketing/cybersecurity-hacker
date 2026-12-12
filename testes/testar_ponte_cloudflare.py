"""
Testes da parceria com a skill do Cloudflare: a ponte (importar-resultado-cloudflare.py) e o localizador
(parceiro-cloudflare.py).

    python3 -m unittest discover -s testes -p 'testar_*.py'

A amostra em testes/contrato-cloudflare/amostra foi gerada pelos programas do próprio Cloudflare
(parceiro-cloudflare.py conferir-contrato --guardar-amostra). O teste "ao vivo" roda só quando a skill deles
e o Node.js 18+ estão instalados.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
PONTE = SKILL / "scripts" / "importar-resultado-cloudflare.py"
PARCEIRO = SKILL / "scripts" / "parceiro-cloudflare.py"
GERAR = SKILL / "scripts" / "gerar-plano-implementacao.py"
CONTRATO = SKILL / "testes" / "contrato-cloudflare"


def rodar(*args, ambiente=None, pasta=None):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True, timeout=600,
                          env=ambiente, cwd=pasta)


class Ponte(unittest.TestCase):
    def setUp(self):
        self.temporaria = Path(tempfile.mkdtemp())
        self.nossa = self.temporaria / "nossa"

    def tearDown(self):
        shutil.rmtree(self.temporaria)

    def importar(self, pasta_cf):
        processo = rodar(PONTE, "--cloudflare", pasta_cf, "--pasta", self.nossa)
        dados = json.loads((self.nossa / "achados.json").read_text())
        return processo, dados

    def test_revisao_por_pedacos_traduz_os_vereditos(self):
        processo, dados = self.importar(CONTRATO / "amostra")
        por_veredito = {a.get("conferencia"): a for a in dados["achados"]}
        self.assertEqual(por_veredito["confirmado"]["severidade"], "CRÍTICO")
        self.assertEqual(por_veredito["peca_de_ataque"]["severidade"], "ALTO")
        self.assertIn("Precisa de:", por_veredito["peca_de_ataque"]["conferencia_motivo"])
        self.assertEqual(por_veredito["nao_e_seguranca"]["severidade"], "BAIXO")
        fato = [a for a in dados["achados"] if a["severidade"] == "VALIDAÇÃO HUMANA"]
        self.assertEqual(len(fato), 1, "a condição aberta vira um fato para o dono conferir")
        self.assertEqual(fato[0]["referencia"], "iam-authz.md")
        self.assertTrue(all(a["origem"] == "cloudflare" for a in dados["achados"]))
        self.assertEqual(por_veredito["confirmado"]["onde"], "loja-minima.py:16")

    def test_etapas_que_nao_rodaram_nunca_somem(self):
        processo, dados = self.importar(CONTRATO / "amostra")
        self.assertEqual(processo.returncode, 3, "auditoria do Cloudflare incompleta sai com 3")
        self.assertTrue(any("etapa que não rodou" in x for x in dados["nao_revisados"]))
        self.assertTrue((self.nossa / "relatorio-cloudflare-original.md").exists())

    def test_condicao_de_um_achado_fica_junto_dele(self):
        pasta_cf = self.temporaria / "com-condicao"
        shutil.copytree(CONTRATO / "amostra", pasta_cf)
        final = json.loads((pasta_cf / "final.json").read_text())
        alvo = final["findings"][0]["id"]
        final["open"] = [{"id": alvo, "step": "unit review", "claim": "", "decides": "O gateway cobra este total.",
                          "evidence": "", "finding": alvo}]
        (pasta_cf / "final.json").write_text(json.dumps(final))
        _, dados = self.importar(pasta_cf)
        dono = next(a for a in dados["achados"] if a.get("id_cloudflare") == alvo)
        self.assertEqual(dono["fatos_para_conferir"], ["O gateway cobra este total."])
        self.assertFalse(any(a["titulo"] == "condição em aberto" for a in dados["achados"]))

    def test_sugere_testes_do_modo_c(self):
        _, dados = self.importar(CONTRATO / "amostra")
        testes = {s["teste"] for s in dados["sugestoes_modo_c"]}
        self.assertTrue({"preco", "webhook_falso", "idor"} <= testes, testes)
        self.assertNotIn("limite_de_tentativas", testes)

    def test_auditoria_em_seis_fases(self):
        pasta_cf = self.temporaria / "seis"
        pasta_cf.mkdir()
        shutil.copy(CONTRATO / "seis-fases-findings.json", pasta_cf / "findings.json")
        processo, dados = self.importar(pasta_cf)
        self.assertEqual(processo.returncode, 0, processo.stdout + processo.stderr)
        resumo = {(a["severidade"], a.get("conferencia")) for a in dados["achados"]}
        self.assertEqual(resumo, {("CRÍTICO", "confirmado"), ("VALIDAÇÃO HUMANA", None), ("BAIXO", "refutado")})

    def test_formato_desconhecido_nao_quebra_e_anexa_o_relatorio(self):
        pasta_cf = self.temporaria / "estranho"
        pasta_cf.mkdir()
        (pasta_cf / "final.json").write_text('{"resultados": []}')
        (pasta_cf / "FINAL-REPORT.md").write_text("# relatório num formato novo")
        processo, dados = self.importar(pasta_cf)
        self.assertEqual(processo.returncode, 3)
        self.assertIn("NÃO RECONHECIDO", processo.stdout)
        self.assertTrue(any("formato não reconhecido" in x for x in dados["nao_revisados"]))
        self.assertIn("formato novo", (self.nossa / "relatorio-cloudflare-original.md").read_text())

    def test_rodar_de_novo_nao_duplica_e_junta_com_os_nossos(self):
        self.nossa.mkdir()
        nosso = {"severidade": "ALTO", "tipo": "vulnerabilidade", "dominio": "Pagamentos",
                 "titulo": "Checkout aceita o preço enviado pelo navegador", "onde": "loja-minima.py:16",
                 "encontrado": "preço do corpo", "impacto": "comprar por qualquer preço", "fix": "usar o catálogo",
                 "agentes": ["auditor-produto"], "id": "A-00000001", "conferencia": "confirmado"}
        (self.nossa / "achados.json").write_text(json.dumps({"projeto": "x", "modos": ["B"], "achados": [nosso],
                                                             "nao_revisados": ["auditor-x: algo"], "notas": []}))
        self.importar(CONTRATO / "amostra")
        _, dados = self.importar(CONTRATO / "amostra")
        do_preco = [a for a in dados["achados"] if a["onde"] == "loja-minima.py:16"]
        self.assertEqual(len(do_preco), 1, "o mesmo defeito achado pelos dois vira um só")
        self.assertEqual(set(do_preco[0]["agentes"]), {"auditor-produto", "Cloudflare security-audit"})
        self.assertEqual(do_preco[0]["severidade"], "CRÍTICO", "fica a maior gravidade")
        self.assertEqual(len(dados["achados"]), 4)
        self.assertIn("auditor-x: algo", dados["nao_revisados"], "o que era nosso continua")
        self.assertEqual(sum(1 for x in dados["nao_revisados"] if x.startswith("Cloudflare:")),
                         len({x for x in dados["nao_revisados"] if x.startswith("Cloudflare:")}))

    def test_relatorio_final_com_as_tres_prateleiras(self):
        self.importar(CONTRATO / "amostra")
        processo = rodar(GERAR, self.nossa / "achados.json", "--saida", self.nossa, "--resumo", "teste")
        self.assertEqual(processo.returncode, 0, processo.stderr)
        report = (self.nossa / "report.md").read_text()
        for trecho in ("## Prateleira 2 — Vulnerabilidades", "## Prateleira 3 — Conformidade",
                       "[Cloudflare]", "## Sugestões para provar com o MODO C", "## Peças de ataque",
                       "## Descartados na segunda conferência", "## O que NÃO foi revisado"):
            with self.subTest(trecho=trecho):
                self.assertIn(trecho, report)


class SugestoesDoModoC(unittest.TestCase):
    """Casos reais da auditoria de ponta a ponta de 2026-12-12."""

    def setUp(self):
        import importlib.util
        especificacao = importlib.util.spec_from_file_location("ponte", PONTE)
        self.ponte = importlib.util.module_from_spec(especificacao)
        especificacao.loader.exec_module(self.ponte)

    def test_cada_golpe_no_teste_certo(self):
        casos = {
            "Single-use coupon can be reused per client-chosen pedido_ref and raced": {"cupom_reuso", "cupom_corrida"},
            "Cart coupon endpoint accepts invented codes and stacks discounts without limit":
                {"cupom_repetido", "cupom_falso"},
            "Coupon is not validated on the server": {"cupom_falso"},
            "Webhook accepts unsigned requests and marks any order paid": {"webhook_falso"},
            "Thank-you page grants access from the client-supplied status query parameter": {"pagina_de_obrigado"},
            "IDOR on /api/pedidos/<id> exposes other users' orders and buyer email": {"idor"},
            "Reflected XSS in /api/busca search term": {"injecao"},
            "Checkout trusts client price, unrelated price_id and any numeric quantity": {"preco", "troca_de_produto"},
        }
        for titulo, esperado in casos.items():
            with self.subTest(titulo=titulo):
                self.assertEqual(set(self.ponte.testes_sugeridos(titulo)), esperado)

    def test_trechos_citados(self):
        self.assertEqual(self.ponte.trechos("servidor.py:25, 90-91, 183-184 (linhas 5-6 do texto)"),
                         [("servidor.py", 25, 25), ("servidor.py", 90, 91), ("servidor.py", 183, 184)])
        self.assertEqual(self.ponte.trechos("a.py:3; b/c.ts:10-12"), [("a.py", 3, 3), ("b/c.ts", 10, 12)])

    def test_juntar_pela_linha_dentro_do_trecho_mas_nao_com_lgpd(self):
        cloudflare = {"onde": "servidor.py:91", "referencia": "secrets.md"}
        sessao = {"tipo": "vulnerabilidade", "onde": "servidor.py:25, 90-91, 183-184", "referencia": "iam-authz.md"}
        lgpd = {"tipo": "conformidade", "onde": "servidor.py:80-100", "referencia": "lgpd.md"}
        self.assertTrue(self.ponte.mesmo_local_e_manual(sessao, cloudflare))
        self.assertFalse(self.ponte.mesmo_local_e_manual(lgpd, cloudflare))

    def test_sem_falso_positivo_por_pedaco_de_palavra(self):
        for titulo in ("Hardcoded secret in servidor.py constant", "Session authentication is one hardcoded cookie",
                       "Race condition in cache warmup"):
            with self.subTest(titulo=titulo):
                self.assertEqual(self.ponte.testes_sugeridos(titulo), [])


class Localizador(unittest.TestCase):
    def setUp(self):
        self.temporaria = Path(tempfile.mkdtemp())
        self.config = self.temporaria / "config"
        self.projeto = self.temporaria / "projeto"
        self.projeto.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.temporaria)

    def skill_falsa(self, pasta):
        (pasta / "unit-review").mkdir(parents=True)
        (pasta / "unit-review" / "plan-units.cjs").write_text("")
        (pasta / "SKILL.md").write_text("---\nname: security-audit\n---\n")

    def localizar(self):
        ambiente = dict(os.environ, CLAUDE_CONFIG_DIR=str(self.config))
        processo = rodar(PARCEIRO, "localizar", "--json", "--projeto", self.projeto, ambiente=ambiente)
        return processo, json.loads(processo.stdout)

    def registrar_plugin(self, escopo, dono=None):
        instalado = self.temporaria / f"cache-{escopo}"
        self.skill_falsa(instalado / "skills" / "security-audit")
        entrada = {"scope": escopo, "installPath": str(instalado), "gitCommitSha": f"abc{escopo}"}
        if dono:
            entrada["projectPath"] = str(dono)
        registro = self.config / "plugins" / "installed_plugins.json"
        registro.parent.mkdir(parents=True, exist_ok=True)
        atual = json.loads(registro.read_text()) if registro.exists() else {"version": 2, "plugins": {}}
        atual["plugins"].setdefault("security-audit@hackers-do-marketing", []).append(entrada)
        registro.write_text(json.dumps(atual))

    def test_nada_instalado(self):
        processo, estado = self.localizar()
        self.assertEqual(processo.returncode, 1)
        self.assertFalse(estado["instalada"])

    def test_plugin_de_outra_pasta_nao_conta(self):
        self.registrar_plugin("local", dono=self.temporaria / "outro-projeto")
        _, estado = self.localizar()
        self.assertFalse(estado["instalada"])

    def test_plugin_do_usuario_e_nome_para_chamar(self):
        self.registrar_plugin("user")
        _, estado = self.localizar()
        self.assertEqual(estado["principal"]["tipo"], "plugin")
        self.assertEqual(estado["principal"]["skill"], "security-audit:security-audit")
        self.assertEqual(estado["principal"]["versao"], "abcuser")

    def test_pasta_solta_junto_com_plugin_avisa_conflito(self):
        self.registrar_plugin("user")
        self.skill_falsa(self.config / "skills" / "security-audit")
        _, estado = self.localizar()
        self.assertTrue(estado["conflito"])
        self.assertEqual(estado["principal"]["tipo"], "plugin", "a da loja tem preferência")

    def rodar_copia_da_nossa(self, destino):
        """Copia o programa para outro lugar, como se a nossa skill tivesse sido instalada ali."""
        scripts = destino / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy(PARCEIRO, scripts / Path(PARCEIRO).name)
        ambiente = dict(os.environ, CLAUDE_CONFIG_DIR=str(self.config))
        processo = rodar(scripts / Path(PARCEIRO).name, "localizar", "--projeto", self.projeto, ambiente=ambiente)
        processo_json = rodar(scripts / Path(PARCEIRO).name, "localizar", "--json", "--projeto", self.projeto,
                              ambiente=ambiente)
        return processo.stdout, json.loads(processo_json.stdout)

    def test_nossa_skill_copiada_avisa_para_trocar_pela_loja(self):
        saida, estado = self.rodar_copia_da_nossa(self.config / "skills" / "cybersecurity-hacker")
        self.assertEqual(estado["nossa_instalacao"], "pasta copiada")
        self.assertTrue(estado["trocar_para_loja"])
        self.assertIn("claude plugin install cybersecurity-hacker@hackers-do-marketing", saida)
        self.assertIn("atualização automática", saida)

    def test_nossa_skill_pela_loja_nao_avisa(self):
        destino = self.config / "plugins" / "cache" / "hackers-do-marketing" / "cybersecurity-hacker" / "abc123"
        saida, estado = self.rodar_copia_da_nossa(destino)
        self.assertEqual(estado["nossa_instalacao"], "loja")
        self.assertFalse(estado["trocar_para_loja"])
        self.assertNotIn("foi instalada copiando a pasta", saida)

    def test_pasta_de_desenvolvimento_nao_avisa(self):
        saida, estado = self.rodar_copia_da_nossa(self.temporaria / "projetos" / "cybersecurity-hacker")
        self.assertEqual(estado["nossa_instalacao"], "outra")
        self.assertNotIn("foi instalada copiando a pasta", saida)

    def test_pasta_que_nao_e_do_cloudflare_e_ignorada(self):
        pasta = self.config / "skills" / "security-audit"
        pasta.mkdir(parents=True)
        (pasta / "SKILL.md").write_text("---\nname: security-audit\n---\noutra coisa")
        _, estado = self.localizar()
        self.assertFalse(estado["instalada"])


@unittest.skipUnless(shutil.which("node") and rodar(PARCEIRO, "localizar").returncode == 0,
                     "skill do Cloudflare ou Node.js 18+ não instalados")
class ContratoAoVivo(unittest.TestCase):
    def test_contrato_com_a_versao_instalada(self):
        processo = rodar(PARCEIRO, "conferir-contrato")
        self.assertEqual(processo.returncode, 0, processo.stdout + processo.stderr)


if __name__ == "__main__":
    unittest.main()

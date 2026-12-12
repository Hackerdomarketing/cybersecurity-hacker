"""
Regras compartilhadas pelos scripts do MODO B (fonte única):
    - normalizar_severidade: "CRITICO", "critical", "Crítico" → "CRÍTICO"
    - extrair_objeto: acha o objeto JSON da resposta de um agente (puro, em bloco ```json ou no meio de texto)
    - mesmo_defeito: dois achados descrevem a mesma falha?
"""

import hashlib
import json
import re
import unicodedata

ORDEM = ["CRÍTICO", "ALTO", "MÉDIO", "BAIXO", "VALIDAÇÃO HUMANA"]
_SINONIMOS = {
    "CRITICO": "CRÍTICO", "CRITICAL": "CRÍTICO", "ALTO": "ALTO", "HIGH": "ALTO", "MEDIO": "MÉDIO", "MEDIUM": "MÉDIO",
    "MODERADO": "MÉDIO", "BAIXO": "BAIXO", "LOW": "BAIXO", "INFO": "BAIXO", "INFORMATIVO": "BAIXO",
    "INFORMATIONAL": "BAIXO", "VALIDACAO HUMANA": "VALIDAÇÃO HUMANA", "VALIDACAO": "VALIDAÇÃO HUMANA",
    "REQUER VALIDACAO HUMANA": "VALIDAÇÃO HUMANA", "NEEDS VALIDATION": "VALIDAÇÃO HUMANA", "?": "VALIDAÇÃO HUMANA",
}
VEREDITOS_DA_CONFERENCIA = {"confirmado", "refutado", "nao_e_seguranca", "peca_de_ataque", "incerto"}


def sem_acento(texto):
    return "".join(c for c in unicodedata.normalize("NFD", str(texto)) if unicodedata.category(c) != "Mn")


def normalizar_severidade(valor):
    """Devolve (severidade_padrao, reconhecida?)."""
    chave = re.sub(r"[\s_\-]+", " ", sem_acento(valor or "").upper()).strip()
    if chave in _SINONIMOS:
        return _SINONIMOS[chave], True
    return "VALIDAÇÃO HUMANA", False


def extrair_objeto(texto, chave_obrigatoria):
    """Acha o objeto JSON que contém `chave_obrigatoria`. Devolve (objeto, erro)."""
    texto = (texto or "").lstrip("﻿")
    try:
        dados = json.loads(texto)
        if isinstance(dados, dict) and chave_obrigatoria in dados:
            return dados, None
    except ValueError:
        pass
    candidatos = []
    for bloco in re.findall(r"```(?:json)?\s*\n(.*?)\n```", texto, re.S):
        try:
            dados = json.loads(bloco)
            if isinstance(dados, dict) and chave_obrigatoria in dados:
                candidatos.append(dados)
        except ValueError:
            continue
    if not candidatos:
        for inicio in [m.start() for m in re.finditer(r"\{", texto)]:
            fim = _fechamento(texto, inicio)
            if fim is None:
                continue
            try:
                dados = json.loads(texto[inicio:fim + 1])
            except ValueError:
                continue
            if isinstance(dados, dict) and chave_obrigatoria in dados:
                candidatos.append(dados)
                break
    if not candidatos:
        return None, f"nenhum objeto JSON com o campo '{chave_obrigatoria}' na resposta"
    if len({json.dumps(c, sort_keys=True) for c in candidatos}) > 1:
        return None, "a resposta tem mais de um objeto JSON diferente; não dá para saber qual vale"
    return candidatos[0], None


def _fechamento(texto, inicio):
    profundidade, em_texto, escapando = 0, False, False
    for i in range(inicio, len(texto)):
        c = texto[i]
        if em_texto:
            if escapando:
                escapando = False
            elif c == "\\":
                escapando = True
            elif c == '"':
                em_texto = False
        elif c == '"':
            em_texto = True
        elif c == "{":
            profundidade += 1
        elif c == "}":
            profundidade -= 1
            if profundidade == 0:
                return i
    return None


_PALAVRAS_VAZIAS = {"sem", "com", "nao", "para", "por", "dos", "das", "nos", "nas", "que", "uma", "the", "and",
                    "for", "not", "missing", "ausente", "falta", "esta", "pode", "ser"}


def _palavras(texto):
    return {p for p in re.findall(r"[a-z0-9]{3,}", sem_acento(texto).lower()) if p not in _PALAVRAS_VAZIAS}


def _arquivo_e_linha(onde):
    """O primeiro "arquivo:linha" do texto, mesmo com explicação depois
    ("servidor.py:155-157 (rota /site/...)" → ("servidor.py", 155)). Sem linha: (arquivo, None)."""
    texto = str(onde or "").strip()
    m = re.search(r"`?([\w./@\-]+\.[A-Za-z0-9]+):(\d+)", texto)
    if m:
        return m.group(1), int(m.group(2))
    m = re.match(r"\s*`?([^`:\s]+?)`?\s*$", texto)
    return (m.group(1), None) if m else (texto, None)


def mesmo_defeito(a, b):
    ta, tb = _palavras(a.get("titulo", "")), _palavras(b.get("titulo", ""))
    if ta and ta == tb and a.get("onde") == b.get("onde"):
        return True
    arquivo_a, linha_a = _arquivo_e_linha(a.get("onde"))
    arquivo_b, linha_b = _arquivo_e_linha(b.get("onde"))
    if not arquivo_a or arquivo_a != arquivo_b or arquivo_a.lower() in ("-", "ver evidência", "ver evidencia"):
        return False
    sobreposicao = len(ta & tb) / max(1, min(len(ta), len(tb)))
    perto = linha_a is not None and linha_b is not None and abs(linha_a - linha_b) <= 3
    mesmo_dominio = sem_acento(a.get("dominio", "")).lower() == sem_acento(b.get("dominio", "")).lower()
    mesma_linha = linha_a is not None and linha_a == linha_b
    return (perto and (mesmo_dominio or sobreposicao >= 0.3)) or (mesma_linha and sobreposicao >= 0.2) \
        or sobreposicao >= 0.6


def identificador(achado):
    base = "|".join(str(achado.get(k, "")) for k in ("dominio", "titulo", "onde"))
    return "A-" + hashlib.sha1(base.encode()).hexdigest()[:8]


def juntar_duplicados(achados):
    """Funde achados que descrevem a mesma falha. Mantém a maior severidade e soma quem achou."""
    unicos = []
    for achado in achados:
        igual = next((u for u in unicos if mesmo_defeito(u, achado)), None)
        if igual is None:
            unicos.append(dict(achado))
            continue
        igual["agentes"] = sorted(set(igual.get("agentes", [])) | set(achado.get("agentes", [])))
        manuais = [m for m in re.split(r"\s*;\s*", f"{igual.get('referencia') or ''};{achado.get('referencia') or ''}")
                   if m.strip()]
        igual["referencia"] = "; ".join(dict.fromkeys(manuais)) or igual.get("referencia")
        if ORDEM.index(achado["severidade"]) < ORDEM.index(igual["severidade"]):
            for chave in ("severidade", "titulo", "impacto", "fix", "padrao_correto", "atacante"):
                if achado.get(chave):
                    igual[chave] = achado[chave]
        igual.setdefault("tambem_relatado_como", []).append(f"{achado.get('titulo')} ({achado.get('onde')})")
        igual["confirmado_por_ataque"] = igual.get("confirmado_por_ataque") or achado.get("confirmado_por_ataque")
    return unicos

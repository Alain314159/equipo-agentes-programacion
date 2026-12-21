#!/usr/bin/env python3
"""Kit de reproduccion congelado para verificador ciego (fix4-f13).

Sin Gemini (orden 2026-12-20, g10): verifica otro agente Muse
ciego, sin las notas ni el razonamiento de quien lo encontro: solo
la prueba. Limitacion declarada: es la misma familia de modelos; la
independencia viene de la ceguera, el kit congelado y el control
negativo, no de otra familia. Este modulo construye ese kit.
`scripts/evidencia.py` lo completa con reproduccion en lab sin red,
CAS de evidencia, canario, niveles A/B/C y reporte en texto plano.

Un kit contiene SOLO lo permitido, por lista blanca en cada nivel:

    {"schema": "kit-ciego/1", "id": "...",
     "prueba":  {"archivos": [{"ruta": ..., "contenido": ...}],
                 "entrada": "...", "comando": ["python3", "repro.py"],
                 "esperado": {"codigo_salida": 1,
                              "salida_contiene": "..."}},
     "control": { ... misma forma ... },
     "sha256": "<hex>"}

- ``prueba`` es la reproduccion declarada (codigo/entrada/comando/
  esperado). ``control`` viaja junto a la prueba: una variante que
  NO debe disparar el fallo (otra entrada, otro comando u otro
  esperado). Sin control, o con un control identico a la prueba, el
  kit no discrimina y la puerta lo rechaza.
- Todo lo demas del finding (notas, razonamiento, hipotesis, causa,
  severidad, confianza, autor/buscador, descripcion...) queda fuera
  por construccion: ``construir_kit`` copia solo la lista blanca.
- ``sha256`` congela el kit: hash de la serializacion canonica
  (JSON, claves ordenadas) de todo el kit salvo el propio hash.
  Cambiar un byte despues invalida la verificacion.
- ``verificar_kit`` es la puerta: rechaza kit contaminado (claves
  prohibidas o desconocidas en cualquier nivel, marcadores de notas
  del buscador dentro de un campo permitido), hash ausente o que no
  coincide, prueba/control incompletos, control identico y secretos
  segun el escaner existente (``scripts/_escaner.py``, fuente unica)
  si es importable; si no lo es, aplica un respaldo minimo de
  patrones obvios y lo declara en el resultado (``escaner``), sin
  romper. Con ``exigir_escaner_existente=True`` la ausencia del
  escaner tambien rechaza (fail-closed para el integrador).

Residual declarado: la lista blanca no detecta razonamiento
disfrazado dentro de un campo permitido (p. ej. un comentario en el
codigo que cuente la hipotesis) mas alla de los marcadores
explicitos. Quien declara la repro no debe pegar notas en el codigo.

Punto de integracion (conectado en enjambre.py kit-ciego):

1. Al cerrar un finding con repro declarada, el orquestador llama
   ``kit = construir_kit(finding)`` y publica su ``kit["sha256"]``
   en la pizarra (meta) junto al veredicto que se pida.
2. ``familia_verificadora(familia_buscador)`` valida la familia del
   buscador y devuelve "claude" siempre (g10: nada despacha a
   Gemini; "gemini"/"google" solo valen como registro historico de
   quien encontro el finding en un run viejo; familia desconocida
   levanta ValueError: no se adivina).
3. ``prompt_verificador_ciego(kit)`` (flujo nuevo, g04) y
   ``prompt_verificador(kit, familia_buscador)`` (valida antes la
   familia) pasan la puerta y devuelven el texto a enviar SOLO al
   agente Muse verificador ciego. El prompt lleva el kit y nada
   del buscador: ni su familia, ni sus notas.
4. El veredicto solo cuenta si el verificador reproduce la prueba
   Y el control se comporta como su esperado; si el control tambien
   "falla", la prueba no discrimina y el finding queda no concluyente.

CLI minima:

    python3 kit_ciego.py build  --in finding.json --out kit.json
    python3 kit_ciego.py verify kit.json     # exit 0 ok, 2 rechazado

Solo biblioteca estandar.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import sys

SCHEMA = "kit-ciego/1"

# Lista blanca por nivel. Lo que no esta aqui no entra en el kit.
_CLAVES_KIT = {"schema", "id", "prueba", "control", "sha256"}
_CLAVES_PRUEBA = {"archivos", "entrada", "comando", "esperado",
                  "entorno", "timeout_segundos"}
_CLAVES_ARCHIVO = {"ruta", "contenido"}
_CLAVES_ESPERADO = {"codigo_salida", "salida_contiene",
                    "salida_exacta", "stderr_contiene",
                    "salida_no_contiene"}

# Claves prohibidas (normalizadas: minusculas, sin _/-/espacios).
# Aunque alguien recalcule el hash tras meterlas, la puerta rechaza.
_PROHIBIDAS = {
    "notas", "nota", "notasdelbuscador", "findernotes", "notes",
    "razonamiento", "reasoning", "pensamiento", "thinking",
    "chainofthought", "cot", "analisis", "analysis", "hipotesis",
    "hypothesis", "causa", "causaraiz", "rootcause", "explicacion",
    "explanation", "conclusion", "veredicto", "verdict", "severidad",
    "severity", "confianza", "confidence", "buscador", "finder",
    "autor", "author", "agente", "agent", "modelo", "model",
    "familia", "family", "descripcion", "description", "detalle",
    "detail", "evidencia", "evidence", "titulo", "title", "resumen",
    "summary",
}

# Marcadores explicitos de contaminacion dentro de un campo permitido.
_MARCADOR = re.compile(
    r"(?i)\b(?:notas?\s+del\s+buscador|razonamiento\s+del\s+buscador"
    r"|hip[oó]tesis\s+del\s+buscador|finder\s+notes?"
    r"|chain[\s-]of[\s-]thought)\b")

# Respaldo minimo si _escaner.py no es importable (copia suelta).
# No sustituye al escaner existente; solo cubre lo obvio.
_RESPALDO = [
    ("clave-privada", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("token-github", re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("clave-api", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("clave-aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("clave-api-google", re.compile(r"\bAIza[0-9A-Za-z_-]{35,}\b")),
    ("token-slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("secreto-asignado", re.compile(
        r"(?i)\b(?:api[_-]?key|token|password|passwd|secret)\s*[:=]\s*"
        r"[\"']?(?!(?:<|\[|x{3,}|\*{3,}|redact|example|placeholder))"
        r"[A-Za-z0-9_\-./+]{12,}")),
]

# Familias conocidas del buscador. "gemini"/"google" quedan solo
# como registro historico (runs viejos); el verificador es siempre
# un agente Muse ciego (g10, nada despacha a Gemini).
_FAMILIAS = {
    "claude": "claude", "anthropic": "claude", "muse": "claude",
    "gemini": "gemini", "google": "gemini",
}


class KitContaminado(ValueError):
    """El kit (o el finding) no pasa la puerta; .motivos lo explica."""

    def __init__(self, motivos):
        self.motivos = list(motivos)
        super().__init__("kit rechazado: " + "; ".join(self.motivos))


def _norm_clave(clave):
    return re.sub(r"[^a-z0-9]", "", str(clave).lower())


def _canonico(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def congelar(kit):
    """sha256 hex del kit sin su propio campo sha256."""
    sin_hash = {k: v for k, v in kit.items() if k != "sha256"}
    return hashlib.sha256(_canonico(sin_hash).encode("utf-8")).hexdigest()


# --- escaner existente (opcional, sin romper si falta) ---------------

_ESCANER = "sin-cargar"


def _cargar_escaner():
    global _ESCANER
    if _ESCANER != "sin-cargar":
        return _ESCANER
    _ESCANER = None
    try:
        import _escaner
        _ESCANER = _escaner.scan_secrets
        return _ESCANER
    except Exception:
        pass
    try:
        import importlib.util
        ruta = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "_escaner.py")
        spec = importlib.util.spec_from_file_location("_escaner", ruta)
        modulo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(modulo)
        _ESCANER = modulo.scan_secrets
    except Exception:
        _ESCANER = None
    return _ESCANER


def _escanear(texto):
    """(hallazgos [{'tipo','linea'}], origen) sin valores."""
    scan = _cargar_escaner()
    if scan is not None:
        return scan(texto), "existente"
    hallazgos = []
    for tipo, patron in _RESPALDO:
        for m in patron.finditer(texto):
            hallazgos.append(
                {"tipo": tipo,
                 "linea": texto.count("\n", 0, m.start()) + 1})
    return hallazgos, "respaldo-minimo"


# --- construccion desde un finding -----------------------------------

_ALIAS_PRUEBA = {
    "archivos": ("archivos", "files", "codigo", "code",
                 "repro_codigo", "fuente"),
    "entrada": ("entrada", "input", "stdin", "datos"),
    "comando": ("comando", "command", "cmd"),
    "esperado": ("esperado", "expected", "salida_esperada"),
    "entorno": ("entorno", "env", "environment"),
    "timeout_segundos": ("timeout_segundos", "timeout"),
}
_ALIAS_ESPERADO = {
    "codigo_salida": ("codigo_salida", "exit_code", "returncode",
                      "codigo"),
    "salida_contiene": ("salida_contiene", "stdout_contains",
                        "contiene", "contains"),
    "salida_exacta": ("salida_exacta", "stdout_exact", "exacta"),
    "stderr_contiene": ("stderr_contiene", "stderr_contains"),
    "salida_no_contiene": ("salida_no_contiene", "stdout_not_contains",
                           "no_contiene"),
}


def _primero(fuente, alias):
    for clave in alias:
        if isinstance(fuente, dict) and fuente.get(clave) is not None:
            return fuente[clave]
    return None


def _norm_archivos(valor, fuente):
    if valor is None:
        return None
    if isinstance(valor, str):
        ruta = _primero(fuente, ("ruta", "archivo", "path")) \
            or "codigo.txt"
        return [{"ruta": str(ruta), "contenido": valor}]
    if isinstance(valor, dict):
        return [{"ruta": str(r), "contenido": str(c)}
                for r, c in sorted(valor.items())]
    archivos = []
    for item in valor:
        if isinstance(item, dict):
            ruta = _primero(item, ("ruta", "path", "nombre", "name"))
            contenido = _primero(
                item, ("contenido", "content", "codigo", "code"))
            archivos.append({"ruta": str(ruta or "codigo.txt"),
                             "contenido": str(contenido or "")})
        else:
            archivos.append({"ruta": "codigo.txt",
                             "contenido": str(item)})
    return archivos


def _norm_esperado(valor):
    if valor is None:
        return None
    if isinstance(valor, str):
        return {"salida_contiene": valor}
    if isinstance(valor, (int, float)):
        return {"codigo_salida": int(valor)}
    esperado = {}
    for destino, alias in _ALIAS_ESPERADO.items():
        v = _primero(valor, alias)
        if v is not None:
            esperado[destino] = int(v) if destino == "codigo_salida" \
                else str(v)
    return esperado or None


def _norm_prueba(fuente):
    if not isinstance(fuente, dict):
        return None
    prueba = {}
    archivos = _norm_archivos(_primero(fuente, _ALIAS_PRUEBA["archivos"]),
                              fuente)
    if archivos:
        prueba["archivos"] = archivos
    entrada = _primero(fuente, _ALIAS_PRUEBA["entrada"])
    if entrada is not None:
        prueba["entrada"] = entrada if isinstance(entrada, str) \
            else _canonico(entrada)
    comando = _primero(fuente, _ALIAS_PRUEBA["comando"])
    if comando is not None:
        prueba["comando"] = shlex.split(comando) \
            if isinstance(comando, str) else [str(c) for c in comando]
    esperado = _norm_esperado(_primero(fuente, _ALIAS_PRUEBA["esperado"]))
    if esperado:
        prueba["esperado"] = esperado
    entorno = _primero(fuente, _ALIAS_PRUEBA["entorno"])
    if isinstance(entorno, dict) and entorno:
        prueba["entorno"] = {str(k): str(v)
                             for k, v in sorted(entorno.items())}
    timeout = _primero(fuente, _ALIAS_PRUEBA["timeout_segundos"])
    if timeout is not None:
        prueba["timeout_segundos"] = int(timeout)
    return prueba


def campos_excluidos(finding):
    """Nombres (sin valores) de campos del finding que no entran."""
    if not isinstance(finding, dict):
        return []
    usados = {"id", "finding_id", "repro", "reproduccion", "prueba",
              "control", "control_negativo", "negative_control"}
    for alias in _ALIAS_PRUEBA.values():
        usados.update(alias)
    return sorted(str(k) for k in finding if k not in usados)


def construir_kit(finding):
    """Kit congelado desde un finding/repro declarada.

    Copia solo la lista blanca; notas/razonamiento y cualquier otro
    campo del buscador quedan fuera. Levanta KitContaminado si falta
    prueba o control, o si lo permitido trae un secreto/marcador.
    """
    if not isinstance(finding, dict):
        raise KitContaminado(["finding no es un objeto"])
    repro = _primero(finding, ("repro", "reproduccion", "prueba"))
    prueba = _norm_prueba(repro if isinstance(repro, dict) else finding)
    control_fuente = _primero(
        finding, ("control", "control_negativo", "negative_control",
                  "control_prueba"))
    if control_fuente is None and isinstance(repro, dict):
        control_fuente = _primero(
            repro, ("control", "control_negativo", "negative_control"))
    control = _norm_prueba(control_fuente) \
        if isinstance(control_fuente, dict) else None
    kit = {
        "schema": SCHEMA,
        "id": str(_primero(finding, ("id", "finding_id")) or "sin-id"),
        "prueba": prueba or {},
        "control": control or {},
    }
    kit["sha256"] = congelar(kit)
    exigir_kit_limpio(kit)
    return kit


# --- puerta de verificacion -------------------------------------------

def _revisar_claves(obj, permitidas, donde, motivos):
    if not isinstance(obj, dict):
        motivos.append(f"{donde} no es un objeto")
        return False
    for clave in obj:
        if _norm_clave(clave) in _PROHIBIDAS:
            motivos.append(
                f"campo prohibido del buscador en {donde}: {clave}")
        elif clave not in permitidas:
            motivos.append(f"campo no permitido en {donde}: {clave}")
    return True


def _revisar_prueba(prueba, donde, motivos):
    if not _revisar_claves(prueba, _CLAVES_PRUEBA, donde, motivos):
        return
    comando = prueba.get("comando")
    if not (isinstance(comando, list) and comando
            and all(isinstance(c, str) and c for c in comando)):
        motivos.append(f"{donde} sin comando (lista argv no vacia)")
    esperado = prueba.get("esperado")
    if not isinstance(esperado, dict) or not esperado:
        motivos.append(f"{donde} sin esperado")
    else:
        _revisar_claves(esperado, _CLAVES_ESPERADO,
                        f"{donde}.esperado", motivos)
        codigo = esperado.get("codigo_salida")
        if codigo is not None and not isinstance(codigo, int):
            motivos.append(f"{donde}.esperado.codigo_salida no entero")
        for clave in _CLAVES_ESPERADO - {"codigo_salida"}:
            if clave in esperado \
                    and not isinstance(esperado[clave], str):
                motivos.append(f"{donde}.esperado.{clave} no es texto")
    archivos = prueba.get("archivos")
    if archivos is not None:
        if not isinstance(archivos, list) or not archivos:
            motivos.append(f"{donde}.archivos vacio o no es lista")
        else:
            for i, archivo in enumerate(archivos):
                donde_a = f"{donde}.archivos[{i}]"
                if not _revisar_claves(archivo, _CLAVES_ARCHIVO,
                                       donde_a, motivos):
                    continue
                ruta = archivo.get("ruta", "")
                if not isinstance(ruta, str) or not ruta \
                        or os.path.isabs(ruta) \
                        or ".." in ruta.replace("\\", "/").split("/"):
                    motivos.append(f"{donde_a}.ruta no relativa segura")
                if not isinstance(archivo.get("contenido"), str):
                    motivos.append(f"{donde_a}.contenido no es texto")
    if "entrada" in prueba and not isinstance(prueba["entrada"], str):
        motivos.append(f"{donde}.entrada no es texto")
    entorno = prueba.get("entorno")
    if entorno is not None:
        if not isinstance(entorno, dict) or not all(
                re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k))
                and isinstance(v, str)
                for k, v in entorno.items()):
            motivos.append(f"{donde}.entorno invalido")
    timeout = prueba.get("timeout_segundos")
    if timeout is not None and not (
            isinstance(timeout, int) and 1 <= timeout <= 3600):
        motivos.append(f"{donde}.timeout_segundos fuera de 1..3600")


def _prohibidas_en(obj, donde, motivos):
    """Claves prohibidas en cualquier profundidad (defensa extra)."""
    if isinstance(obj, dict):
        for clave, valor in obj.items():
            if _norm_clave(clave) in _PROHIBIDAS:
                motivos.append(
                    f"campo prohibido del buscador en {donde}: {clave}")
            _prohibidas_en(valor, f"{donde}.{clave}", motivos)
    elif isinstance(obj, list):
        for i, valor in enumerate(obj):
            _prohibidas_en(valor, f"{donde}[{i}]", motivos)


def _textos(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for valor in obj.values():
            yield from _textos(valor)
    elif isinstance(obj, list):
        for valor in obj:
            yield from _textos(valor)


def verificar_kit(kit, exigir_escaner_existente=False):
    """Puerta: {'ok', 'motivos', 'sha256', 'escaner'} sin valores."""
    motivos = []
    if not isinstance(kit, dict):
        return {"ok": False, "motivos": ["kit no es un objeto"],
                "sha256": None, "escaner": None}
    _revisar_claves(kit, _CLAVES_KIT, "kit", motivos)
    _prohibidas_en(kit, "kit", motivos)
    if kit.get("schema") != SCHEMA:
        motivos.append(f"schema no es {SCHEMA}")
    if not isinstance(kit.get("id"), str) or not kit["id"].strip():
        motivos.append("kit sin id")
    if "prueba" not in kit:
        motivos.append("kit sin prueba")
    else:
        _revisar_prueba(kit["prueba"], "prueba", motivos)
    if not kit.get("control"):
        motivos.append("kit sin control junto a la prueba")
    else:
        _revisar_prueba(kit["control"], "control", motivos)
        if kit.get("control") == kit.get("prueba"):
            motivos.append("control identico a la prueba: "
                           "no discrimina")
    declarado = kit.get("sha256")
    calculado = congelar(kit)
    if not isinstance(declarado, str) \
            or not re.fullmatch(r"[0-9a-f]{64}", declarado or ""):
        motivos.append("kit sin sha256 de congelacion valido")
    elif declarado != calculado:
        motivos.append("sha256 no coincide: kit alterado tras congelar")
    for texto in _textos(kit):
        if _MARCADOR.search(texto):
            motivos.append("marcador de notas del buscador dentro de "
                           "un campo permitido")
            break
    hallazgos, origen = _escanear(_canonico(kit))
    if hallazgos:
        tipos = ", ".join(sorted({h["tipo"] for h in hallazgos}))
        motivos.append(f"posible secreto/PII segun escaner "
                       f"({origen}): {tipos}")
    if exigir_escaner_existente and origen != "existente":
        motivos.append("escaner existente no importable y se exigio")
    # Sin duplicados, orden estable.
    motivos = list(dict.fromkeys(motivos))
    return {"ok": not motivos, "motivos": motivos,
            "sha256": calculado, "escaner": origen}


def exigir_kit_limpio(kit, exigir_escaner_existente=False):
    """Como verificar_kit pero levanta KitContaminado si rechaza."""
    resultado = verificar_kit(
        kit, exigir_escaner_existente=exigir_escaner_existente)
    if not resultado["ok"]:
        raise KitContaminado(resultado["motivos"])
    return resultado


# --- verificador Muse ciego ------------------------------------------

def familia_verificadora(familia_buscador):
    """Familia del verificador: "claude" siempre (g10).

    Valida que la familia del buscador sea conocida ("gemini" solo
    como registro historico); desconocida -> ValueError, no se
    adivina. Nunca devuelve "gemini": nada despacha a Gemini, el
    verificador es otro agente Muse ciego.
    """
    familia = _FAMILIAS.get(str(familia_buscador).strip().lower())
    if familia is None:
        raise ValueError(
            f"familia del buscador desconocida: {familia_buscador!r}; "
            "la independencia del verificador no se adivina")
    return "claude"


def prompt_verificador(kit, familia_buscador):
    """Texto ciego para el agente Muse verificador.

    Pasa la puerta antes de generar nada. No incluye la familia ni
    ningun dato del buscador: solo el kit congelado y la tarea.
    """
    exigir_kit_limpio(kit)
    familia_verificadora(familia_buscador)  # valida independencia
    return (
        "Eres un verificador independiente. Te doy un kit de "
        "reproduccion congelado (sha256 "
        f"{kit['sha256']}). No sabes quien lo preparo ni que concluyo; "
        "juzga solo la prueba.\n\n"
        "Ejecuta (o simula con rigor si no puedes ejecutar) la "
        "`prueba` y el `control` tal como estan declarados: crea los "
        "archivos, usa la entrada y el comando exactos, y compara "
        "con su `esperado`.\n\n"
        "Responde con este formato exacto:\n"
        "PRUEBA: REPRODUCE | NO-REPRODUCE | NO-CONCLUYENTE\n"
        "CONTROL: COMO-ESPERADO | NO-COMO-ESPERADO | NO-CONCLUYENTE\n"
        "EVIDENCIA: salida y codigo de salida observados en cada uno\n\n"
        "El control es una variante que no deberia disparar el "
        "fallo: si el control tambien se comporta como la prueba, "
        "di NO-CONCLUYENTE.\n\n"
        "Kit:\n" + json.dumps(kit, ensure_ascii=False, indent=2,
                              sort_keys=True) + "\n")


def prompt_verificador_ciego(kit):
    """Texto ciego para otro agente Muse (flujo sin Gemini).

    Pasa la puerta antes de generar nada. Declara la limitacion de
    misma familia en el propio prompt: la independencia es la
    ceguera + kit congelado + control, no otra familia."""
    exigir_kit_limpio(kit)
    return (
        "Eres un verificador independiente. Te doy un kit de "
        "reproduccion congelado (sha256 "
        f"{kit['sha256']}). No sabes quien lo preparo ni que concluyo; "
        "juzga solo la prueba. Limitacion declarada: eres de la "
        "misma familia de modelos que quien lo encontro; tu "
        "independencia es no ver sus notas, no otra familia.\n\n"
        "Ejecuta la `prueba` y el `control` tal como estan "
        "declarados, en un laboratorio sin red y con el comando "
        "como lista de argumentos (sin shell): crea los archivos, "
        "usa la entrada exacta y compara con su `esperado`. "
        "`python3 scripts/evidencia.py bundle` ya lo hace y deja "
        "la transcripcion en el CAS si tienes el bundle.\n\n"
        "Responde con este formato exacto:\n"
        "PRUEBA: REPRODUCE | NO-REPRODUCE | NO-CONCLUYENTE\n"
        "CONTROL: COMO-ESPERADO | NO-COMO-ESPERADO | NO-CONCLUYENTE\n"
        "EVIDENCIA: salida y codigo de salida observados en cada "
        "uno\n\n"
        "El control es una variante que no deberia disparar el "
        "fallo: si el control tambien se comporta como la prueba, "
        "el kit es invalido y el resultado es incierto "
        "(NO-CONCLUYENTE), nunca confirmado.\n\n"
        "Kit:\n" + json.dumps(kit, ensure_ascii=False, indent=2,
                              sort_keys=True) + "\n")


# --- CLI minima --------------------------------------------------------

def _leer_json(ruta):
    if ruta in (None, "-"):
        return json.load(sys.stdin)
    with open(ruta, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Kit de reproduccion congelado para verificador "
                    "Muse ciego.")
    sub = parser.add_subparsers(dest="comando_cli", required=True)
    p_build = sub.add_parser("build", help="finding JSON -> kit JSON")
    p_build.add_argument("--in", dest="entrada", default="-")
    p_build.add_argument("--out", dest="salida", default=None)
    p_verify = sub.add_parser("verify", help="puerta sobre un kit")
    p_verify.add_argument("kit", nargs="?", default="-")
    p_verify.add_argument("--exigir-escaner", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.comando_cli == "build":
            finding = _leer_json(args.entrada)
            kit = construir_kit(finding)
            texto = json.dumps(kit, ensure_ascii=False, indent=2,
                               sort_keys=True) + "\n"
            if args.salida:
                with open(args.salida, "w", encoding="utf-8") as fh:
                    fh.write(texto)
                print(json.dumps(
                    {"ok": True, "sha256": kit["sha256"],
                     "excluidos": campos_excluidos(finding)},
                    ensure_ascii=False))
            else:
                sys.stdout.write(texto)
            return 0
        kit = _leer_json(args.kit)
        resultado = verificar_kit(
            kit, exigir_escaner_existente=args.exigir_escaner)
        print(json.dumps(resultado, ensure_ascii=False))
        return 0 if resultado["ok"] else 2
    except KitContaminado as exc:
        print(json.dumps({"ok": False, "motivos": exc.motivos},
                         ensure_ascii=False))
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "motivos": [str(exc)]},
                         ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

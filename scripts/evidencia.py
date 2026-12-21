#!/usr/bin/env python3
"""Evidencia bundle de un comando: kit ciego + reproduccion + reporte.

Fase 2 (kit ciego + evidencia bundle) sin Gemini: el verificador es
otro agente Muse ciego. Limitacion declarada en cada salida: es la
misma familia de modelos; la independencia viene de la ceguera (solo
la prueba, sin notas del buscador), el kit congelado y el control
negativo, no de otra familia.

Un solo comando hace todo el bundle:

    python3 scripts/evidencia.py bundle finding.json \
        --out <trabajo>/evidencia [--autor A --reproductor B]
    python3 scripts/evidencia.py reproduce <trabajo>/evidencia
    python3 scripts/evidencia.py verificar <trabajo>/evidencia
    python3 scripts/evidencia.py reporte   <trabajo>/evidencia

(Equivalente: `enjambre.py evidencia bundle ...`.)

Que contiene el bundle (CAS por trabajo):

    <out>/manifiesto.json          manifiesto raiz (JSON canonico)
    <out>/manifiesto.sha256        hash raiz que lo cita
    <out>/objects/sha256/xx/rest   objetos por contenido (0444)

Objetos: kit congelado, prompt ciego, reporte en texto plano,
transcripciones de prueba y control, y cada archivo de la prueba y
del control. El manifiesto lista cada objeto por rol y sha256, la
tabla de decision, el nivel, el canario (solo su hash) y la
limitacion de misma familia. Cambiar un byte de un objeto o del
manifiesto rompe `verificar` y `reproduce`.

Reproduccion en lab sin red, argv sin shell: los archivos del kit se
materializan en un lab temporal y el comando corre como lista argv
(nunca shell) dentro de `unshare -rn` (namespace de red sin salida)
+ bubblewrap (solo /usr en lectura, /tmp privado, entorno limpio,
lab escribible en /lab). Si el aislamiento no esta disponible o no
funciona, NO se ejecuta con red creyendo que no la hay: el resultado
es `uncertain` con el motivo (fail-closed). Presupuesto total por
defecto 60 s entre prueba y control: el proyecto lo ejecuta en un
minuto.

Control negativo, tabla completa (cumple = se comporta como su
esperado declarado):

    prueba si + control si  -> confirmed (solo nivel A)
    prueba si + control no  -> uncertain, kit invalido: el control
                               tambien dispara, no discrimina
    prueba no + control si  -> rejected
    prueba no + control no  -> uncertain, kit invalido
    timeout/error/aislamiento en cualquiera -> uncertain

Niveles: A ejecutable (kit con prueba+control; unico que puede dar
confirmed), B inspeccionable (hay archivos pero no kit ejecutable
completo; maximo uncertain en el bundle), C juicio/diseno (sin
archivos ni comando; maximo uncertain). Autor == reproductor
declarado tambien capa confirmed a uncertain.

Canario anti-filtracion: se planta un token unico en las notas del
buscador antes de construir el kit y se escanean TODOS los bytes que
van a salir (kit, prompt, reporte, manifiesto, transcripciones y
archivos) buscandolo, junto a los canarios que declare el llamador
(--canario). Si aparece, no se escribe bundle: filtracion. En el
manifiesto solo queda el sha256 del canario, nunca el canario.

Residual declarado: mismo uid es integridad de proceso, no frontera
OS absoluta; la lista blanca no detecta razonamiento disfrazado en
un comentario del codigo mas alla de los marcadores del kit.

Solo biblioteca estandar.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import platform
import re
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SCHEMA = "evidencia-bundle/1"
LIMITACION = ("misma familia de modelos: independencia por ceguera "
              "(sin notas del buscador), kit congelado y control, "
              "no por familia")
VERIFICADOR = "agente-claude-ciego"
TIMEOUT_TOTAL_DEFECTO = 60
SALIDA_MAX_BYTES = 65536

_AQUI = os.path.dirname(os.path.abspath(__file__))


def _cargar_kit_ciego():
    spec = importlib.util.spec_from_file_location(
        "evidencia_kit_ciego", os.path.join(_AQUI, "kit_ciego.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


kc = _cargar_kit_ciego()


class EvidenciaError(ValueError):
    """Bundle rechazado; .motivos lo explica sin valores secretos."""

    def __init__(self, motivos):
        self.motivos = list(motivos)
        super().__init__("; ".join(self.motivos))


def _canonico(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def _sha256(datos):
    return hashlib.sha256(datos).hexdigest()


# --- tabla de decision (control negativo completo) -------------------

def tabla_decision(prueba_cumple, control_cumple):
    """(resultado, kit_valido, motivo). None = no concluyente."""
    if prueba_cumple is None or control_cumple is None:
        return ("uncertain", False,
                "prueba o control no concluyente (timeout, error de "
                "ejecucion o aislamiento no disponible)")
    if prueba_cumple and control_cumple:
        return ("confirmed", True,
                "la prueba reproduce y el control se comporta como "
                "su esperado")
    if prueba_cumple and not control_cumple:
        return ("uncertain", False,
                "kit invalido: la prueba reproduce pero el control "
                "tambien dispara; no discrimina")
    if not prueba_cumple and control_cumple:
        return ("rejected", True,
                "la prueba no reproduce y el control se comporta "
                "como su esperado")
    return ("uncertain", False,
            "kit invalido: ni la prueba ni el control se comportan "
            "como su esperado")


def cumple_esperado(esperado, codigo_salida, stdout, stderr):
    """True si lo observado cumple todo lo declarado en esperado."""
    if "codigo_salida" in esperado \
            and codigo_salida != esperado["codigo_salida"]:
        return False
    if "salida_contiene" in esperado \
            and esperado["salida_contiene"] not in stdout:
        return False
    if "salida_exacta" in esperado \
            and stdout != esperado["salida_exacta"]:
        return False
    if "stderr_contiene" in esperado \
            and esperado["stderr_contiene"] not in stderr:
        return False
    if "salida_no_contiene" in esperado \
            and esperado["salida_no_contiene"] in stdout:
        return False
    return True


# --- ejecucion en lab sin red, argv sin shell ------------------------

_ENV_SECRETO = re.compile(
    r"token|secret|passw|credential|api_?key|access_?key|private|"
    r"_key($|_)|session|cookie|bearer|(^|_)auth($|_)", re.IGNORECASE)
_ENV_RESERVADAS = {"PATH", "HOME", "TMPDIR", "PYTHONDONTWRITEBYTECODE"}


def _envolver(comando, lab, entorno):
    """argv envuelto en unshare -rn + bwrap, o None si no hay
    aislamiento. Nunca devuelve el comando pelado: sin aislamiento
    no se ejecuta (fail-closed, sin red de verdad o nada)."""
    unshare = shutil.which("unshare")
    bwrap = shutil.which("bwrap")
    if not unshare or not bwrap:
        return None
    argv = [unshare, "-rn", bwrap,
            "--ro-bind", "/usr", "/usr"]
    for enlace in ("bin", "lib", "lib32", "lib64", "libx32", "sbin"):
        ruta = "/" + enlace
        if os.path.islink(ruta):
            argv += ["--symlink", os.readlink(ruta), ruta]
        elif os.path.isdir(ruta):
            argv += ["--ro-bind", ruta, ruta]
    for nombre in ("resolv.conf", "hosts", "nsswitch.conf",
                   "passwd", "group", "localtime"):
        src = os.path.join("/etc", nombre)
        if os.path.exists(src):
            argv += ["--ro-bind", src, src]
    # Sin --proc: bajo `unshare -rn` montar proc con pid propio
    # falla en esta VM (Operation not permitted, medido); el lab
    # no lo necesita y se prefiere el namespace de pid.
    argv += ["--dev", "/dev",
             "--tmpfs", "/tmp",
             "--die-with-parent", "--new-session",
             "--unshare-pid", "--unshare-ipc", "--unshare-uts",
             "--cap-drop", "ALL", "--clearenv",
             "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
             "--setenv", "HOME", "/tmp",
             "--setenv", "TMPDIR", "/tmp",
             "--setenv", "PYTHONDONTWRITEBYTECODE", "1"]
    for nombre, valor in sorted((entorno or {}).items()):
        argv += ["--setenv", nombre, valor]
    argv += ["--bind", lab, "/lab", "--chdir", "/lab", "--"]
    return argv + list(comando)


_AISLAMIENTO_OK = None


def aislamiento_disponible():
    """Prueba real (una vez): true dentro del envoltorio sin red."""
    global _AISLAMIENTO_OK
    if _AISLAMIENTO_OK is None:
        _AISLAMIENTO_OK = False
        with tempfile.TemporaryDirectory(
                prefix="evidencia-lab-") as lab:
            envuelto = _envolver(["/usr/bin/true"], lab, {})
            if envuelto is not None:
                try:
                    r = subprocess.run(envuelto, capture_output=True,
                                       timeout=15)
                    _AISLAMIENTO_OK = r.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    _AISLAMIENTO_OK = False
    return _AISLAMIENTO_OK


def _limites(timeout):
    def aplicar():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (16 * 1024 * 1024, 16 * 1024 * 1024))
        cpu = int(timeout) + 5
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    return aplicar


def ejecutar_prueba(prueba, timeout):
    """Ejecuta una prueba/control del kit en lab sin red.

    Devuelve dict con cumple (True/False/None no concluyente),
    codigo_salida, stdout, stderr, duracion_s, aislamiento y error.
    argv siempre lista, shell nunca."""
    base = {"comando": list(prueba.get("comando") or []),
            "esperado": prueba.get("esperado") or {},
            "cumple": None, "codigo_salida": None, "stdout": "",
            "stderr": "", "duracion_s": 0.0,
            "aislamiento": "unshare-net+bwrap", "error": None}
    entorno = prueba.get("entorno") or {}
    for nombre in entorno:
        if nombre in _ENV_RESERVADAS or _ENV_SECRETO.search(nombre) \
                or nombre.startswith(("LD_", "DYLD_", "PYTHON")):
            base["error"] = (f"entorno rechazado: {nombre} parece "
                             "secreto o carga codigo")
            return base
    if not aislamiento_disponible():
        base["aislamiento"] = "no-disponible"
        base["error"] = ("aislamiento sin red no disponible "
                         "(unshare/bwrap): no se ejecuta con red")
        return base
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="evidencia-lab-") as lab:
        for archivo in prueba.get("archivos") or []:
            ruta = archivo["ruta"]
            destino = os.path.normpath(os.path.join(lab, ruta))
            if not destino.startswith(os.path.abspath(lab) + os.sep):
                base["error"] = f"ruta de archivo insegura: {ruta}"
                return base
            os.makedirs(os.path.dirname(destino), exist_ok=True)
            with open(destino, "w", encoding="utf-8") as fh:
                fh.write(archivo["contenido"])
        envuelto = _envolver(base["comando"], lab, entorno)
        proc = subprocess.Popen(
            envuelto, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, start_new_session=True,
            preexec_fn=_limites(timeout))
        try:
            salida, errores = proc.communicate(
                input=(prueba.get("entrada") or "").encode("utf-8"),
                timeout=timeout)
            base["codigo_salida"] = proc.returncode
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            salida, errores = proc.communicate()
            base["error"] = f"timeout tras {timeout:g} s"
        base["duracion_s"] = round(time.monotonic() - inicio, 3)
        base["stdout"] = salida[:SALIDA_MAX_BYTES].decode(
            "utf-8", "replace")
        base["stderr"] = errores[:SALIDA_MAX_BYTES].decode(
            "utf-8", "replace")
        if base["error"] is None:
            if base["stderr"].startswith(("bwrap:", "unshare:")):
                base["error"] = ("fallo del aislamiento: "
                                 + base["stderr"].splitlines()[0])
            else:
                base["cumple"] = cumple_esperado(
                    base["esperado"], base["codigo_salida"],
                    salida.decode("utf-8", "replace"),
                    errores.decode("utf-8", "replace"))
    return base


def reproducir_kit(kit, timeout_total=TIMEOUT_TOTAL_DEFECTO):
    """Prueba + control con presupuesto total; tabla completa."""
    kc.exigir_kit_limpio(kit, exigir_escaner_existente=True)
    mitad = max(1.0, timeout_total / 2)
    t_prueba = min(float(kit["prueba"].get("timeout_segundos")
                         or mitad), mitad)
    t_control = min(float(kit["control"].get("timeout_segundos")
                          or mitad), mitad)
    prueba = ejecutar_prueba(kit["prueba"], t_prueba)
    control = ejecutar_prueba(kit["control"], t_control)
    resultado, kit_valido, motivo = tabla_decision(
        prueba["cumple"], control["cumple"])
    return {"prueba": prueba, "control": control,
            "resultado": resultado, "kit_valido": kit_valido,
            "motivo": motivo,
            "duracion_s": round(prueba["duracion_s"]
                                + control["duracion_s"], 3)}


# --- CAS --------------------------------------------------------------

def _ruta_objeto(out, sha):
    return os.path.join(out, "objects", "sha256", sha[:2], sha[2:])


def _guardar_objeto(out, datos):
    sha = _sha256(datos)
    ruta = _ruta_objeto(out, sha)
    if not os.path.exists(ruta):
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(ruta))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(datos)
            os.chmod(tmp, 0o444)
            os.rename(tmp, ruta)
        except BaseException:
            if os.path.exists(tmp):
                os.chmod(tmp, 0o644)
                os.unlink(tmp)
            raise
    return sha


def _leer_objeto(out, sha):
    with open(_ruta_objeto(out, sha), "rb") as fh:
        return fh.read()


# --- niveles ----------------------------------------------------------

def _archivos_inspeccionables(finding):
    """Archivos declarados aunque no haya kit ejecutable (nivel B)."""
    repro = kc._primero(finding, ("repro", "reproduccion", "prueba"))
    fuente = repro if isinstance(repro, dict) else finding
    prueba = kc._norm_prueba(fuente) or {}
    return prueba.get("archivos") or []


def determinar_nivel(finding, solicitado="auto"):
    """(nivel, kit_o_None, motivos_si_no_A). A exige kit completo."""
    if solicitado not in ("auto", "A", "B", "C"):
        raise EvidenciaError([f"nivel desconocido: {solicitado}"])
    declarado = str(finding.get("nivel") or "").upper()
    if solicitado == "auto" and declarado in ("A", "B", "C"):
        solicitado = declarado
    kit, motivos = None, []
    try:
        kit = kc.construir_kit(finding)
        kc.exigir_kit_limpio(kit, exigir_escaner_existente=True)
    except kc.KitContaminado as exc:
        motivos = exc.motivos
    if solicitado == "A" and kit is None:
        raise EvidenciaError(
            ["nivel A exige kit ejecutable con prueba y control"]
            + motivos)
    if solicitado in ("B", "C"):
        return solicitado, kit, motivos
    if kit is not None:
        return "A", kit, []
    return ("B" if _archivos_inspeccionables(finding) else "C",
            None, motivos)


# --- reporte en texto plano ------------------------------------------

def _resumen_salida(texto, max_lineas=5):
    lineas = [ln.rstrip() for ln in (texto or "").splitlines()
              if ln.strip()]
    if not lineas:
        return "(sin salida)"
    resumen = " / ".join(lineas[:max_lineas])
    return resumen[:300]


def texto_reporte(datos):
    """Reporte de seguridad en texto plano, sin formato de IA:
    sin markdown, sin emojis, frases directas. Lo que el proyecto
    necesita para reproducirlo en un minuto y nada del buscador."""
    lineas = []
    lineas.append(datos["titulo"])
    lineas.append("")
    if datos.get("proyecto"):
        lineas.append(f"Proyecto: {datos['proyecto']}")
    if datos.get("commit"):
        lineas.append(f"Commit probado: {datos['commit']}")
    lineas.append(f"Identificador: {datos['id']}")
    lineas.append(f"Nivel de evidencia: {datos['nivel']}")
    lineas.append(f"Resultado: {datos['resultado']}")
    lineas.append("")
    if datos["nivel"] == "A" and datos.get("reproduccion"):
        rep = datos["reproduccion"]
        lineas.append("Como reproducirlo (menos de un minuto):")
        lineas.append(
            "  python3 scripts/evidencia.py reproduce <carpeta "
            "del bundle>")
        lineas.append(
            "Eso verifica los hashes, materializa los archivos del "
            "kit en un laboratorio temporal sin red y ejecuta la "
            "prueba y el control como lista de argumentos, sin "
            "shell. Tambien se puede hacer a mano:")
        for nombre in ("prueba", "control"):
            r = rep[nombre]
            lineas.append(
                f"  {nombre}: comando {r['comando']!r}, esperado "
                f"{r['esperado']!r}")
        lineas.append("")
        for nombre in ("prueba", "control"):
            r = rep[nombre]
            cumple = {True: "como esperado", False: "no como "
                      "esperado", None: "no concluyente"}[r["cumple"]]
            lineas.append(
                f"{nombre.capitalize()}: {cumple}. Codigo de "
                f"salida {r['codigo_salida']}. Salida: "
                f"{_resumen_salida(r['stdout'])}")
            if r.get("error"):
                lineas.append(f"  Error: {r['error']}")
        lineas.append("")
        lineas.append(f"Conclusion: {datos['motivo']}.")
    elif datos["nivel"] == "B":
        lineas.append(
            "No hay reproduccion ejecutable completa (falta el kit "
            "con prueba y control), asi que el resultado maximo es "
            "incierto hasta que otro agente inspeccione los "
            "archivos del bundle a ciegas.")
        lineas.append(f"Conclusion: {datos['motivo']}.")
    else:
        lineas.append(
            "Es un juicio de diseno sin prueba ejecutable ni "
            "archivos inspeccionables: el resultado maximo es "
            "incierto y no debe confirmarse sin evidencia nueva.")
        lineas.append(f"Conclusion: {datos['motivo']}.")
    lineas.append("")
    if datos.get("kit_sha256"):
        lineas.append(f"Kit congelado sha256: {datos['kit_sha256']}")
    lineas.append(
        "El hash raiz del manifiesto esta en manifiesto.sha256, "
        "junto a manifiesto.json en la carpeta del bundle; citar "
        "ese hash cita todo el bundle.")
    lineas.append(
        "Verificador: otro agente Muse ciego, sin las notas de "
        "quien encontro el fallo. Limitacion: " + LIMITACION + ".")
    lineas.append(
        "El canario plantado en las notas no aparece en este "
        "bundle; si apareciera, el bundle se habria rechazado.")
    return "\n".join(lineas) + "\n"


# --- bundle -----------------------------------------------------------

def _norm_persona(nombre):
    return re.sub(r"[^a-z0-9]", "", str(nombre or "").lower())


def construir_bundle(finding, out, nivel="auto", autor=None,
                     reproductor=None, titulo=None, proyecto=None,
                     commit=None, canarios=(),
                     timeout_total=TIMEOUT_TOTAL_DEFECTO):
    """Kit + reproduccion + CAS + manifiesto + reporte, un comando.

    No escribe nada si el canario se filtra o el kit no pasa la
    puerta. Devuelve el resumen con el hash raiz."""
    if not isinstance(finding, dict):
        raise EvidenciaError(["finding no es un objeto"])
    # Canario auto: plantado solo en las notas del buscador. Si la
    # lista blanca funciona, jamas llega a ningun objeto de salida.
    canario_auto = "canario-" + secrets.token_hex(16)
    con_canario = copy.deepcopy(finding)
    notas = str(con_canario.get("notas") or "")
    con_canario["notas"] = (notas + " " + canario_auto).strip()
    todos_canarios = [canario_auto] + [c for c in canarios if c]

    nivel_real, kit, motivos_no_a = determinar_nivel(
        con_canario, nivel)
    reproduccion = None
    if nivel_real == "A":
        reproduccion = reproducir_kit(kit, timeout_total)
        resultado = reproduccion["resultado"]
        motivo = reproduccion["motivo"]
        kit_valido = reproduccion["kit_valido"]
    else:
        resultado, kit_valido = "uncertain", False
        motivo = ("nivel " + nivel_real + ": sin kit ejecutable "
                  "completo no se confirma"
                  + (" (" + "; ".join(motivos_no_a) + ")"
                     if motivos_no_a else ""))
    if resultado == "confirmed" and autor and reproductor \
            and _norm_persona(autor) == _norm_persona(reproductor):
        resultado = "uncertain"
        motivo = ("la prueba reproduce con control correcto, pero "
                  "autor y reproductor son la misma persona: falta "
                  "reproduccion por otro agente")

    id_finding = str(finding.get("id")
                     or finding.get("finding_id") or "sin-id")
    titulo_real = titulo or f"Fallo {id_finding}"
    prompt = kc.prompt_verificador_ciego(kit) if kit else None

    # Objetos en memoria primero: el canario se busca en todo antes
    # de escribir un solo byte al CAS.
    objetos = []  # (rol, bytes)
    if kit:
        objetos.append(("kit", _canonico(kit)))
        objetos.append(("prompt-ciego", prompt.encode("utf-8")))
        for nombre in ("prueba", "control"):
            for archivo in kit[nombre].get("archivos") or []:
                objetos.append(
                    (f"archivo:{nombre}/{archivo['ruta']}",
                     archivo["contenido"].encode("utf-8")))
    else:
        for archivo in _archivos_inspeccionables(finding):
            ruta = archivo["ruta"]
            if os.path.isabs(ruta) \
                    or ".." in ruta.replace("\\", "/").split("/"):
                raise EvidenciaError(
                    [f"ruta de archivo insegura: {ruta}"])
            objetos.append(
                (f"archivo:inspeccion/{ruta}",
                 archivo["contenido"].encode("utf-8")))
    if reproduccion:
        for nombre in ("prueba", "control"):
            r = reproduccion[nombre]
            transcripcion = {
                "comando": r["comando"], "esperado": r["esperado"],
                "cumple": r["cumple"],
                "codigo_salida": r["codigo_salida"],
                "stdout": r["stdout"], "stderr": r["stderr"],
                "error": r["error"],
                "aislamiento": r["aislamiento"],
                "shell": False, "red": False}
            objetos.append((f"transcripcion-{nombre}",
                            _canonico(transcripcion)))

    manifiesto = {
        "schema": SCHEMA,
        "id": id_finding,
        "nivel": nivel_real,
        "resultado": resultado,
        "kit_valido": kit_valido,
        "motivo": motivo,
        "kit_sha256": kit["sha256"] if kit else None,
        "verificador": VERIFICADOR,
        "limitacion": LIMITACION,
        "autor": autor,
        "reproductor": reproductor,
        "canario": {"sha256": _sha256(canario_auto.encode()),
                    "filtrado": False,
                    "externos": len(todos_canarios) - 1},
        "entorno": {"python": platform.python_version(),
                    "plataforma": platform.system(),
                    "red": False, "shell": False,
                    "aislamiento": "unshare-net+bwrap"},
        "tabla": {
            "prueba_cumple": (reproduccion["prueba"]["cumple"]
                              if reproduccion else None),
            "control_cumple": (reproduccion["control"]["cumple"]
                               if reproduccion else None)},
        "objetos": [{"rol": rol, "sha256": _sha256(datos),
                     "bytes": len(datos)}
                    for rol, datos in objetos],
    }
    # El reporte no cita el hash raiz (seria un ciclo: el manifiesto
    # incluye el hash del reporte); la raiz vive fuera, en
    # manifiesto.sha256, y citarla cita todo el bundle.
    reporte = texto_reporte({
        "titulo": titulo_real, "proyecto": proyecto,
        "commit": commit, "id": id_finding, "nivel": nivel_real,
        "resultado": resultado, "motivo": motivo,
        "reproduccion": reproduccion,
        "kit_sha256": kit["sha256"] if kit else None})
    objetos.append(("reporte", reporte.encode("utf-8")))
    manifiesto["objetos"] = [
        {"rol": rol, "sha256": _sha256(datos), "bytes": len(datos)}
        for rol, datos in objetos]
    manifiesto_bytes = _canonico(manifiesto)
    raiz = _sha256(manifiesto_bytes)

    for rol, datos in objetos + [("manifiesto", manifiesto_bytes)]:
        for canario in todos_canarios:
            if canario.encode("utf-8") in datos:
                raise EvidenciaError(
                    [f"canario filtrado en {rol}: las notas del "
                     "buscador llegaron a la salida; bundle "
                     "rechazado sin escribir nada"])
        # Ningun objeto lleva secretos, tampoco en nivel B/C ni en
        # el titulo/reporte/transcripcion: fail-closed sin valores.
        hallazgos, _origen = kc._escanear(
            datos.decode("utf-8", "ignore"))
        if hallazgos:
            tipos = ", ".join(sorted({h["tipo"]
                                       for h in hallazgos}))
            raise EvidenciaError(
                [f"posible secreto en {rol} segun escaner: "
                 f"{tipos}; bundle rechazado sin escribir nada"])

    os.makedirs(out, exist_ok=True)
    for _rol, datos in objetos:
        _guardar_objeto(out, datos)
    _guardar_objeto(out, manifiesto_bytes)
    with open(os.path.join(out, "manifiesto.json"), "wb") as fh:
        fh.write(manifiesto_bytes)
    with open(os.path.join(out, "manifiesto.sha256"), "w",
              encoding="utf-8") as fh:
        fh.write(raiz + "\n")
    return {"ok": True, "id": id_finding, "nivel": nivel_real,
            "resultado": resultado, "kit_valido": kit_valido,
            "motivo": motivo,
            "kit_sha256": kit["sha256"] if kit else None,
            "manifiesto_sha256": raiz,
            "canario_filtrado": False,
            "verificador": VERIFICADOR, "limitacion": LIMITACION,
            "duracion_s": (reproduccion["duracion_s"]
                           if reproduccion else 0.0),
            "out": os.path.abspath(out)}


def verificar_bundle(out):
    """Hashes CAS + raiz + kit. {'ok', 'motivos', 'manifiesto'}."""
    motivos = []
    try:
        with open(os.path.join(out, "manifiesto.json"), "rb") as fh:
            manifiesto_bytes = fh.read()
        with open(os.path.join(out, "manifiesto.sha256"),
                  encoding="utf-8") as fh:
            raiz_declarada = fh.read().strip()
    except OSError as exc:
        return {"ok": False, "motivos": [str(exc)], "manifiesto": None}
    if _sha256(manifiesto_bytes) != raiz_declarada:
        motivos.append("hash raiz no coincide con manifiesto.json")
    try:
        manifiesto = json.loads(manifiesto_bytes)
    except json.JSONDecodeError:
        return {"ok": False, "motivos": motivos
                + ["manifiesto no es JSON"], "manifiesto": None}
    if manifiesto.get("schema") != SCHEMA:
        motivos.append(f"schema no es {SCHEMA}")
    for entrada in manifiesto.get("objetos") or []:
        sha = entrada.get("sha256") or ""
        try:
            datos = _leer_objeto(out, sha)
        except OSError:
            motivos.append(f"objeto ausente: {entrada.get('rol')}")
            continue
        if _sha256(datos) != sha or len(datos) != entrada.get("bytes"):
            motivos.append(f"objeto alterado: {entrada.get('rol')}")
    if manifiesto.get("kit_sha256"):
        kit = _objeto_por_rol(out, manifiesto, "kit")
        if kit is None:
            motivos.append("objeto kit ausente o alterado")
        else:
            puerta = kc.verificar_kit(
                kit, exigir_escaner_existente=True)
            if not puerta["ok"]:
                motivos += puerta["motivos"]
            if kit.get("sha256") != manifiesto["kit_sha256"]:
                motivos.append("kit_sha256 del manifiesto no casa")
    return {"ok": not motivos, "motivos": motivos,
            "manifiesto": manifiesto,
            "manifiesto_sha256": _sha256(manifiesto_bytes)}


def _objeto_por_rol(out, manifiesto, rol):
    for entrada in manifiesto.get("objetos") or []:
        if entrada.get("rol") == rol:
            try:
                datos = _leer_objeto(out, entrada["sha256"])
            except OSError:
                return None
            if rol in ("kit",):
                try:
                    return json.loads(datos)
                except json.JSONDecodeError:
                    return None
            return datos
    return None


def reproducir_bundle(out, reproductor=None,
                      timeout_total=TIMEOUT_TOTAL_DEFECTO):
    """Verifica hashes y re-ejecuta prueba+control desde el CAS."""
    verificacion = verificar_bundle(out)
    if not verificacion["ok"]:
        raise EvidenciaError(verificacion["motivos"])
    manifiesto = verificacion["manifiesto"]
    if manifiesto["nivel"] != "A":
        return {"ok": True, "nivel": manifiesto["nivel"],
                "resultado": "uncertain",
                "motivo": "nivel " + manifiesto["nivel"]
                + ": nada ejecutable que reproducir",
                "manifiesto_sha256":
                    verificacion["manifiesto_sha256"]}
    kit = _objeto_por_rol(out, manifiesto, "kit")
    rep = reproducir_kit(kit, timeout_total)
    resultado, motivo = rep["resultado"], rep["motivo"]
    autor = manifiesto.get("autor")
    if resultado == "confirmed" and autor and reproductor \
            and _norm_persona(autor) == _norm_persona(reproductor):
        resultado = "uncertain"
        motivo = ("autor y reproductor son la misma persona: falta "
                  "reproduccion por otro agente")
    return {"ok": True, "nivel": "A", "resultado": resultado,
            "kit_valido": rep["kit_valido"], "motivo": motivo,
            "tabla": {"prueba_cumple": rep["prueba"]["cumple"],
                      "control_cumple": rep["control"]["cumple"]},
            "duracion_s": rep["duracion_s"],
            "manifiesto_sha256": verificacion["manifiesto_sha256"],
            "resultado_original": manifiesto["resultado"],
            "coincide_con_original":
                resultado == manifiesto["resultado"]}


# --- CLI ---------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evidencia bundle: kit ciego, reproduccion sin "
                    "red y reporte en un comando (sin Gemini).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_bundle = sub.add_parser(
        "bundle", help="finding JSON -> bundle completo")
    p_bundle.add_argument("finding")
    p_bundle.add_argument("--out", required=True)
    p_bundle.add_argument("--nivel", default="auto",
                          choices=["auto", "A", "B", "C"])
    p_bundle.add_argument("--autor")
    p_bundle.add_argument("--reproductor")
    p_bundle.add_argument("--titulo")
    p_bundle.add_argument("--proyecto")
    p_bundle.add_argument("--commit")
    p_bundle.add_argument("--canario", action="append", default=[],
                          help="texto que no debe aparecer en la "
                               "salida (repetible)")
    p_bundle.add_argument("--timeout-total", type=float,
                          default=TIMEOUT_TOTAL_DEFECTO)
    for nombre, ayuda in (
            ("reproduce", "verifica hashes y re-ejecuta el kit"),
            ("verificar", "solo hashes CAS y raiz"),
            ("reporte", "imprime el reporte en texto plano")):
        p = sub.add_parser(nombre, help=ayuda)
        p.add_argument("bundle")
        if nombre == "reproduce":
            p.add_argument("--reproductor")
            p.add_argument("--timeout-total", type=float,
                           default=TIMEOUT_TOTAL_DEFECTO)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "bundle":
            with open(args.finding, encoding="utf-8") as fh:
                finding = json.load(fh)
            r = construir_bundle(
                finding, args.out, nivel=args.nivel,
                autor=args.autor, reproductor=args.reproductor,
                titulo=args.titulo, proyecto=args.proyecto,
                commit=args.commit, canarios=args.canario,
                timeout_total=args.timeout_total)
            print(json.dumps(r, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "verificar":
            r = verificar_bundle(args.bundle)
            print(json.dumps(
                {"ok": r["ok"], "motivos": r["motivos"],
                 "manifiesto_sha256": r.get("manifiesto_sha256")},
                ensure_ascii=False, indent=1))
            return 0 if r["ok"] else 2
        if args.cmd == "reporte":
            verificacion = verificar_bundle(args.bundle)
            if not verificacion["ok"]:
                raise EvidenciaError(verificacion["motivos"])
            datos = _objeto_por_rol(
                args.bundle, verificacion["manifiesto"], "reporte")
            sys.stdout.write(datos.decode("utf-8"))
            return 0
        r = reproducir_bundle(args.bundle,
                              reproductor=args.reproductor,
                              timeout_total=args.timeout_total)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return {"confirmed": 0, "uncertain": 2,
                "rejected": 3}[r["resultado"]]
    except (EvidenciaError, kc.KitContaminado) as exc:
        print(json.dumps({"ok": False, "motivos": exc.motivos},
                         ensure_ascii=False))
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "motivos": [str(exc)]},
                         ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

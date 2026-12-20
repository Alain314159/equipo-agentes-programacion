#!/usr/bin/env python3
"""Adaptador MCP (stdio, JSON-RPC 2.0) de la pizarra del equipo.

Sin dependencias. Implementa initialize (con negociacion de version),
ping, tools/list y tools/call delegando en board.py (mismo directorio)
como subproceso, salvo board_backup, que usa la API de backup de sqlite3
(board.py no tiene comando de backup).

Uso: board_mcp.py --db <ruta-board.db>
Transporte: mensajes JSON-RPC 2.0 delimitados por salto de linea en
stdin/stdout (transporte stdio de MCP). Los logs van a stderr.

Validacion de protocolo (ningun mensaje tumba el servidor):
- linea que no es JSON -> error -32700 (id null).
- mensaje que no es un objeto (numero, texto, lista, null, bool),
  jsonrpc != "2.0", method ausente/no-texto o id de tipo invalido
  -> error -32600.
- id ausente = notificacion: se procesa (si aplica) y NUNCA se responde,
  tampoco ante metodo desconocido o error de la herramienta.
  id presente con valor null si es peticion y se responde con id null.
- params presente y no-objeto, tools/call sin name texto, arguments
  no-objeto, herramienta desconocida, argumento desconocido/ausente/
  de tipo o valor invalido -> error -32602 con data estructurada.
- metodo desconocido con id -> error -32601.
- fallo al ejecutar la herramienta (board.py sale != 0) -> resultado
  MCP con isError=true y structuredContent {ok:false, error:{...}},
  no un error JSON-RPC: el cliente puede leerlo y reaccionar.
- exito: content de texto y, si board.py imprimio JSON, el mismo objeto
  en structuredContent para no tener que re-parsear texto.
"""
import argparse
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone

BOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "board.py")
# Versiones MCP que este servidor sabe hablar (solo herramientas).
# Si el cliente pide una de ellas se le devuelve esa; si pide otra o no
# pide ninguna, se responde con la mas reciente soportada y el cliente
# decide si le sirve (negociacion estandar MCP).
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
PROTOCOL_VERSION = SUPPORTED_VERSIONS[0]
SERVER_INFO = {"name": "equipo-programacion-board", "version": "2.0.0"}

EVENT_TYPES = ["approval", "approval-request", "attempt", "blocker",
               "claim", "decision", "delivery", "discovery", "experiment",
               "final-report", "finding", "hypothesis", "incident", "interface-change",
               "measurement", "mode-change", "note", "parity-result",
               "placement", "protocol", "question", "redemption",
               "reproduction", "security-scope", "poc", "disclosure",
               "source", "test-result"]


def _schema(props, required=()):
    return {"type": "object", "properties": props,
            "required": list(required), "additionalProperties": False}


_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_CSV = {"type": ["string", "array"], "items": {"type": "string"},
        "description": "texto separado por comas o lista de textos"}

TOOLS = [
    {"name": "board_init",
     "description": "Inicializa (o reinicializa) el run: objetivo, repo, "
                    "aceptacion, modo y nivel.",
     "inputSchema": _schema({
         "objective": _STR, "repo": _STR, "acceptance": _STR,
         "memory": _STR,
         "mode": {"type": "string", "enum": ["arreglar", "crear",
                  "auditar", "refactorizar", "optimizar", "investigar",
                  "desplegar", "seguridad", "datos", "campana"]},
         "level": {"type": "string",
                   "enum": ["expres", "estandar", "profundo"]}},
         ["objective"])},
    {"name": "board_agent",
     "description": "Registra/actualiza un agente y sus suscripciones "
                    "(topics y files; admiten glob).",
     "inputSchema": _schema({
         "name": _STR, "role": _STR, "topics": _CSV, "files": _CSV,
         "status": {"type": "string", "enum": ["planned", "active"]}},
         ["name", "role"])},
    {"name": "board_publish",
     "description": "Publica un evento en la pizarra y lo entrega al "
                    "instante a los agentes suscritos. meta es el objeto "
                    "estructurado que exigen tipos como finding/claim/"
                    "source/measurement; reply_to enlaza con el evento "
                    "padre; namespace aisla frentes paralelos.",
     "inputSchema": _schema({
         "author": _STR,
         "type": {"type": "string", "enum": EVENT_TYPES},
         "summary": _STR,
         "severity": {"type": "string",
                      "enum": ["info", "important", "critical"]},
         "confidence": {"type": "string",
                        "enum": ["suspected", "verified"]},
         "detail": _STR, "evidence": _STR,
         "topics": _CSV, "files": _CSV, "task": _STR, "to": _CSV,
         "namespace": _STR,
         "supersedes": _INT, "expect_version": _INT, "reply_to": _INT,
         "meta": {"type": "object",
                  "description": "objeto JSON con los campos del tipo"}},
         ["author", "type", "summary"])},
    {"name": "board_inbox",
     "description": "Avisos sin confirmar de un agente (digest=true "
                    "resume por severidad).",
     "inputSchema": _schema({"agent": _STR, "digest": _BOOL}, ["agent"])},
    {"name": "board_ack",
     "description": "Confirma un aviso con su impacto.",
     "inputSchema": _schema({
         "agent": _STR, "seq": _INT,
         "impact": {"type": "string",
                    "enum": ["no-afecta", "ajusto", "bloqueado"]}},
         ["agent", "seq", "impact"])},
    {"name": "board_ack_all",
     "description": "Confirma todos los avisos pendientes de un agente.",
     "inputSchema": _schema({
         "agent": _STR,
         "impact": {"type": "string",
                    "enum": ["no-afecta", "ajusto", "bloqueado"]}},
         ["agent", "impact"])},
    {"name": "board_task",
     "description": "Crea/actualiza una tarea (depends, files, namespace, "
                    "parent y meta opcionales).",
     "inputSchema": _schema({
         "id": _STR, "title": _STR, "detail": _STR,
         "depends": _CSV, "files": _CSV, "namespace": _STR,
         "parent": _STR, "meta": {"type": "object"}},
         ["id", "title"])},
    {"name": "board_claim",
     "description": "Un agente reclama una tarea (respeta dependencias "
                    "y lease del dueno actual).",
     "inputSchema": _schema({"task": _STR, "agent": _STR},
                            ["task", "agent"])},
    {"name": "board_task_status",
     "description": "Cambia el estado de una tarea; done exige evidencia "
                    "y no tener avisos importantes sin confirmar.",
     "inputSchema": _schema({
         "task": _STR,
         "status": {"type": "string",
                    "enum": ["pending", "running", "blocked", "review",
                             "done", "failed"]},
         "evidence": _STR, "result": _STR, "by": _STR,
         "lease_token": _STR},
         ["task", "status"])},
    {"name": "board_reserve",
     "description": "Reserva patrones de archivo para un agente; falla "
                    "si otro agente ya los tiene reservados.",
     "inputSchema": _schema({
         "agent": _STR, "files": _CSV, "task": _STR,
         "ttl_min": {"type": "number",
                     "description": "caducidad de la reserva, minutos"}},
         ["agent", "files"])},
    {"name": "board_release",
     "description": "Libera las reservas de un agente (solo las de una "
                    "tarea si se pasa task).",
     "inputSchema": _schema({"agent": _STR, "task": _STR}, ["agent"])},
    {"name": "board_verdict",
     "description": "Veredicto independiente sobre un finding/claim "
                    "(el autor no puede verificarse a si mismo).",
     "inputSchema": _schema({
         "seq": _INT, "by": _STR,
         "status": {"type": "string",
                    "enum": ["confirmed", "uncertain", "rejected"]},
         "final_severity": {"type": "string",
                            "enum": ["critica", "alta", "media", "baja"]},
         "reason": _STR, "evidence": _STR},
         ["seq", "by", "status", "final_severity", "reason"])},
    {"name": "board_answer",
     "description": "Responde una pregunta (evento question) al autor.",
     "inputSchema": _schema({"seq": _INT, "author": _STR, "text": _STR},
                            ["seq", "author", "text"])},
    {"name": "board_heartbeat",
     "description": "Latido de un agente: renueva su presencia y el "
                    "lease de sus tareas running.",
     "inputSchema": _schema({"agent": _STR, "token": _STR,
                               "task": _STR}, ["agent"])},
    {"name": "board_reclaim",
     "description": "Lista tareas running con lease caducado y, si se "
                    "pasa by, las reclama para ese agente.",
     "inputSchema": _schema({"by": _STR})},
    {"name": "board_context",
     "description": "Paquete de contexto minimo para un agente "
                    "(objetivo, tarea, decisiones, buzon; delta=true "
                    "solo lo nuevo desde la ultima vez).",
     "inputSchema": _schema({
         "agent": _STR, "task": _STR, "delta": _BOOL, "namespace": _STR},
         ["agent"])},
    {"name": "board_snapshot",
     "description": "Estado de la pizarra (markdown, o JSON con "
                    "json=true). Vistas: findings, research, attempts, "
                    "zones, campaign, security.",
     "inputSchema": _schema({
         "json": _BOOL, "full": _BOOL, "findings": _BOOL,
         "research": _BOOL, "attempts": _BOOL, "zones": _BOOL,
         "campaign": _BOOL, "security": _BOOL})},
    {"name": "board_next_actions",
     "description": "Proximas acciones deterministas segun el estado de "
                    "la pizarra (revisiones, caducadas, preguntas, "
                    "bloqueos, acks viejos, objetos sin cerrar).",
     "inputSchema": _schema({})},
    {"name": "board_report",
     "description": "Informe del run: tiempos, tokens/coste por "
                    "proveedor, coordinacion, precision de auditoria, "
                    "cobertura de investigacion.",
     "inputSchema": _schema({})},
    {"name": "board_backup",
     "description": "Copia consistente de la pizarra (API de backup de "
                    "SQLite, segura con WAL y escritores activos). Sin "
                    "path crea <db>.bak-<fecha-hora UTC>; no sobrescribe "
                    "salvo overwrite=true.",
     "inputSchema": _schema({"path": _STR, "overwrite": _BOOL})},
    {"name": "board_restore",
     "description": "Restaura la pizarra desde un backup validado "
                    "(integridad/version/tablas); exige yes=true.",
     "inputSchema": _schema({"path": _STR, "yes": _BOOL},
                            ["path", "yes"])},
    {"name": "board_integrity",
     "description": "Comprueba integridad de la pizarra "
                    "(integrity_check, claves foraneas, conteos).",
     "inputSchema": _schema({})},
    {"name": "board_close",
     "description": "Cierra el run. Success exige ack de important/"
                    "critical y coste registrado o cost_unknown_reason.",
     "inputSchema": _schema({
         "outcome": {"type": "string",
                     "enum": ["success", "failed", "dissolved",
                              "abandoned"]},
         "reason": _STR, "cost_unknown_reason": _STR,
         "report_resultado": _STR, "report_evidencia": _STR,
         "report_pendiente": _STR, "agent": _STR,
         "input_tokens": {"type": "integer"},
         "output_tokens": {"type": "integer"}}, ["outcome"])},
]
TOOL_NAMES = {t["name"] for t in TOOLS}


class InvalidParams(Exception):
    """Argumentos invalidos -> JSON-RPC -32602 con data estructurada."""

    def __init__(self, message, data=None):
        super().__init__(message)
        self.data = data or {}


# --- validacion de argumentos -------------------------------------------

def _check_args(tool, args, allowed):
    unknown = sorted(set(args) - set(allowed))
    if unknown:
        raise InvalidParams(
            f"{tool}: argumentos desconocidos: {unknown}",
            {"tool": tool, "unknown_arguments": unknown,
             "allowed_arguments": sorted(allowed)})


def _req_str(tool, args, key):
    v = args.get(key)
    if not isinstance(v, str) or not v.strip():
        raise InvalidParams(f"{tool}: '{key}' obligatorio (texto no vacio)",
                            {"tool": tool, "argument": key})
    return v


def _opt_str(tool, args, key):
    v = args.get(key)
    if v is None:
        return None
    if not isinstance(v, str):
        raise InvalidParams(f"{tool}: '{key}' debe ser texto",
                            {"tool": tool, "argument": key})
    return v or None


def _opt_enum(tool, args, key, values):
    v = _opt_str(tool, args, key)
    if v is not None and v not in values:
        raise InvalidParams(
            f"{tool}: '{key}' invalido: {v!r} (validos: {list(values)})",
            {"tool": tool, "argument": key, "valid": list(values)})
    return v


def _opt_int(tool, args, key, minimum=None):
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise InvalidParams(f"{tool}: '{key}' debe ser un entero",
                            {"tool": tool, "argument": key})
    if minimum is not None and v < minimum:
        raise InvalidParams(f"{tool}: '{key}' debe ser >= {minimum}",
                            {"tool": tool, "argument": key})
    return v


def _opt_bool(tool, args, key):
    v = args.get(key)
    if v is None:
        return False
    if not isinstance(v, bool):
        raise InvalidParams(f"{tool}: '{key}' debe ser true/false",
                            {"tool": tool, "argument": key})
    return v


def _opt_csv(tool, args, key):
    """Texto con comas o lista de textos -> texto con comas (o None)."""
    v = args.get(key)
    if v is None or v == "" or v == []:
        return None
    if isinstance(v, str):
        return v
    if isinstance(v, list) and all(isinstance(x, str) and x.strip()
                                   for x in v):
        return ",".join(x.strip() for x in v)
    raise InvalidParams(
        f"{tool}: '{key}' debe ser texto con comas o lista de textos",
        {"tool": tool, "argument": key})


def _opt_meta(tool, args, key="meta"):
    v = args.get(key)
    if v is None:
        return None
    if not isinstance(v, dict):
        raise InvalidParams(
            f"{tool}: '{key}' debe ser un objeto JSON, no "
            f"{type(v).__name__}",
            {"tool": tool, "argument": key})
    return json.dumps(v, ensure_ascii=False)


def _add(argv, flag, value):
    if value is not None:
        argv += [flag, str(value)]


# --- ejecucion -----------------------------------------------------------

def _tool_result(text, is_error=False, structured=None):
    result = {"content": [{"type": "text", "text": text}],
              "isError": is_error}
    if structured is not None:
        result["structuredContent"] = structured
    return result


def _tool_error(tool, message, code=None):
    err = {"message": message, "tool": tool}
    if code is not None:
        err["exit_code"] = code
    return _tool_result(message, is_error=True,
                        structured={"ok": False, "error": err})


def run_board(db, tool, argv):
    try:
        r = subprocess.run([sys.executable, BOARD, "--db", db, *argv],
                           capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return _tool_error(tool, f"{tool}: board.py no respondio en 60 s")
    except OSError as e:
        return _tool_error(tool, f"{tool}: no se pudo ejecutar board.py: {e}")
    text = (r.stdout or "").strip()
    if r.returncode != 0:
        err = (r.stderr or "").strip() or text or f"exit {r.returncode}"
        return _tool_error(tool, err, code=r.returncode)
    structured = None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            structured = parsed
        elif isinstance(parsed, list):
            structured = {"items": parsed}
    except ValueError:
        pass  # snapshot/context en markdown: solo texto
    return _tool_result(text, structured=structured)


def board_backup(db, tool, args):
    _check_args(tool, args, ("path", "overwrite"))
    overwrite = _opt_bool(tool, args, "overwrite")
    dest = _opt_str(tool, args, "path")
    if not os.path.isfile(db):
        return _tool_error(tool, f"{tool}: la pizarra no existe: {db}")
    if dest is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = f"{db}.bak-{stamp}"
    dest = os.path.expanduser(dest)
    if os.path.abspath(dest) == os.path.abspath(db):
        return _tool_error(tool, f"{tool}: el destino es la propia "
                                 f"pizarra: {dest}")
    if os.path.exists(dest) and not overwrite:
        return _tool_error(tool, f"{tool}: el destino ya existe (pasa "
                                 f"overwrite=true): {dest}")
    try:
        parent = os.path.dirname(os.path.abspath(dest))
        os.makedirs(parent, exist_ok=True)
        src = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=30)
        try:
            dst = sqlite3.connect(dest)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
    except (OSError, sqlite3.Error) as e:
        return _tool_error(tool, f"{tool}: backup fallido: {e}")
    info = {"ok": True, "db": db, "path": dest,
            "bytes": os.path.getsize(dest)}
    return _tool_result(json.dumps(info, ensure_ascii=False),
                        structured=info)


def call_tool(db, name, args):
    """Devuelve el resultado MCP de la herramienta.

    Lanza InvalidParams si los argumentos no validan; el llamador lo
    convierte en error JSON-RPC -32602.
    """
    if not isinstance(args, dict):
        raise InvalidParams(f"{name}: arguments debe ser un objeto",
                            {"tool": name})
    t = name
    if t == "board_backup":
        return board_backup(db, t, args)
    if t == "board_init":
        _check_args(t, args, ("objective", "repo", "acceptance", "memory",
                              "mode", "level"))
        argv = ["init", "--objective", _req_str(t, args, "objective")]
        _add(argv, "--repo", _opt_str(t, args, "repo"))
        _add(argv, "--acceptance", _opt_str(t, args, "acceptance"))
        _add(argv, "--memory", _opt_str(t, args, "memory"))
        _add(argv, "--mode", _opt_enum(
            t, args, "mode", ("arreglar", "crear", "auditar",
                              "refactorizar", "optimizar", "investigar",
                              "desplegar", "seguridad", "datos",
                              "campana")))
        _add(argv, "--level", _opt_enum(
            t, args, "level", ("expres", "estandar", "profundo")))
    elif t == "board_agent":
        _check_args(t, args, ("name", "role", "topics", "files", "status"))
        argv = ["agent", _req_str(t, args, "name"),
                "--role", _req_str(t, args, "role")]
        _add(argv, "--topics", _opt_csv(t, args, "topics"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--status",
             _opt_enum(t, args, "status", ("planned", "active")))
    elif t == "board_publish":
        _check_args(t, args, ("author", "type", "summary", "severity",
                              "confidence", "detail", "evidence", "topics",
                              "files", "task", "to", "namespace",
                              "supersedes", "expect_version", "reply_to",
                              "meta"))
        argv = ["publish", _req_str(t, args, "author"),
                _opt_enum(t, args, "type", EVENT_TYPES)
                or _req_str(t, args, "type"),
                _req_str(t, args, "summary")]
        _add(argv, "--severity", _opt_enum(
            t, args, "severity", ("info", "important", "critical")))
        _add(argv, "--confidence", _opt_enum(
            t, args, "confidence", ("suspected", "verified")))
        _add(argv, "--detail", _opt_str(t, args, "detail"))
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _add(argv, "--topics", _opt_csv(t, args, "topics"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--task", _opt_str(t, args, "task"))
        _add(argv, "--to", _opt_csv(t, args, "to"))
        _add(argv, "--namespace", _opt_str(t, args, "namespace"))
        _add(argv, "--supersedes", _opt_int(t, args, "supersedes", 1))
        _add(argv, "--expect-version",
             _opt_int(t, args, "expect_version", 0))
        _add(argv, "--reply-to", _opt_int(t, args, "reply_to", 1))
        _add(argv, "--meta", _opt_meta(t, args))
    elif t == "board_inbox":
        _check_args(t, args, ("agent", "digest"))
        argv = ["inbox", _req_str(t, args, "agent")]
        if _opt_bool(t, args, "digest"):
            argv.append("--digest")
    elif t == "board_ack":
        _check_args(t, args, ("agent", "seq", "impact"))
        seq = _opt_int(t, args, "seq", 1)
        if seq is None:
            raise InvalidParams(f"{t}: 'seq' obligatorio",
                                {"tool": t, "argument": "seq"})
        argv = ["ack", _req_str(t, args, "agent"), str(seq),
                _opt_enum(t, args, "impact",
                          ("no-afecta", "ajusto", "bloqueado"))
                or _req_str(t, args, "impact")]
    elif t == "board_ack_all":
        _check_args(t, args, ("agent", "impact"))
        argv = ["ack-all", _req_str(t, args, "agent"),
                _opt_enum(t, args, "impact",
                          ("no-afecta", "ajusto", "bloqueado"))
                or _req_str(t, args, "impact")]
    elif t == "board_task":
        _check_args(t, args, ("id", "title", "detail", "depends", "files",
                              "namespace", "parent", "meta"))
        argv = ["task", _req_str(t, args, "id"),
                "--title", _req_str(t, args, "title")]
        _add(argv, "--detail", _opt_str(t, args, "detail"))
        _add(argv, "--depends", _opt_csv(t, args, "depends"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--namespace", _opt_str(t, args, "namespace"))
        _add(argv, "--parent", _opt_str(t, args, "parent"))
        _add(argv, "--meta", _opt_meta(t, args))
    elif t == "board_claim":
        _check_args(t, args, ("task", "agent"))
        argv = ["claim", _req_str(t, args, "task"),
                _req_str(t, args, "agent")]
    elif t == "board_task_status":
        _check_args(t, args, ("task", "status", "evidence", "result",
                              "by", "lease_token"))
        argv = ["task-status", _req_str(t, args, "task"),
                _opt_enum(t, args, "status",
                          ("pending", "running", "blocked", "review",
                           "done", "failed"))
                or _req_str(t, args, "status")]
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _add(argv, "--result", _opt_str(t, args, "result"))
        _add(argv, "--by", _opt_str(t, args, "by"))
        _add(argv, "--lease-token", _opt_str(t, args, "lease_token"))
    elif t == "board_reserve":
        _check_args(t, args, ("agent", "files", "task", "ttl_min"))
        files = _opt_csv(t, args, "files")
        if files is None:
            raise InvalidParams(f"{t}: 'files' obligatorio",
                                {"tool": t, "argument": "files"})
        argv = ["reserve", _req_str(t, args, "agent"), "--files", files]
        _add(argv, "--task", _opt_str(t, args, "task"))
        ttl = args.get("ttl_min")
        if ttl is not None:
            if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) \
                    or ttl <= 0:
                raise InvalidParams(f"{t}: 'ttl_min' debe ser un numero "
                                    f"> 0", {"tool": t,
                                             "argument": "ttl_min"})
            _add(argv, "--ttl-min", ttl)
    elif t == "board_release":
        _check_args(t, args, ("agent", "task"))
        argv = ["release", _req_str(t, args, "agent")]
        _add(argv, "--task", _opt_str(t, args, "task"))
    elif t == "board_verdict":
        _check_args(t, args, ("seq", "by", "status", "final_severity",
                              "reason", "evidence"))
        seq = _opt_int(t, args, "seq", 1)
        if seq is None:
            raise InvalidParams(f"{t}: 'seq' obligatorio",
                                {"tool": t, "argument": "seq"})
        argv = ["verdict", str(seq), "--by", _req_str(t, args, "by"),
                "--status",
                _opt_enum(t, args, "status",
                          ("confirmed", "uncertain", "rejected"))
                or _req_str(t, args, "status"),
                "--final-severity",
                _opt_enum(t, args, "final_severity",
                          ("critica", "alta", "media", "baja"))
                or _req_str(t, args, "final_severity"),
                "--reason", _req_str(t, args, "reason")]
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
    elif t == "board_answer":
        _check_args(t, args, ("seq", "author", "text"))
        seq = _opt_int(t, args, "seq", 1)
        if seq is None:
            raise InvalidParams(f"{t}: 'seq' obligatorio",
                                {"tool": t, "argument": "seq"})
        argv = ["answer", str(seq), _req_str(t, args, "author"),
                _req_str(t, args, "text")]
    elif t == "board_heartbeat":
        _check_args(t, args, ("agent", "token", "task"))
        argv = ["heartbeat", _req_str(t, args, "agent")]
        _add(argv, "--token", _opt_str(t, args, "token"))
        _add(argv, "--task", _opt_str(t, args, "task"))
    elif t == "board_reclaim":
        _check_args(t, args, ("by",))
        argv = ["reclaim"]
        _add(argv, "--by", _opt_str(t, args, "by"))
    elif t == "board_context":
        _check_args(t, args, ("agent", "task", "delta", "namespace"))
        argv = ["context", _req_str(t, args, "agent")]
        _add(argv, "--task", _opt_str(t, args, "task"))
        _add(argv, "--namespace", _opt_str(t, args, "namespace"))
        if _opt_bool(t, args, "delta"):
            argv.append("--delta")
    elif t == "board_snapshot":
        _check_args(t, args, ("json", "full", "findings", "research",
                              "attempts", "zones", "campaign", "security"))
        argv = ["snapshot"]
        for key in ("json", "full", "findings", "research", "attempts",
                    "zones", "campaign", "security"):
            if _opt_bool(t, args, key):
                argv.append(f"--{key}")
    elif t == "board_next_actions":
        _check_args(t, args, ())
        argv = ["next-actions"]
    elif t == "board_report":
        _check_args(t, args, ())
        argv = ["report"]
    elif t == "board_restore":
        _check_args(t, args, ("path", "yes"))
        if not _opt_bool(t, args, "yes"):
            raise InvalidParams(f"{t}: 'yes' debe ser true",
                                {"tool": t, "argument": "yes"})
        argv = ["restore", _req_str(t, args, "path"), "--yes"]
    elif t == "board_integrity":
        _check_args(t, args, ())
        argv = ["integrity"]
    elif t == "board_close":
        _check_args(t, args, ("outcome", "reason",
                              "cost_unknown_reason", "input_tokens",
                              "output_tokens", "report_resultado",
                              "report_evidencia", "report_pendiente",
                              "agent"))
        argv = ["close", "--outcome",
                _opt_enum(t, args, "outcome",
                          ("success", "failed", "dissolved",
                           "abandoned"))
                or _req_str(t, args, "outcome")]
        _add(argv, "--reason", _opt_str(t, args, "reason"))
        _add(argv, "--cost-unknown-reason",
             _opt_str(t, args, "cost_unknown_reason"))
        for key, flag in (("report_resultado", "--report-resultado"),
                          ("report_evidencia", "--report-evidencia"),
                          ("report_pendiente", "--report-pendiente"),
                          ("agent", "--agent")):
            _add(argv, flag, _opt_str(t, args, key))
        for key, flag in (("input_tokens", "--input-tokens"),
                          ("output_tokens", "--output-tokens")):
            if args.get(key) is not None:
                argv += [flag, str(args[key])]
    else:
        raise InvalidParams(f"herramienta desconocida: {name}",
                            {"tool": name,
                             "available_tools": sorted(TOOL_NAMES)})
    return run_board(db, t, argv)


# --- protocolo JSON-RPC / MCP --------------------------------------------

def _error(mid, code, message, data=None):
    err = {"code": code, "message": message}
    if data:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": err}


def _valid_id(v):
    return v is None or isinstance(v, str) or (
        isinstance(v, (int, float)) and not isinstance(v, bool))


def handle(db, msg):
    """Procesa un mensaje ya parseado. Devuelve la respuesta o None si
    es una notificacion (sin id) y no hay nada que responder."""
    if not isinstance(msg, dict):
        return _error(None, -32600,
                      "peticion invalida: el mensaje debe ser un objeto "
                      "JSON-RPC", {"received_type": type(msg).__name__})
    mid = msg.get("id")
    has_id = "id" in msg
    if has_id and not _valid_id(mid):
        return _error(None, -32600,
                      "peticion invalida: id debe ser texto, numero o null",
                      {"received_type": type(mid).__name__})
    if msg.get("jsonrpc") != "2.0":
        return _error(mid if has_id else None, -32600,
                      'peticion invalida: jsonrpc debe ser "2.0"',
                      {"received": msg.get("jsonrpc")})
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _error(mid if has_id else None, -32600,
                      "peticion invalida: method debe ser texto no vacio",
                      {"received_type": type(method).__name__})
    params = msg.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        if not has_id:
            return None
        return _error(mid, -32602, "params debe ser un objeto",
                      {"method": method,
                       "received_type": type(params).__name__})

    try:
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in SUPPORTED_VERSIONS \
                else PROTOCOL_VERSION
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": "Pizarra compartida del equipo: publica "
                                "hechos con board_publish, revisa "
                                "board_inbox y confirma con board_ack.",
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise InvalidParams("tools/call: 'name' obligatorio "
                                    "(texto)", {"method": method,
                                                "argument": "name"})
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            result = call_tool(db, name, arguments)
        elif method.startswith("notifications/"):
            return None
        else:
            if not has_id:
                return None  # notificacion desconocida: silencio
            return _error(mid, -32601, f"metodo no soportado: {method}",
                          {"method": method})
    except InvalidParams as e:
        if not has_id:
            print(f"board_mcp: notificacion {method} rechazada: {e}",
                  file=sys.stderr)
            return None
        return _error(mid, -32602, str(e), e.data)
    except Exception as e:  # una peticion mala no tumba el servidor
        if not has_id:
            print(f"board_mcp: notificacion {method} fallo: {e}",
                  file=sys.stderr)
            return None
        return _error(mid, -32603, f"error interno: {e}",
                      {"method": method,
                       "exception_type": type(e).__name__})
    if not has_id:
        return None  # notificacion: procesada, sin respuesta
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True, help="ruta de board.db")
    a = ap.parse_args()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            resp = _error(None, -32700, f"JSON invalido: {e.msg}",
                          {"position": e.pos})
        else:
            try:
                resp = handle(a.db, msg)
            except Exception as e:  # red de seguridad final
                mid = msg.get("id") if isinstance(msg, dict) else None
                resp = _error(mid if _valid_id(mid) else None, -32603,
                              f"error interno: {e}",
                              {"exception_type": type(e).__name__})
        if resp is not None:
            try:
                print(json.dumps(resp, ensure_ascii=False), flush=True)
            except BrokenPipeError:
                return


if __name__ == "__main__":
    main()

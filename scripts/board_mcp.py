#!/usr/bin/env python3
"""Adaptador MCP (stdio, JSON-RPC 2.0) de la pizarra del equipo.

Sin dependencias. Implementa initialize (con negociacion de version),
ping, tools/list y tools/call delegando SIEMPRE en board.py (mismo
directorio) como subproceso, incluido board_backup (CLI backup: puerta
de integridad, VACUUM INTO temporal atomico y sha256; el MCP no replica
esa logica).

Paridad CLI-MCP: cada subcomando de board.py tiene su herramienta
board_<comando> con todos sus parametros, salvo exclusiones deliberadas
(EXCLUDED_CLI_COMMANDS): serve/batch/watch son daemon/streaming, no
peticion-respuesta, y no encajan en tools/call. Los enums (tipos de
evento, modos, estados...) se derivan de board.py parseando su AST sin
ejecutarlo; si eso falla se usa una copia completa de reserva.

Uso: board_mcp.py --db <ruta-board.db>
Transporte: mensajes JSON-RPC 2.0 delimitados por salto de linea en
stdin/stdout (transporte stdio de MCP). Los logs van a stderr.

Validacion de protocolo (ningun mensaje tumba el servidor):
- linea que no es JSON, no es UTF-8, o trae NaN/Infinity (literales o
  por desbordamiento tipo 1e999) -> error -32700 (id null).
- mensaje que no es un objeto (numero, texto, lista, null, bool),
  jsonrpc != "2.0", method ausente/no-texto o id de tipo invalido
  (bool, lista, objeto, float no finito, texto con surrogates/NUL)
  -> error -32600.
- id ausente = notificacion: se procesa (si aplica) y NUNCA se responde,
  tampoco ante metodo desconocido o error de la herramienta.
  id presente con valor null si es peticion y se responde con id null.
  Un metodo notifications/* CON id no es una notificacion: responde
  -32601 (antes el cliente esperaba para siempre). La excepcion a
  "sin id no se responde" son los mensajes que ni siquiera son una
  peticion valida (no-objeto, jsonrpc/method invalidos): responden
  -32600 con id null para que el cliente sepa que su linea se rechazo.
- board_wait corre en un hilo: ping, otras herramientas y
  notifications/cancelled (params.requestId) se atienden durante la
  espera; cancelar mata el subproceso board.py de esa peticion y su
  respuesta se suprime. El resto de herramientas va en linea, en orden.
- Techos de transporte: linea de entrada <= MAX_LINE_BYTES (1 MiB,
  como el batch de board.py; mas -> -32600 y se descarta hasta el
  siguiente salto) y salida de board.py <= MAX_OUTPUT_BYTES (mas ->
  isError declarado con vista previa, nunca truncado silencioso).
- params presente y no-objeto, tools/call sin name texto, arguments
  no-objeto, herramienta desconocida, argumento desconocido/ausente/
  de tipo o valor invalido (incluidos numeros no finitos o fuera de
  rango y textos con surrogates solitarios o NUL) -> -32602 con data
  estructurada. Nada invalido llega a board.py.
- metodo desconocido con id -> error -32601.
- fallo al ejecutar la herramienta (board.py sale != 0) -> resultado
  MCP con isError=true y structuredContent {ok:false, error:{...}},
  no un error JSON-RPC: el cliente puede leerlo y reaccionar.
- exito: content de texto y, si board.py imprimio JSON, el mismo objeto
  en structuredContent para no tener que re-parsear texto.

Seguridad de argv: las opciones van como --flag=valor (tambien las
extra: token_hash/by/cost_unknown_reason) y los
posicionales tras un separador --, asi un valor como "--help" es un
dato literal (nombre de agente, resumen, ruta) y nunca una opcion de
argparse que devuelva un falso exito sin hacer nada. Las
credenciales (agent_token/by_token/lease_token) NUNCA van en
argv del subproceso (visible en /proc, 615): viajan en el
entorno ENJAMBRE_AGENT_TOKEN/ENJAMBRE_BY_TOKEN/
ENJAMBRE_LEASE_TOKEN.

Schema y validacion coinciden (642/643): presente vacio en identidad,
referencias, tokens, rutas, provider o CSV es -32602 (nunca omitido
en silencio; detail/evidence/result vacios si son valor del CLI);
minLength/maxLength anuncian los caps que call aplica (texto 65536,
summary/title 4096, remember 2000, provider/model/phase 128) con
rechazo limpio antes de argv; mode/level sin enum exacto porque el
CLI acepta variantes normalizadas y el schema lo declara. Rangos
ttl_min [1, 1440] y wait seconds [0, 86400], los de board.py.
tools/list anuncia title/outputSchema/annotations por tool y pagina
con cursor opaco firmado por proceso (cursor forjado, de otra
sesion o invalido = -32602). Ademas del cap en caracteres, cada
valor que viaja en argv tiene cap en bytes UTF-8 (MAX_ARG_BYTES,
bajo el MAX_ARG_STRLEN de Linux): texto multibyte dentro del
maxLength ya no revienta con E2BIG (728). Claves JSON duplicadas
en una linea se rechazan -32700: la ultima no gana en silencio
(807).
"""
import argparse
import ast
import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import subprocess
import sys
import threading
import secrets
import unicodedata
from datetime import datetime, timezone

BOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "board.py")
# Versiones MCP que este servidor sabe hablar (solo herramientas).
# Si el cliente pide una de ellas se le devuelve esa; si pide otra o no
# pide ninguna, se responde con la mas reciente soportada y el cliente
# decide si le sirve (negociacion estandar MCP).
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
PROTOCOL_VERSION = SUPPORTED_VERSIONS[0]
SERVER_INFO = {"name": "equipo-programacion-board", "version": "2.2.0"}

# Subcomandos CLI sin herramienta MCP, a proposito: son procesos
# largos/streaming (daemon, lote por stdin, vigilancia continua), no
# peticion-respuesta. Todo lo demas debe tener herramienta (lo vigila
# el test de paridad CLI-MCP).
EXCLUDED_CLI_COMMANDS = {
    "serve": "daemon por socket Unix, proceso largo",
    "batch": "lote de comandos por stdin, proceso largo",
    "watch": "streaming de eventos sin fin",
}

# Copia de reserva de los enums de board.py, solo si no se pueden
# derivar de su fuente (ver _board_enums). Debe estar completa: un
# enum corto aqui dejaria tipos legitimos fuera del MCP.
_FALLBACK_ENUMS = {
    "EVENT_TYPES": {"discovery", "blocker", "question", "decision",
                    "interface-change", "test-result", "delivery", "note",
                    "finding", "claim", "source", "hypothesis",
                    "experiment", "reproduction", "measurement", "attempt",
                    "parity-result", "approval", "approval-request",
                    "incident", "mode-change", "integration", "contract",
                    "phase0", "placement", "redemption", "protocol",
                    "final-report", "security-scope", "poc", "disclosure",
                    "dispatch-intent"},
    "SEVERITIES": {"info", "important", "critical"},
    "CONFIDENCES": {"suspected", "verified"},
    "TASK_STATUSES": {"pending", "running", "blocked", "review",
                      "done", "failed"},
    "MODES": {"arreglar", "crear", "auditar", "refactorizar",
              "optimizar", "investigar", "desplegar", "seguridad",
              "datos", "campana"},
    "LEVELS": {"expres", "estandar", "profundo"},
    "OUTCOMES": {"success", "failed", "dissolved", "abandoned"},
    "VERDICT_STATUSES": {"confirmed", "uncertain", "rejected"},
    "FINAL_SEVERITIES": {"critica", "alta", "media", "baja"},
}


def _board_enums():
    """Enums de board.py derivados de su AST, sin importarlo ni
    ejecutarlo (importar seria fragil: board.py cambia en paralelo y
    un error suyo no debe tumbar el MCP). Solo se aceptan asignaciones
    literales de conjuntos/listas de textos; cualquier otra cosa, o
    cualquier fallo de lectura/parseo, cae a la copia de reserva."""
    enums = {k: set(v) for k, v in _FALLBACK_ENUMS.items()}
    try:
        with open(BOARD, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=BOARD)
    except (OSError, SyntaxError, ValueError):
        return enums
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) \
                or target.id not in _FALLBACK_ENUMS:
            continue
        value = node.value
        if not isinstance(value, (ast.Set, ast.List, ast.Tuple)) \
                or not value.elts:
            continue
        items = [elt.value for elt in value.elts
                 if isinstance(elt, ast.Constant)
                 and isinstance(elt.value, str)]
        if len(items) == len(value.elts):
            enums[target.id] = set(items)
    return enums


_ENUMS = _board_enums()
EVENT_TYPES = sorted(_ENUMS["EVENT_TYPES"])
SEVERITIES = sorted(_ENUMS["SEVERITIES"])
CONFIDENCES = sorted(_ENUMS["CONFIDENCES"])
TASK_STATUSES = sorted(_ENUMS["TASK_STATUSES"])
MODES = sorted(_ENUMS["MODES"])
LEVELS = sorted(_ENUMS["LEVELS"])
OUTCOMES = sorted(_ENUMS["OUTCOMES"])
VERDICT_STATUSES = sorted(_ENUMS["VERDICT_STATUSES"])
FINAL_SEVERITIES = sorted(_ENUMS["FINAL_SEVERITIES"])
# Estos no son constantes en board.py (viven en cmd_agent/cmd_ack):
AGENT_STATUSES_ALL = ["planned", "active", "done"]
ACK_IMPACTS = ["no-afecta", "ajusto", "bloqueado"]

# Techos de validacion: sin ellos un numero finito pero absurdo
# (ttl_min=1e308, tokens=10**400) llega a board.py y revienta alli con
# traceback en vez de rechazarse aqui con -32602.
MAX_SEQ = 2 ** 63 - 1          # entero SQLite
MAX_TOKENS = 10 ** 15
MAX_USD = 10 ** 9
# Rangos identicos a board.py (641): reserva [1, 1440] minutos y
# espera [0, 86400] segundos; ni mas anchos (board rechazaria tras
# anunciar valido) ni mas estrechos (recortaria el CLI).
MAX_TTL_MIN = 24 * 60
MIN_TTL_MIN = 1
MAX_WAIT_SECONDS = 86400
# Cap limpio de texto (643): el mayor campo de board.py admite
# 65536 caracteres (detail/evidence/meta); por encima, MCP rechaza
# con -32602 antes de que argv reviente con E2BIG (>128 KB).
MAX_TEXT_CHARS = 65536
MAX_SUMMARY_CHARS = 4096
MAX_TITLE_CHARS = 4096
MAX_REMEMBER_CHARS = 2000
MAX_COST_WORD_CHARS = 128
MAX_AGENT_NAME_CHARS = 64
MAX_ROLE_CHARS = 64
MAX_META_CHARS = 65536
# Cap en BYTES por valor de argv (728): Linux limita cada argumento
# a MAX_ARG_STRLEN=131072 bytes (con NUL); 65536 caracteres emoji
# son 262144 bytes y dentro del maxLength anunciado reventaban con
# E2BIG al lanzar board.py. 120000 deja sitio al --flag= y al NUL.
MAX_ARG_BYTES = 120000
TOOLS_PAGE_SIZE = 50
# Techos de transporte (ver docstring): sin ellos una linea de 30 MB o
# un snapshot --full enorme se cargaban enteros en memoria varias veces.
MAX_LINE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_CONCURRENT_WAITS = 64
# Sidecars vivos de la pizarra: sobrescribirlos es tan destructivo como
# sobrescribir la propia db (WAL sin checkpoint, marker del run).
_DB_SIDECARS = ("", "-wal", "-shm", "-journal", ".board-marker.json")


def _schema(props, required=()):
    return {"type": "object", "properties": props,
            "required": list(required), "additionalProperties": False}


def _str_schema(max_length=MAX_TEXT_CHARS, nonempty=False):
    schema = {"type": "string", "maxLength": max_length}
    if nonempty:
        # _opt_str(nonempty=True)/_req_str exigen texto no vacio tras
        # strip: el schema lo refleja (642/643), no lo omite.
        schema.update({"minLength": 1, "pattern": r"\S"})
    return schema


# Texto libre donde el vacio es un valor del CLI (detail/evidence/
# result): solo maxLength. El resto de opcionales (identidad,
# referencias, tokens, rutas, provider...) usan _NONEMPTY: presente
# vacio es -32602, nunca un omitido silencioso (642).
_STR = _str_schema()
_NONEMPTY = _str_schema(nonempty=True)
_REQ_STR = _str_schema(nonempty=True)
_BOOL = {"type": "boolean"}
# En forma lista cada item es UN valor: sin comas (board.py parte el CSV
# por comas y un glob "src/*.{py,js}" se partiria en dos patrones
# inutiles con ok:true; _opt_csv lo rechaza con -32602) y no vacio.
_CSV_ITEMS = {"type": "string", "minLength": 1,
              "maxLength": MAX_TEXT_CHARS,
              "pattern": r"^[^,]*\S[^,]*$"}
# Presente vacio ("" o []) es -32602 en todo CSV (642): minLength
# rige para la forma texto, minItems para la lista.
_CSV = {"type": ["string", "array"], "items": _CSV_ITEMS,
        "minLength": 1, "minItems": 1, "maxLength": MAX_TEXT_CHARS,
        "pattern": r"\S",
        "description": "texto separado por comas o lista de textos "
                       "(en lista, ningun item puede llevar comas; "
                       f"total max {MAX_TEXT_CHARS} caracteres)"}
_CSV_REQUIRED = _CSV
_SEQ = {"type": "integer", "minimum": 1, "maximum": MAX_SEQ}
_TOKENS = {"type": "integer", "minimum": 0, "maximum": MAX_TOKENS}
_USD = {"type": "number", "minimum": 0, "maximum": MAX_USD}
_COUNT = {"type": "integer", "minimum": 0, "maximum": MAX_TOKENS}


def _enum(values):
    return {"type": "string", "enum": list(values),
            "maxLength": MAX_TEXT_CHARS}


def _norm_enum_schema(values, que):
    """mode/level: el CLI normaliza caso/acentos/espacios/fullwidth
    (campaña, CAMPAÑA, Estándar valen), asi que un enum exacto en el
    schema anunciaria menos de lo que call acepta (643). Sin enum:
    texto no vacio y los valores canonicos en la descripcion; la
    validacion real normaliza y rechaza lo demas con -32602."""
    return {"type": "string", "minLength": 1, "pattern": r"\S",
            "maxLength": MAX_TEXT_CHARS,
            "description": f"{que}: uno de {sorted(values)}; se "
                           f"aceptan variantes normalizadas (caso, "
                           f"acentos y espacios) como en el CLI"}


TOOLS = [
    {"name": "board_init",
     "description": "Inicializa (o reinicializa) el run: objetivo, repo, "
                    "aceptacion, modo y nivel. force_new crea un run "
                    "nuevo aunque ya exista uno.",
     "inputSchema": _schema({
         "objective": _REQ_STR, "repo": _NONEMPTY,
         "acceptance": _NONEMPTY, "memory": _NONEMPTY,
         "mode": _norm_enum_schema(MODES, "modo"),
         "level": _norm_enum_schema(LEVELS, "nivel"),
         "force_new": _BOOL, "agent": _NONEMPTY, "reason": _NONEMPTY,
         "limites": {"type": "object",
                     "description": "topes contables F1 "
                                    "(max_agentes_intento, "
                                    "max_concurrencia, max_rondas, "
                                    "max_minutos_pared_agente/run, "
                                    "max_bytes_arranque_agente/"
                                    "total); defecto seguro por "
                                    "nivel si falta"}},
         ["objective", "mode"])},
    {"name": "board_agent",
     "description": "Registra/actualiza un agente y sus suscripciones "
                    "(topics y files; admiten glob).",
     "inputSchema": _schema({
         "name": _str_schema(MAX_AGENT_NAME_CHARS, nonempty=True),
         "role": _str_schema(MAX_ROLE_CHARS, nonempty=True),
         "topics": _CSV, "files": _CSV,
         "status": _enum(AGENT_STATUSES_ALL),
         "family": _str_schema(64, nonempty=True),
         "clear_topics": _BOOL, "clear_files": _BOOL, "by": _NONEMPTY},
         ["name", "role"])},
    {"name": "board_agent_status",
     "description": "Cambia el estado de un agente (planned, active o "
                    "done); active le entrega los avisos previos que "
                    "le tocan.",
     "inputSchema": _schema({
         "name": _REQ_STR, "status": _enum(AGENT_STATUSES_ALL),
         "by": _NONEMPTY},
         ["name", "status"])},
    {"name": "board_publish",
     "description": "Publica un evento en la pizarra y lo entrega al "
                    "instante a los agentes suscritos. meta es el objeto "
                    "estructurado que exigen tipos como finding/claim/"
                    "source/measurement; reply_to enlaza con el evento "
                    "padre; namespace aisla frentes paralelos.",
     "inputSchema": _schema({
         "author": _REQ_STR,
         "type": _enum(EVENT_TYPES),
         "summary": _str_schema(MAX_SUMMARY_CHARS, nonempty=True),
         "severity": _enum(SEVERITIES),
         "confidence": _enum(CONFIDENCES),
         "detail": _STR, "evidence": _STR,
         "topics": _CSV, "files": _CSV, "task": _NONEMPTY, "to": _CSV,
         "namespace": _NONEMPTY,
         "supersedes": _SEQ,
         "expect_version": {"type": "integer", "minimum": 0,
                            "maximum": MAX_SEQ},
         "reply_to": _SEQ,
         "meta": {"type": "object",
                  "description": "objeto JSON con los campos del tipo "
                                 f"(max {MAX_META_CHARS} caracteres "
                                 f"serializado, como en board.py)"}},
         ["author", "type", "summary"])},
    {"name": "board_inbox",
     "description": "Avisos sin confirmar de un agente (digest=true "
                    "resume por severidad; limit acota filas, "
                    "defecto 500, maximo 5000).",
     "inputSchema": _schema(
         {"agent": _REQ_STR, "digest": _BOOL,
          "limit": {"type": "integer", "minimum": 1,
                    "maximum": 5000}}, ["agent"])},
    {"name": "board_ack",
     "description": "Confirma un aviso con su impacto.",
     "inputSchema": _schema({
         "agent": _REQ_STR, "seq": _SEQ, "impact": _enum(ACK_IMPACTS)},
         ["agent", "seq", "impact"])},
    {"name": "board_ack_all",
     "description": "Confirma en masa los avisos pendientes de un "
                    "agente: solo info por defecto; include_important "
                    "incluye tambien important/critical.",
     "inputSchema": _schema({
         "agent": _REQ_STR, "impact": _enum(ACK_IMPACTS),
         "include_important": _BOOL},
         ["agent", "impact"])},
    {"name": "board_task",
     "description": "Crea/actualiza una tarea (depends, files, namespace, "
                    "parent y meta opcionales; redefinir una tarea viva "
                    "exige by/lease_token del dueno).",
     "inputSchema": _schema({
         "id": _REQ_STR,
         "title": _str_schema(MAX_TITLE_CHARS, nonempty=True),
         "detail": _STR,
         "depends": _CSV, "files": _CSV, "namespace": _NONEMPTY,
         "parent": _NONEMPTY,
         "meta": {"type": "object",
                  "description": "objeto JSON (max "
                                 f"{MAX_META_CHARS} caracteres "
                                 "serializado, como en board.py)"},
         "by": _NONEMPTY, "lease_token": _NONEMPTY},
         ["id", "title"])},
    {"name": "board_claim",
     "description": "Un agente reclama una tarea (respeta dependencias "
                    "y lease del dueno actual; recover_lease con by "
                    "lider autenticado rota un lease perdido, 784).",
     "inputSchema": _schema({"task": _REQ_STR, "agent": _REQ_STR,
                             "lease_token": _NONEMPTY,
                             "by": _NONEMPTY, "by_token": _NONEMPTY,
                             "recover_lease": _BOOL,
                             "reserva_token": _NONEMPTY,
                             "bytes_arranque": {"type": "integer",
                                                "minimum": 0,
                                                "maximum": MAX_SEQ},
                             "ronda": {"type": "integer",
                                       "minimum": 1,
                                       "maximum": MAX_SEQ},
                             "follow_up": _BOOL},
                            ["task", "agent"])},
    {"name": "board_limites",
     "description": "Topes contables del run y uso (intentos, vivos, "
                    "bytes de arranque declarados, ronda, deadline).",
     "inputSchema": _schema({})},
    {"name": "board_reserva_intento",
     "description": "Reserva pre-despacho de un agente-intento con "
                    "token de un uso para claim; cuenta contra los "
                    "topes al reservar. by lider o el propio agente.",
     "inputSchema": _schema({
         "agent": _REQ_STR, "task": _NONEMPTY,
         "bytes_arranque": {"type": "integer", "minimum": 0,
                            "maximum": MAX_SEQ},
         "ronda": {"type": "integer", "minimum": 1,
                   "maximum": MAX_SEQ},
         "follow_up": _BOOL, "by": _NONEMPTY,
         "by_token": _NONEMPTY}, ["agent"])},
    {"name": "board_limites_ampliar",
     "description": "Amplia un tope contable solo con approval "
                    "registrada limites:<campo>:<valor> de lider.",
     "inputSchema": _schema({
         "campo": _REQ_STR,
         "valor": {"type": "integer", "minimum": 1,
                   "maximum": MAX_SEQ},
         "by": _REQ_STR, "by_token": _NONEMPTY},
         ["campo", "valor", "by"])},
    {"name": "board_artifact",
     "description": "Registra artefacto hash+ruta; sin sha256 se "
                    "calcula del fichero.",
     "inputSchema": _schema({
         "path": _REQ_STR, "task": _NONEMPTY, "agent": _NONEMPTY,
         "sha256": _NONEMPTY,
         "bytes": {"type": "integer", "minimum": 0,
                   "maximum": MAX_SEQ},
         "kind": _STR}, ["path"])},
    {"name": "board_ready",
     "description": "Tareas ready derivadas (pending con deps done).",
     "inputSchema": _schema({})},
    {"name": "board_task_status",
     "description": "Cambia el estado de una tarea; done exige evidencia "
                    "y no tener avisos importantes sin confirmar.",
     "inputSchema": _schema({
         "task": _REQ_STR, "status": _enum(TASK_STATUSES),
         "evidence": _STR, "result": _STR, "by": _NONEMPTY,
         "lease_token": _NONEMPTY},
         ["task", "status"])},
    {"name": "board_reserve",
     "description": "Reserva patrones de archivo para un agente; falla "
                    "si otro agente ya los tiene reservados.",
     "inputSchema": _schema({
         "agent": _REQ_STR, "files": _CSV_REQUIRED, "task": _NONEMPTY,
         "ttl_min": {"type": "number", "minimum": MIN_TTL_MIN,
                     "maximum": MAX_TTL_MIN,
                     "description": "caducidad de la reserva, minutos"}},
         ["agent", "files"])},
    {"name": "board_release",
     "description": "Libera las reservas de un agente (solo las de una "
                    "tarea si se pasa task). Reserva de tarea viva: "
                    "lease_token de la tarea o by lider (con by_token "
                    "si el lider tiene token); agent_token si el "
                    "agente lo tiene.",
     "inputSchema": _schema({"agent": _REQ_STR, "task": _NONEMPTY,
                             "lease_token": _NONEMPTY, "by": _NONEMPTY,
                             "by_token": _NONEMPTY}, ["agent"])},
    {"name": "board_verdict",
     "description": "Veredicto independiente sobre un finding/claim "
                    "(el autor no puede verificarse a si mismo).",
     "inputSchema": _schema({
         "seq": _SEQ, "by": _REQ_STR, "status": _enum(VERDICT_STATUSES),
         "final_severity": _enum(FINAL_SEVERITIES),
         "reason": _REQ_STR, "evidence": _STR},
         ["seq", "by", "status", "final_severity", "reason"])},
    {"name": "board_reject",
     "description": "Rechaza un finding/claim (veredicto rejected sin "
                    "severidad final).",
     "inputSchema": _schema({
         "seq": _SEQ, "by": _REQ_STR, "reason": _NONEMPTY,
         "evidence": _STR},
         ["seq", "by"])},
    {"name": "board_dedup_candidates",
     "description": "Pares candidatos a duplicado en lote (banda "
                    "sugerir J>=0.30 / cola 0.15-0.30); solo sugiere, "
                    "nunca fusiona. status=proposed por defecto: "
                    "antes de asignar verificadores.",
     "inputSchema": _schema({
         "status": _enum({"proposed", "vigentes", "todos"}),
         "band": _enum({"todas", "sugerir", "cola"}),
         "limit": {"type": "integer", "minimum": 1,
                   "maximum": 2000},
         "repo": _NONEMPTY})},
    {"name": "board_dedup",
     "description": "Fusiona un finding duplicado en su canonico "
                    "(solo coordinador/lider autenticado): dup pasa "
                    "a status duplicate, el canonico acumula "
                    "variants[]. Reversible con board_undedup.",
     "inputSchema": _schema({
         "canonical": _SEQ, "dup": _SEQ, "by": _REQ_STR,
         "reason": _REQ_STR, "by_token": _NONEMPTY},
         ["canonical", "dup", "by", "reason"])},
    {"name": "board_undedup",
     "description": "Deshace una fusion dedup (solo coordinador): "
                    "el duplicado vuelve a su estado previo.",
     "inputSchema": _schema({
         "dup": _SEQ, "by": _REQ_STR, "by_token": _NONEMPTY},
         ["dup", "by"])},
    {"name": "board_answer",
     "description": "Responde una pregunta (evento question) al autor.",
     "inputSchema": _schema({"seq": _SEQ, "author": _REQ_STR, "text": _REQ_STR},
                            ["seq", "author", "text"])},
    {"name": "board_heartbeat",
     "description": "Latido de un agente: renueva su presencia y el "
                    "lease de sus tareas running.",
     "inputSchema": _schema({"agent": _REQ_STR, "token": _NONEMPTY,
                               "task": _NONEMPTY}, ["agent"])},
    {"name": "board_reclaim",
     "description": "Lista tareas running con lease caducado y, si se "
                    "pasa by, las reclama para ese agente.",
     "inputSchema": _schema({"by": _NONEMPTY, "task": _NONEMPTY})},
    {"name": "board_context",
     "description": "Paquete de contexto minimo para un agente "
                    "(objetivo, tarea, decisiones, buzon; delta=true "
                    "solo lo nuevo desde la ultima vez).",
     "inputSchema": _schema({
         "agent": _REQ_STR, "task": _NONEMPTY, "delta": _BOOL,
         "namespace": _NONEMPTY},
         ["agent"])},
    {"name": "board_snapshot",
     "description": "Estado de la pizarra (markdown, o JSON con "
                    "json=true). Vistas: findings, audit, research, "
                    "attempts, zones, campaign, security.",
     "inputSchema": _schema({
         "json": _BOOL, "full": _BOOL, "findings": _BOOL, "audit": _BOOL,
         "research": _BOOL, "attempts": _BOOL, "zones": _BOOL,
         "campaign": _BOOL, "security": _BOOL})},
    {"name": "board_next_actions",
     "description": "Proximas acciones deterministas segun el estado de "
                    "la pizarra (revisiones, caducadas, preguntas, "
                    "bloqueos, acks viejos, objetos sin cerrar).",
     "inputSchema": _schema({})},
    {"name": "board_remember",
     "description": "Anota en la memoria persistente del run. Con "
                    "tipo/proyecto/files/commit escribe memoria "
                    "destilada JSONL con evidencia (F3); sin ellos, "
                    "linea legado.",
     "inputSchema": _schema(
         {"text": _str_schema(MAX_REMEMBER_CHARS, nonempty=True),
             "path": _NONEMPTY, "by": _NONEMPTY, "tipo": _NONEMPTY,
             "proyecto": _NONEMPTY, "files": _NONEMPTY,
             "commit": _NONEMPTY,
             "seq": {"type": "integer", "minimum": 0},
             "temas": _NONEMPTY, "supersede": _NONEMPTY}, ["text"])},
    {"name": "board_memoria_buscar",
     "description": "Recuperacion FTS5/BM25 local de la memoria "
                    "destilada: bloque cercado <=1500 caracteres o "
                    "vacio si nada es relevante (silencio).",
     "inputSchema": _schema(
         {"query": _REQ_STR, "path": _NONEMPTY,
             "proyecto": _NONEMPTY, "files": _NONEMPTY,
             "repo": _NONEMPTY,
             "top_k": {"type": "integer", "minimum": 1,
                       "maximum": 20}}, ["query"])},
    {"name": "board_wait",
     "description": "Espera bloqueando hasta que el agente tenga avisos "
                    "sin confirmar (important/critical; include_info "
                    "incluye info) o pase seconds (defecto CLI 60).",
     "inputSchema": _schema({
         "agent": _REQ_STR,
         "seconds": {"type": "number", "minimum": 0,
                     "maximum": MAX_WAIT_SECONDS},
         "since": {"type": "integer", "minimum": 0,
                   "maximum": MAX_SEQ},
         "include_info": _BOOL},
         ["agent"])},
    {"name": "board_cost",
     "description": "Registra un INCREMENTO de coste (tokens/USD) de "
                    "una tarea, o del run si task es '-' o 'none' "
                    "(close declara el total). idempotency_key hace el "
                    "reintento seguro; force registra un gasto legitimo "
                    "identico a otro reciente. provider/agent/model/"
                    "phase opcionales (por defecto: claude, dueno de la "
                    "tarea, modo vigente).",
     "inputSchema": _schema({
         "task": _REQ_STR, "input_tokens": _TOKENS,
         "output_tokens": _TOKENS, "usd": _USD,
         "provider": _str_schema(MAX_COST_WORD_CHARS, nonempty=True),
         "agent": _NONEMPTY,
         "model": _str_schema(MAX_COST_WORD_CHARS, nonempty=True),
         "phase": _str_schema(MAX_COST_WORD_CHARS, nonempty=True),
         "idempotency_key": _str_schema(MAX_COST_WORD_CHARS,
                                        nonempty=True),
         "force": _BOOL},
         ["task"])},
    {"name": "board_dispatch_plan",
     "description": "Push por clases (kind:perfil): cuantas tareas "
                    "ready hay por clase y cuantos agentes spawnear "
                    "(ceil ready/tareas_por_agente acotado por zonas "
                    "disjuntas, menos vivos en la clase). Solo lectura.",
     "inputSchema": _schema({
         "clase": _CSV,
         "tareas_por_agente": {"type": "integer", "minimum": 1,
                               "maximum": 20},
         "max_agentes": {"type": "integer", "minimum": 0,
                         "maximum": 500}})},
    {"name": "board_claim_next",
     "description": "Pull dentro de la clase: reclama la siguiente "
                    "tarea ready de la clase y reserva su zona en la "
                    "misma transaccion; task:null si no hay (bucle "
                    "del brief hasta max_tareas, defecto 3). Review: "
                    "el autor excluido nunca la reclama.",
     "inputSchema": _schema({
         "agent": _REQ_STR, "clase": _NONEMPTY, "kind": _NONEMPTY,
         "perfil": _NONEMPTY,
         "max_tareas": {"type": "integer", "minimum": 0,
                        "maximum": 20},
         "ttl_min": {"type": "number", "minimum": MIN_TTL_MIN,
                     "maximum": MAX_TTL_MIN},
         "robar": _BOOL, "paralelo": _BOOL,
         "bytes_arranque": {"type": "integer", "minimum": 0},
         "ronda": {"type": "integer", "minimum": 1}},
        ["agent"])},
    {"name": "board_parte",
     "description": "Parte humano del run en texto plano (<=12 lineas, "
                    "cada cifra con su fuente; coste sin usage = "
                    "desconocido, nunca cero).",
     "inputSchema": _schema({})},
    {"name": "board_dispatch_intent",
     "description": "Registra la intencion de despacho (outbox) ANTES "
                    "del spawn: clave run:task:attempt idempotente, "
                    "hash del brief, entregable, deadline y epoch del "
                    "coordinador (by lider autenticado). Repetir la "
                    "misma intencion no duplica.",
     "inputSchema": _schema({
         "task": _REQ_STR, "agent": _REQ_STR, "by": _REQ_STR,
         "attempt": {"type": "integer", "minimum": 1,
                     "maximum": 1000000},
         "brief_hash": _str_schema(64, nonempty=True),
         "brief_path": _NONEMPTY, "deliverable": _REQ_STR,
         "deadline": _REQ_STR, "zone": _NONEMPTY,
         "coordinator_epoch": {"type": "integer", "minimum": 0,
                               "maximum": MAX_SEQ},
         "by_token": _NONEMPTY},
        ["task", "agent", "by", "deliverable", "deadline"])},
    {"name": "board_recover",
     "description": "Recuperacion tras muerte del coordinador, "
                    "solo dry_run: cruza pizarra con entregables en "
                    "disco y propone acciones sin mutar (spawn-"
                    "unknown, entregable completo/parcial, lease "
                    "caducado, cuarentena por intentos).",
     "inputSchema": _schema({
         "dry_run": {"type": "boolean", "const": True},
         "entregables_dir": _NONEMPTY, "ahora": _NONEMPTY},
        ["dry_run"])},
    {"name": "board_report",
     "description": "Informe del run: tiempos, tokens/coste por "
                    "proveedor, coordinacion, precision de auditoria, "
                    "cobertura de investigacion.",
     "inputSchema": _schema({})},
    {"name": "board_backup",
     "description": "Copia consistente de la pizarra delegando en el CLI "
                    "backup (puerta de integridad previa, temporal "
                    "atomico, sha256 en la salida). Sin path crea "
                    "<db>.bak-<fecha-hora UTC>; no sobrescribe salvo "
                    "overwrite=true (alias force). En pizarra con "
                    "tokens exige by=<lider> y by_token (747).",
     "inputSchema": _schema({"path": _NONEMPTY, "overwrite": _BOOL,
                               "force": _BOOL, "by": _NONEMPTY})},
    {"name": "board_restore",
     "description": "Restaura la pizarra desde un backup validado "
                    "(integridad/version/tablas); exige yes=true. "
                    "En pizarra con tokens exige by=<lider> y "
                    "by_token (747).",
     "inputSchema": _schema(
         {"path": _REQ_STR,
          "yes": {"type": "boolean", "const": True},
          "by": _NONEMPTY},
         ["path", "yes"])},
    {"name": "board_integrity",
     "description": "Comprueba integridad de la pizarra "
                    "(integrity_check, claves foraneas, conteos).",
     "inputSchema": _schema({})},
    {"name": "board_finding_a_tarea",
     "description": "Handoff auditar->arreglar: crea tarea enlazada "
                    "desde un finding confirmado (meta finding_seq).",
     "inputSchema": _schema(
         {"seq": {"type": "integer", "minimum": 1},
          "id": _NONEMPTY, "title": _NONEMPTY, "files": _NONEMPTY,
          "by": _NONEMPTY},
         ["seq"])},
    {"name": "board_runs",
     "description": "Registro longitudinal: agrega runs.jsonl bajo "
                    "un directorio, solo lectura.",
     "inputSchema": _schema({"dir": _NONEMPTY})},
    {"name": "board_close",
     "description": "Cierra el run. Success exige ack de important/"
                    "critical y coste registrado o cost_unknown_reason. "
                    "provider/cost_usd/errors_* registran el coste y "
                    "errores al cerrar; force re-cierra un run cerrado.",
     "inputSchema": _schema({
         "outcome": _enum(OUTCOMES),
         "reason": _NONEMPTY, "force": _BOOL,
         "cost_unknown_reason": _NONEMPTY,
         "errors_before": _COUNT, "errors_after": _COUNT,
         "input_tokens": _TOKENS, "output_tokens": _TOKENS,
         "cost_usd": _USD,
         "provider": _str_schema(MAX_COST_WORD_CHARS, nonempty=True),
         "agent": _NONEMPTY,
         "report_resultado": _NONEMPTY,
         "report_evidencia": _NONEMPTY,
         "report_pendiente": _NONEMPTY,
         "report_coverage": _NONEMPTY},
        ["outcome"])},
]
# Token por agente (paridad CLI): las tools que actuan como un
# agente aceptan agent_token opcional y lo pasan a board.py; sin
# hash en el agente (legado) board no lo exige.
TOKEN_TOOLS = {"board_agent", "board_agent_status", "board_publish",
               "board_inbox", "board_ack", "board_ack_all",
               "board_claim", "board_task_status", "board_reserve",
               "board_release", "board_verdict", "board_reject",
               "board_answer", "board_heartbeat", "board_context",
               "board_cost", "board_close", "board_task",
               "board_reclaim", "board_remember",
               "board_claim_next", "board_dispatch_intent",
               "board_finding_a_tarea",
               "board_reserva_intento", "board_artifact",
               # 608/612: init --force-new y wait tambien exigen
               # la credencial del lider/agente si tiene hash
               "board_init", "board_wait",
               # 747: backup/restore firman como lider
               "board_backup", "board_restore"}
for _t in TOOLS:
    if _t["name"] in TOKEN_TOOLS:
        _t["inputSchema"]["properties"]["agent_token"] = _NONEMPTY
    if _t["name"] == "board_task_status":
        _t["inputSchema"]["properties"]["cost_unknown_reason"] = \
            _NONEMPTY
    if _t["name"] == "board_agent":
        _t["inputSchema"]["properties"].update(
            {"mint_token": _BOOL, "rotate_token": _BOOL,
             "token_hash": _NONEMPTY, "by_token": _NONEMPTY})
    if _t["name"] == "board_agent_status":
        _t["inputSchema"]["properties"]["by_token"] = _NONEMPTY
    if _t["name"] in ("board_backup", "board_restore"):
        _t["inputSchema"]["properties"]["by_token"] = _NONEMPTY
    if _t["name"] == "board_cost":
        _t["inputSchema"]["properties"].update(
            {"by": _NONEMPTY, "by_token": _NONEMPTY,
             "lease_token": _NONEMPTY})
# title/outputSchema/annotations (446): toda tool los anuncia y
# structuredContent siempre es un objeto conforme al outputSchema
# (el JSON de board.py tal cual, {items: [...]} si devuelve lista,
# {text: ...} si devuelve markdown, {ok: false, error: {...}} si
# isError). Las annotations son pistas MCP, no puertas: readOnly
# solo donde el comando no escribe (inbox/context/wait hacen
# backfill o marcan visto, asi que no), destructive donde puede
# reemplazar estado (init --force-new, close, backup --force,
# restore), openWorld false: todo es la pizarra local.
_TOOL_TITLES = {
    "board_init": "Inicializar run", "board_agent": "Registrar agente",
    "board_agent_status": "Estado de agente",
    "board_publish": "Publicar evento", "board_inbox": "Buzon",
    "board_ack": "Confirmar aviso",
    "board_ack_all": "Confirmar avisos en masa",
    "board_task": "Crear/actualizar tarea",
    "board_claim": "Reclamar tarea",
    "board_limites": "Limites contables",
    "board_reserva_intento": "Reservar intento",
    "board_limites_ampliar": "Ampliar limite",
    "board_artifact": "Registrar artefacto",
    "board_ready": "Tareas ready",
    "board_task_status": "Estado de tarea",
    "board_reserve": "Reservar zona", "board_release": "Liberar zona",
    "board_verdict": "Veredicto", "board_reject": "Rechazar hallazgo",
    "board_dedup_candidates": "Candidatos duplicado",
    "board_dedup": "Fusionar duplicado",
    "board_undedup": "Deshacer fusion",
    "board_answer": "Responder pregunta",
    "board_heartbeat": "Latido", "board_reclaim": "Recuperar caducadas",
    "board_context": "Contexto", "board_snapshot": "Estado pizarra",
    "board_next_actions": "Proximas acciones",
    "board_remember": "Anotar en memoria",
    "board_memoria_buscar": "Buscar en memoria destilada", "board_wait": "Esperar avisos",
    "board_cost": "Registrar coste", "board_report": "Informe del run",
    "board_parte": "Parte humano",
    "board_dispatch_intent": "Intencion de despacho",
    "board_backup": "Copia de la pizarra",
    "board_restore": "Restaurar pizarra",
    "board_integrity": "Integridad", "board_close": "Cerrar run",
    "board_finding_a_tarea": "Finding a tarea",
    "board_runs": "Registro de runs",
    "board_dispatch_plan": "Plan de despacho",
    "board_claim_next": "Reclamar siguiente de la clase",
    "board_recover": "Recuperacion (dry-run)",
}
_READ_ONLY_TOOLS = {"board_snapshot", "board_next_actions",
                    "board_memoria_buscar", "board_dedup_candidates",
                    "board_dispatch_plan", "board_recover",
                    "board_parte", "board_limites", "board_ready",
                    "board_report", "board_integrity", "board_runs"}
_DESTRUCTIVE_TOOLS = {"board_init", "board_close", "board_backup",
                      "board_restore"}
_IDEMPOTENT_TOOLS = _READ_ONLY_TOOLS | {"board_ack", "board_ack_all",
                                        "board_release",
                                        "board_heartbeat",
                                        "board_dispatch_intent"}
_OUTPUT_SCHEMA = {
    "type": "object",
    "description": "Objeto JSON de board.py; {items: [...]} si el "
                   "CLI devuelve una lista, {text: ...} si devuelve "
                   "markdown, {ok: false, error: {...}} si isError",
    "properties": {"ok": {"type": "boolean"},
                   "items": {"type": "array"},
                   "text": {"type": "string"},
                   "error": {"type": "object"}},
    "additionalProperties": True,
}
for _t in TOOLS:
    _t["title"] = _TOOL_TITLES[_t["name"]]
    _t["outputSchema"] = _OUTPUT_SCHEMA
    _t["annotations"] = {
        "title": _TOOL_TITLES[_t["name"]],
        "readOnlyHint": _t["name"] in _READ_ONLY_TOOLS,
        "destructiveHint": _t["name"] in _DESTRUCTIVE_TOOLS,
        "idempotentHint": _t["name"] in _IDEMPOTENT_TOOLS,
        "openWorldHint": False,
    }
TOOL_NAMES = {t["name"] for t in TOOLS}


class InvalidParams(Exception):
    """Argumentos invalidos -> JSON-RPC -32602 con data estructurada."""

    def __init__(self, message, data=None):
        super().__init__(message)
        self.data = data or {}


# --- validacion de argumentos -------------------------------------------

def _is_clean_text(v):
    """Texto que puede viajar en argv y en JSON UTF-8: sin NUL y sin
    surrogates solitarios (esos no se pueden codificar ni pasar a un
    subproceso; antes caian a -32603 interno)."""
    if "\x00" in v:
        return False
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check_text(tool, key, v, max_length=MAX_TEXT_CHARS):
    if not _is_clean_text(v):
        raise InvalidParams(
            f"{tool}: '{key}' contiene NUL o surrogates solitarios",
            {"tool": tool, "argument": key})
    if len(v) > max_length:
        # Cap limpio (643): -32602 aqui, no E2BIG al lanzar board.py
        # ni el rechazo tardio del CLI tras anunciar sin maxLength.
        raise InvalidParams(
            f"{tool}: '{key}' demasiado largo: {len(v)} caracteres "
            f"(max {max_length})",
            {"tool": tool, "argument": key, "max_length": max_length})
    nbytes = len(v.encode("utf-8"))
    if nbytes > MAX_ARG_BYTES:
        # 728: el cap en caracteres no basta; argv limita bytes.
        raise InvalidParams(
            f"{tool}: '{key}' demasiado largo: {nbytes} bytes UTF-8 "
            f"(max {MAX_ARG_BYTES} por argumento)",
            {"tool": tool, "argument": key,
             "max_bytes": MAX_ARG_BYTES})
    return v


def _check_args(tool, args, allowed):
    unknown = sorted(set(args) - set(allowed))
    if unknown:
        raise InvalidParams(
            f"{tool}: argumentos desconocidos: {unknown}",
            {"tool": tool, "unknown_arguments": unknown,
             "allowed_arguments": sorted(allowed)})


def _req_str(tool, args, key, max_length=MAX_TEXT_CHARS):
    v = args.get(key)
    if not isinstance(v, str) or not v.strip():
        raise InvalidParams(f"{tool}: '{key}' obligatorio (texto no vacio)",
                            {"tool": tool, "argument": key})
    return _check_text(tool, key, v, max_length)


def _present(tool, args, key):
    """(presente, valor): ausente = omitido; presente con null es
    invalido (-32602), no un omitido silencioso: el schema declara
    tipos sin null y el CLI rechaza el equivalente vacio en enums/
    provider/path (severity=null no debe caer a info en silencio)."""
    if key not in args:
        return False, None
    v = args[key]
    if v is None:
        raise InvalidParams(
            f"{tool}: '{key}' no admite null (omite el argumento)",
            {"tool": tool, "argument": key})
    return True, v


def _opt_str(tool, args, key, nonempty=False,
             max_length=MAX_TEXT_CHARS):
    """Ausente = None (omitido). Presente vacio: con nonempty=True
    es -32602 (642: identidad/referencia/token/ruta/provider no se
    omiten en silencio); sin el, el vacio es el valor y viaja como
    --flag= (detail/evidence/result, paridad CLI de 443)."""
    present, v = _present(tool, args, key)
    if not present:
        return None
    if not isinstance(v, str):
        raise InvalidParams(f"{tool}: '{key}' debe ser texto",
                            {"tool": tool, "argument": key})
    if nonempty and not v.strip():
        raise InvalidParams(
            f"{tool}: '{key}' no puede ser vacio (omite el argumento)",
            {"tool": tool, "argument": key})
    return _check_text(tool, key, v, max_length)


def _norm_enum_word(v):
    """Como _norm_word del CLI para mode/level: NFKD sin diacriticos
    (campaña->campana), casefold y espacios colapsados. Solo esos dos
    enums se normalizan en el CLI; el resto es exacto tambien aqui."""
    t = unicodedata.normalize("NFC", v)
    t = "".join(c for c in t
                if unicodedata.category(c) not in ("Cn", "Co"))
    for _ in range(2):
        t = unicodedata.normalize("NFKD", t)
        t = "".join(c for c in t if not unicodedata.combining(c)
                    and unicodedata.category(c) not in ("Mn", "Me"))
        t = t.casefold()
        if t.isascii():
            break
    return " ".join(t.split())


def _opt_enum(tool, args, key, values, normalize=False):
    # Vacio presente = invalido, no omitido (CLI: --severity= rc1).
    v = _opt_str(tool, args, key, nonempty=True)
    if v is not None and normalize:
        v = _norm_enum_word(v)
    if v is not None and v not in values:
        raise InvalidParams(
            f"{tool}: '{key}' invalido: {v!r} (validos: {list(values)})",
            {"tool": tool, "argument": key, "valid": list(values)})
    return v


def _req_enum(tool, args, key, values, normalize=False):
    v = _opt_enum(tool, args, key, values, normalize=normalize)
    if v is None:
        raise InvalidParams(f"{tool}: '{key}' obligatorio "
                            f"(validos: {list(values)})",
                            {"tool": tool, "argument": key,
                             "valid": list(values)})
    return v


def _opt_int(tool, args, key, minimum=None, maximum=MAX_SEQ):
    present, v = _present(tool, args, key)
    if not present:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise InvalidParams(f"{tool}: '{key}' debe ser un entero",
                            {"tool": tool, "argument": key})
    if minimum is not None and v < minimum:
        raise InvalidParams(f"{tool}: '{key}' debe ser >= {minimum}",
                            {"tool": tool, "argument": key})
    if maximum is not None and v > maximum:
        raise InvalidParams(f"{tool}: '{key}' debe ser <= {maximum}",
                            {"tool": tool, "argument": key})
    return v


def _req_int(tool, args, key, minimum=None, maximum=MAX_SEQ):
    v = _opt_int(tool, args, key, minimum, maximum)
    if v is None:
        raise InvalidParams(f"{tool}: '{key}' obligatorio",
                            {"tool": tool, "argument": key})
    return v


def _opt_number(tool, args, key, minimum=None, maximum=None,
                exclusive_minimum=False):
    """Numero finito en rango; bool/texto/NaN/Infinity/huge -> -32602."""
    present, v = _present(tool, args, key)
    if not present:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) \
            or not math.isfinite(v):
        raise InvalidParams(f"{tool}: '{key}' debe ser un numero finito",
                            {"tool": tool, "argument": key})
    if minimum is not None and (v <= minimum if exclusive_minimum
                                else v < minimum):
        op = ">" if exclusive_minimum else ">="
        raise InvalidParams(f"{tool}: '{key}' debe ser {op} {minimum}",
                            {"tool": tool, "argument": key})
    if maximum is not None and v > maximum:
        raise InvalidParams(f"{tool}: '{key}' debe ser <= {maximum}",
                            {"tool": tool, "argument": key})
    return v


def _opt_bool(tool, args, key):
    present, v = _present(tool, args, key)
    if not present:
        return False
    if not isinstance(v, bool):
        raise InvalidParams(f"{tool}: '{key}' debe ser true/false",
                            {"tool": tool, "argument": key})
    return v


def _opt_csv(tool, args, key):
    """Texto con comas o lista de textos -> texto con comas (o None).

    En forma lista cada item es UN valor y no puede llevar comas:
    board.py vuelve a partir el CSV por comas, asi que un glob como
    "src/*.{py,js}" se reservaba como dos patrones inutiles con
    ok:true (falsa proteccion). Se rechaza con -32602 en vez de
    partirlo en silencio; la forma texto sigue siendo el CSV.
    """
    present, v = _present(tool, args, key)
    if not present:
        return None
    if v == "" or v == [] or (isinstance(v, str)
                              and not v.strip(" ,")):
        raise InvalidParams(
            f"{tool}: '{key}' no puede ser vacio "
            f"(omite el argumento)",
            {"tool": tool, "argument": key})
    if isinstance(v, str):
        return _check_text(tool, key, v)
    if isinstance(v, list) and all(isinstance(x, str) and x.strip()
                                   for x in v):
        items = [x.strip() for x in v]
        con_coma = [x for x in items if "," in x]
        if con_coma:
            raise InvalidParams(
                f"{tool}: '{key}' en forma lista no admite comas en "
                f"un item ({con_coma[0]!r}): board.py partiria el "
                f"valor por la coma; pasa cada valor como item "
                f"separado o usa la forma texto CSV",
                {"tool": tool, "argument": key, "item": con_coma[0]})
        return _check_text(tool, key,
                           ",".join(_check_text(tool, key, x)
                                    for x in items))
    raise InvalidParams(
        f"{tool}: '{key}' debe ser texto con comas o lista de textos",
        {"tool": tool, "argument": key})


def _check_json_value(tool, key, v):
    """meta viaja como JSON a board.py: textos limpios y numeros
    finitos en todo el arbol, o -32602 aqui en vez de error alli."""
    stack = [v]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            _check_text(tool, key, cur)
        elif isinstance(cur, float) and not math.isfinite(cur):
            raise InvalidParams(
                f"{tool}: '{key}' contiene un numero no finito",
                {"tool": tool, "argument": key})
        elif isinstance(cur, dict):
            for k, val in cur.items():
                _check_text(tool, key, k)
                stack.append(val)
        elif isinstance(cur, list):
            stack.extend(cur)


def _opt_meta(tool, args, key="meta"):
    present, v = _present(tool, args, key)
    if not present:
        return None
    if not isinstance(v, dict):
        raise InvalidParams(
            f"{tool}: '{key}' debe ser un objeto JSON, no "
            f"{type(v).__name__}",
            {"tool": tool, "argument": key})
    _check_json_value(tool, key, v)
    # board.py capa el meta serializado (MAX_META_BYTES, medido con
    # ensure_ascii por defecto): mismo cap limpio aqui (643).
    if len(json.dumps(v, allow_nan=False)) > MAX_META_CHARS:
        raise InvalidParams(
            f"{tool}: '{key}' demasiado largo serializado "
            f"(max {MAX_META_CHARS} caracteres)",
            {"tool": tool, "argument": key,
             "max_length": MAX_META_CHARS})
    serializado = json.dumps(v, ensure_ascii=False, allow_nan=False)
    # 728: tambien en bytes (el cap ascii de arriba ya lo acota,
    # pero el limite que importa al viajar en argv es este).
    if len(serializado.encode("utf-8")) > MAX_ARG_BYTES:
        raise InvalidParams(
            f"{tool}: '{key}' demasiado largo serializado en bytes "
            f"(max {MAX_ARG_BYTES})",
            {"tool": tool, "argument": key,
             "max_bytes": MAX_ARG_BYTES})
    return serializado


def _add(argv, flag, value):
    """Opcion como --flag=valor: el valor es literal aunque empiece
    por '-' (con '--flag valor' argparse lo tomaria por opcion)."""
    if value is not None:
        argv.append(f"{flag}={value}")


def _pos(argv, *values):
    """Posicionales tras '--': literales aunque sean '--help'."""
    argv.append("--")
    argv.extend(str(v) for v in values)
    return argv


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


def _reject_constant(name):
    raise ValueError(f"constante JSON no permitida: {name}")


def _parse_float(text):
    v = float(text)
    if not math.isfinite(v):  # 1e999 desborda a inf sin ser literal
        raise ValueError(f"numero fuera de rango: {text}")
    return v


def _object_no_dup(pairs):
    # 807: clave duplicada = linea ambigua (method/id/arguments);
    # otro parser podria quedarse con la primera. Rechazar, no
    # dejar que la ultima gane en silencio.
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"clave JSON duplicada: {k!r}")
        obj[k] = v
    return obj


def _loads_strict(text):
    return json.loads(text, parse_constant=_reject_constant,
                      parse_float=_parse_float,
                      object_pairs_hook=_object_no_dup)


class _Inflight:
    """Peticion board_wait en curso en su hilo: permite que
    notifications/cancelled mate su subproceso board.py."""

    def __init__(self):
        self.cancelled = threading.Event()
        self._lock = threading.Lock()
        self._proc = None

    def register(self, proc):
        with self._lock:
            self._proc = proc
            cancelado = self.cancelled.is_set()
        if cancelado:  # cancelaron antes de arrancar el subproceso
            _terminate(proc)

    def cancel(self):
        self.cancelled.set()
        with self._lock:
            proc = self._proc
        if proc is not None:
            _terminate(proc)


def _terminate(proc):
    try:
        if proc.poll() is None:
            proc.terminate()
    except OSError:
        pass


def run_board(db, tool, argv, timeout=60, inflight=None, env=None):
    # Red final: ningun argv con NUL/surrogates llega al subproceso
    # (subprocess lanzaria ValueError y caeria a -32603).
    for part in argv:
        if not _is_clean_text(part):
            raise InvalidParams(
                f"{tool}: argumento con NUL o surrogates solitarios",
                {"tool": tool})
        if len(part.encode("utf-8")) > MAX_ARG_BYTES + 64:
            # Red final 728 (p. ej. destino backup por defecto con
            # db larguisima): -32602 limpio, no E2BIG isError.
            raise InvalidParams(
                f"{tool}: argumento demasiado largo en bytes "
                f"(max {MAX_ARG_BYTES} por valor)",
                {"tool": tool, "max_bytes": MAX_ARG_BYTES})
    # 615: credenciales por entorno, nunca en argv (/proc).
    # Sin credencial en la peticion se limpia la heredada: el
    # entorno del servidor MCP no debe autenticar peticiones
    # que no presentaron token.
    child_env = dict(os.environ)
    for key in ("ENJAMBRE_AGENT_TOKEN", "ENJAMBRE_BY_TOKEN",
                "ENJAMBRE_LEASE_TOKEN"):
        child_env.pop(key, None)
    if env:
        child_env.update(env)
    try:
        proc = subprocess.Popen(
            [sys.executable, BOARD, f"--db={db}", *argv],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=child_env)
    except (OSError, ValueError) as e:
        return _tool_error(tool, f"{tool}: no se pudo ejecutar board.py: {e}")
    if inflight is not None:
        inflight.register(proc)
    out_buf, err_buf = bytearray(), bytearray()
    totals = {}

    def lector(nombre, stream, buf):
        total = 0
        try:
            while True:
                chunk = stream.read1(65536)
                if not chunk:
                    break
                total += len(chunk)
                room = MAX_OUTPUT_BYTES - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except (OSError, ValueError):
                pass
        totals[nombre] = total

    hilos = [threading.Thread(target=lector, args=("out", proc.stdout,
                                                    out_buf),
                               daemon=True),
             threading.Thread(target=lector, args=("err", proc.stderr,
                                                    err_buf),
                               daemon=True)]
    for h in hilos:
        h.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        for h in hilos:
            h.join(timeout=5)
        return _tool_error(tool, f"{tool}: board.py no respondio en "
                                 f"{timeout:g} s")
    for h in hilos:
        h.join(timeout=5)
    if inflight is not None and inflight.cancelled.is_set():
        return _tool_error(tool, f"{tool}: cancelado por el cliente")
    out_total = totals.get("out", len(out_buf))
    err_total = totals.get("err", len(err_buf))
    text = bytes(out_buf).decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        err = bytes(err_buf).decode("utf-8", "replace").strip() \
            or text or f"exit {proc.returncode}"
        if err_total > MAX_OUTPUT_BYTES:
            err += (f"\n[stderr truncado: {err_total} bytes, "
                    f"limite {MAX_OUTPUT_BYTES}]")
        return _tool_error(tool, err, code=proc.returncode)
    if out_total > MAX_OUTPUT_BYTES:
        # Truncado declarado, nunca silencioso ni JSON partido: el
        # cliente sabe que la salida no cabe y puede pedir una vista
        # menor (snapshot sin --full, inbox, etc.).
        preview = text[:8192]
        result = _tool_error(
            tool,
            f"{tool}: salida de board.py de {out_total} bytes supera "
            f"el limite de {MAX_OUTPUT_BYTES}; no se entrega "
            f"truncada como si fuera completa. Vista previa:\n"
            f"{preview}")
        result["structuredContent"]["error"].update(
            {"truncated": True, "output_bytes": out_total,
             "output_limit": MAX_OUTPUT_BYTES})
        return result
    structured = None
    try:
        parsed = _loads_strict(text)
        if isinstance(parsed, dict):
            structured = parsed
        elif isinstance(parsed, list):
            structured = {"items": parsed}
    except ValueError:
        pass
    if structured is None:
        # snapshot/context en markdown: {text: ...} para que
        # structuredContent conforme siempre el outputSchema (446).
        structured = {"text": text}
    return _tool_result(text, structured=structured)

def board_backup(db, tool, args, inflight=None, env=None):
    """Delega en el CLI backup (integridad previa, temporal atomico,
    sha256). Aqui solo se resuelve el destino por defecto y se rechaza
    que el destino sea la propia pizarra O uno de sus sidecars vivos
    (-wal/-shm/-journal/.board-marker.json), tambien via
    symlink/hardlink: sobrescribir el WAL perderia transacciones sin
    checkpoint igual que sobrescribir la db."""
    _check_args(tool, args, ("path", "overwrite", "force", "by"))
    overwrite = _opt_bool(tool, args, "overwrite") \
        or _opt_bool(tool, args, "force")
    dest = _opt_str(tool, args, "path", nonempty=True)
    if dest is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = f"{db}.bak-{stamp}"
    dest = os.path.expanduser(dest)
    protegidos = [db + sufijo for sufijo in _DB_SIDECARS]
    if os.path.realpath(dest) in {os.path.realpath(x)
                                   for x in protegidos} or (
            os.path.exists(dest) and any(
                os.path.exists(x) and os.path.samefile(dest, x)
                for x in protegidos)):
        return _tool_error(tool, f"{tool}: el destino es la propia "
                                 f"pizarra o uno de sus sidecars "
                                 f"(-wal/-shm/-journal/marker): {dest}")
    argv = ["backup"]
    if overwrite:
        argv.append("--force")
    _add(argv, "--by", _opt_str(tool, args, "by", nonempty=True))
    _pos(argv, dest)
    result = run_board(db, tool, argv, inflight=inflight, env=env)
    structured = result.get("structuredContent")
    if not result["isError"] and isinstance(structured, dict):
        structured["path"] = dest  # alias del 'backup' del CLI
        result["content"][0]["text"] = json.dumps(
            structured, ensure_ascii=False, allow_nan=False)
    return result


def call_tool(db, name, args, inflight=None):
    """Devuelve el resultado MCP de la herramienta.

    Lanza InvalidParams si los argumentos no validan; el llamador lo
    convierte en error JSON-RPC -32602.
    """
    if not isinstance(args, dict):
        raise InvalidParams(f"{name}: arguments debe ser un objeto",
                            {"tool": name})
    t = name
    timeout = 60
    # 615: credenciales fuera de argv; se extraen aqui y viajan
    # en el entorno del subproceso board.py (run_board env=).
    env = {}
    def _cred(key, env_key):
        nonlocal args
        if key in args:
            v = _opt_str(t, args, key, nonempty=True)
            args = {k: x for k, x in args.items() if k != key}
            if v:
                env[env_key] = v
    if t in TOKEN_TOOLS:
        _cred("agent_token", "ENJAMBRE_AGENT_TOKEN")
    if t in ("board_agent", "board_agent_status", "board_cost",
             "board_release", "board_backup", "board_restore",
             "board_claim", "board_dedup", "board_undedup",
             "board_dispatch_intent", "board_reserva_intento",
             "board_limites_ampliar"):
        _cred("by_token", "ENJAMBRE_BY_TOKEN")
    if t in ("board_task", "board_claim", "board_task_status",
             "board_release", "board_cost"):
        _cred("lease_token", "ENJAMBRE_LEASE_TOKEN")
    if t == "board_heartbeat":
        _cred("token", "ENJAMBRE_LEASE_TOKEN")
    extra_argv = []
    if t == "board_task_status" and "cost_unknown_reason" in args:
        _v = _opt_str(t, args, "cost_unknown_reason", nonempty=True)
        args = {k: v for k, v in args.items()
                if k != "cost_unknown_reason"}
        extra_argv.append(f"--cost-unknown-reason={_v}")
    # 727: token_hash/mint/rotate son solo de board_agent (schema y
    # CLI agent); en agent_status deben caer a desconocido -32602,
    # no viajar a un CLI que no los declara (usage isError) ni
    # aceptarse en silencio con false.
    if t == "board_agent":
        for _k, _flag in (("token_hash", "--token-hash"),):
            if _k in args:
                _v = _opt_str(t, args, _k, nonempty=True)
                args = {k: v for k, v in args.items() if k != _k}
                # --flag=valor (640): un valor "-x" es literal, no
                # una opcion que rompa argparse.
                extra_argv.append(f"{_flag}={_v}")
        for _k, _flag in (("mint_token", "--mint-token"),
                          ("rotate_token", "--rotate-token")):
            if _k in args:
                _v = _opt_bool(t, args, _k)
                args = {k: v for k, v in args.items() if k != _k}
                if _v:
                    extra_argv.append(_flag)
    if t == "board_cost":
        for _k, _flag in (("by", "--by"),):
            if _k in args:
                _v = _opt_str(t, args, _k, nonempty=True)
                args = {k: v for k, v in args.items() if k != _k}
                extra_argv.append(f"{_flag}={_v}")
    if t == "board_backup":
        return board_backup(db, t, args, inflight=inflight, env=env)
    if t == "board_init":
        _check_args(t, args, ("objective", "repo", "acceptance", "memory",
                              "mode", "level", "force_new", "agent",
                              "reason", "limites"))
        argv = ["init"]
        _add(argv, "--objective", _req_str(t, args, "objective"))
        _add(argv, "--repo", _opt_str(t, args, "repo", nonempty=True))
        _add(argv, "--acceptance",
             _opt_str(t, args, "acceptance", nonempty=True))
        _add(argv, "--memory", _opt_str(t, args, "memory", nonempty=True))
        _add(argv, "--level",
             _opt_enum(t, args, "level", LEVELS, normalize=True))
        if _opt_bool(t, args, "force_new"):
            argv.append("--force-new")
        _add(argv, "--mode",
             _req_enum(t, args, "mode", MODES, normalize=True))
        _add(argv, "--agent", _opt_str(t, args, "agent", nonempty=True))
        _add(argv, "--reason", _opt_str(t, args, "reason", nonempty=True))
        if "limites" in args:
            _lim = args["limites"]
            if not isinstance(_lim, dict):
                raise InvalidParams(
                    f"{t}: 'limites' debe ser objeto de topes",
                    {"tool": t, "argument": "limites"})
            _add(argv, "--limites", json.dumps(_lim))
    elif t == "board_agent":
        _check_args(t, args, ("name", "role", "topics", "files",
                              "status", "family", "clear_topics",
                              "clear_files", "by"))
        argv = ["agent"]
        _add(argv, "--role",
             _req_str(t, args, "role", MAX_ROLE_CHARS))
        _add(argv, "--topics", _opt_csv(t, args, "topics"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--status",
             _opt_enum(t, args, "status", AGENT_STATUSES_ALL))
        _add(argv, "--family",
             _opt_str(t, args, "family", nonempty=True, max_length=64))
        if _opt_bool(t, args, "clear_topics"):
            argv.append("--clear-topics")
        if _opt_bool(t, args, "clear_files"):
            argv.append("--clear-files")
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "name", MAX_AGENT_NAME_CHARS))
    elif t == "board_agent_status":
        _check_args(t, args, ("name", "status", "by"))
        argv = ["agent-status"]
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "name"),
             _req_enum(t, args, "status", AGENT_STATUSES_ALL))
    elif t == "board_publish":
        _check_args(t, args, ("author", "type", "summary", "severity",
                              "confidence", "detail", "evidence", "topics",
                              "files", "task", "to", "namespace",
                              "supersedes", "expect_version", "reply_to",
                              "meta"))
        argv = ["publish"]
        _add(argv, "--severity", _opt_enum(t, args, "severity",
                                           SEVERITIES))
        _add(argv, "--confidence", _opt_enum(t, args, "confidence",
                                             CONFIDENCES))
        _add(argv, "--detail", _opt_str(t, args, "detail"))
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _add(argv, "--topics", _opt_csv(t, args, "topics"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--to", _opt_csv(t, args, "to"))
        _add(argv, "--namespace", _opt_str(t, args, "namespace", nonempty=True))
        _add(argv, "--supersedes", _opt_int(t, args, "supersedes", 1))
        _add(argv, "--expect-version",
             _opt_int(t, args, "expect_version", 0))
        _add(argv, "--reply-to", _opt_int(t, args, "reply_to", 1))
        _add(argv, "--meta", _opt_meta(t, args))
        _pos(argv, _req_str(t, args, "author"),
             _req_enum(t, args, "type", EVENT_TYPES),
             _req_str(t, args, "summary", MAX_SUMMARY_CHARS))
    elif t == "board_inbox":
        _check_args(t, args, ("agent", "digest", "limit"))
        argv = ["inbox"]
        if _opt_bool(t, args, "digest"):
            argv.append("--digest")
        _add(argv, "--limit", _opt_int(t, args, "limit", 1, 5000))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_ack":
        _check_args(t, args, ("agent", "seq", "impact"))
        argv = _pos(["ack"], _req_str(t, args, "agent"),
                    _req_int(t, args, "seq", 1),
                    _req_enum(t, args, "impact", ACK_IMPACTS))
    elif t == "board_ack_all":
        _check_args(t, args, ("agent", "impact", "include_important"))
        argv = ["ack-all"]
        if _opt_bool(t, args, "include_important"):
            argv.append("--include-important")
        _pos(argv, _req_str(t, args, "agent"),
             _req_enum(t, args, "impact", ACK_IMPACTS))
    elif t == "board_task":
        _check_args(t, args, ("id", "title", "detail", "depends", "files",
                              "namespace", "parent", "meta", "by",
                              "lease_token"))
        argv = ["task"]
        _add(argv, "--title",
             _req_str(t, args, "title", MAX_TITLE_CHARS))
        _add(argv, "--detail", _opt_str(t, args, "detail"))
        _add(argv, "--depends", _opt_csv(t, args, "depends"))
        _add(argv, "--files", _opt_csv(t, args, "files"))
        _add(argv, "--namespace", _opt_str(t, args, "namespace", nonempty=True))
        _add(argv, "--parent", _opt_str(t, args, "parent", nonempty=True))
        _add(argv, "--meta", _opt_meta(t, args))
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "id"))
    elif t == "board_claim":
        _check_args(t, args, ("task", "agent", "lease_token", "by",
                              "by_token", "recover_lease",
                              "reserva_token", "bytes_arranque",
                              "ronda", "follow_up"))
        argv = ["claim"]
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        if _opt_bool(t, args, "recover_lease"):
            argv.append("--recover-lease")
        _add(argv, "--reserva-token",
             _opt_str(t, args, "reserva_token", nonempty=True))
        _add(argv, "--bytes-arranque",
             _opt_int(t, args, "bytes_arranque", 0))
        _add(argv, "--ronda", _opt_int(t, args, "ronda", 1))
        if _opt_bool(t, args, "follow_up"):
            argv.append("--follow-up")
        _pos(argv, _req_str(t, args, "task"),
             _req_str(t, args, "agent"))
    elif t == "board_limites":
        _check_args(t, args, ())
        argv = ["limites"]
    elif t == "board_reserva_intento":
        _check_args(t, args, ("agent", "task", "bytes_arranque",
                              "ronda", "follow_up", "by",
                              "by_token"))
        argv = ["reserva-intento"]
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--bytes-arranque",
             _opt_int(t, args, "bytes_arranque", 0))
        _add(argv, "--ronda", _opt_int(t, args, "ronda", 1))
        if _opt_bool(t, args, "follow_up"):
            argv.append("--follow-up")
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_limites_ampliar":
        _check_args(t, args, ("campo", "valor", "by", "by_token"))
        argv = ["limites-ampliar"]
        _add(argv, "--by", _req_str(t, args, "by"))
        _pos(argv, _req_str(t, args, "campo"),
             _req_int(t, args, "valor", 1))
    elif t == "board_artifact":
        _check_args(t, args, ("path", "task", "agent", "sha256",
                              "bytes", "kind"))
        argv = ["artifact"]
        _add(argv, "--path", _req_str(t, args, "path"))
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--agent",
             _opt_str(t, args, "agent", nonempty=True))
        _add(argv, "--sha256",
             _opt_str(t, args, "sha256", nonempty=True))
        _add(argv, "--bytes", _opt_int(t, args, "bytes", 0))
        _add(argv, "--kind", _opt_str(t, args, "kind"))
    elif t == "board_ready":
        _check_args(t, args, ())
        argv = ["ready"]
    elif t == "board_task_status":
        _check_args(t, args, ("task", "status", "evidence", "result",
                              "by", "lease_token"))
        argv = ["task-status"]
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _add(argv, "--result", _opt_str(t, args, "result"))
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "task"),
             _req_enum(t, args, "status", TASK_STATUSES))
    elif t == "board_reserve":
        _check_args(t, args, ("agent", "files", "task", "ttl_min"))
        files = _opt_csv(t, args, "files")
        if files is None:
            raise InvalidParams(f"{t}: 'files' obligatorio",
                                {"tool": t, "argument": "files"})
        argv = ["reserve"]
        _add(argv, "--files", files)
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--ttl-min", _opt_number(
            t, args, "ttl_min", MIN_TTL_MIN, MAX_TTL_MIN))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_release":
        _check_args(t, args, ("agent", "task", "lease_token", "by",
                              "by_token"))
        argv = ["release"]
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_verdict":
        _check_args(t, args, ("seq", "by", "status", "final_severity",
                              "reason", "evidence"))
        argv = ["verdict"]
        _add(argv, "--by", _req_str(t, args, "by"))
        _add(argv, "--status",
             _req_enum(t, args, "status", VERDICT_STATUSES))
        _add(argv, "--final-severity",
             _req_enum(t, args, "final_severity", FINAL_SEVERITIES))
        _add(argv, "--reason", _req_str(t, args, "reason"))
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _pos(argv, _req_int(t, args, "seq", 1))
    elif t == "board_reject":
        _check_args(t, args, ("seq", "by", "reason", "evidence"))
        argv = ["reject"]
        _add(argv, "--by", _req_str(t, args, "by"))
        _add(argv, "--reason", _opt_str(t, args, "reason", nonempty=True))
        _add(argv, "--evidence", _opt_str(t, args, "evidence"))
        _pos(argv, _req_int(t, args, "seq", 1))
    elif t == "board_dedup_candidates":
        _check_args(t, args, ("status", "band", "limit", "repo"))
        argv = ["dedup-candidates"]
        _add(argv, "--status", _opt_enum(
            t, args, "status", {"proposed", "vigentes", "todos"}))
        _add(argv, "--band", _opt_enum(
            t, args, "band", {"todas", "sugerir", "cola"}))
        _add(argv, "--limit", _opt_int(t, args, "limit", 1, 2000))
        _add(argv, "--repo", _opt_str(t, args, "repo", nonempty=True))
    elif t == "board_dedup":
        _check_args(t, args, ("canonical", "dup", "by", "reason"))
        argv = ["dedup"]
        _add(argv, "--canonical", _req_int(t, args, "canonical", 1))
        _add(argv, "--dup", _req_int(t, args, "dup", 1))
        _add(argv, "--by", _req_str(t, args, "by"))
        _add(argv, "--reason", _req_str(t, args, "reason"))
    elif t == "board_undedup":
        _check_args(t, args, ("dup", "by"))
        argv = ["undedup"]
        _add(argv, "--dup", _req_int(t, args, "dup", 1))
        _add(argv, "--by", _req_str(t, args, "by"))
    elif t == "board_answer":
        _check_args(t, args, ("seq", "author", "text"))
        argv = _pos(["answer"], _req_int(t, args, "seq", 1),
                    _req_str(t, args, "author"),
                    _req_str(t, args, "text"))
    elif t == "board_heartbeat":
        _check_args(t, args, ("agent", "token", "task"))
        argv = ["heartbeat"]
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_reclaim":
        _check_args(t, args, ("by", "task"))
        argv = ["reclaim"]
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
    elif t == "board_context":
        _check_args(t, args, ("agent", "task", "delta", "namespace"))
        argv = ["context"]
        _add(argv, "--task", _opt_str(t, args, "task", nonempty=True))
        _add(argv, "--namespace", _opt_str(t, args, "namespace", nonempty=True))
        if _opt_bool(t, args, "delta"):
            argv.append("--delta")
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_snapshot":
        _check_args(t, args, ("json", "full", "findings", "audit",
                              "research", "attempts", "zones", "campaign",
                              "security"))
        argv = ["snapshot"]
        for key in ("json", "full", "findings", "audit", "research",
                    "attempts", "zones", "campaign", "security"):
            if _opt_bool(t, args, key):
                argv.append(f"--{key}")
    elif t == "board_next_actions":
        _check_args(t, args, ())
        argv = ["next-actions"]
    elif t == "board_remember":
        _check_args(t, args, ("text", "path", "by", "tipo",
                              "proyecto", "files", "commit", "seq",
                              "temas", "supersede"))
        argv = ["remember"]
        _add(argv, "--path", _opt_str(t, args, "path", nonempty=True))
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        for _k in ("tipo", "proyecto", "files", "commit", "temas",
                   "supersede"):
            _add(argv, f"--{_k}",
                 _opt_str(t, args, _k, nonempty=True))
        _add(argv, "--seq", _opt_int(t, args, "seq", 0))
        _pos(argv, _req_str(t, args, "text", MAX_REMEMBER_CHARS))
    elif t == "board_memoria_buscar":
        _check_args(t, args, ("query", "path", "proyecto", "files",
                              "repo", "top_k"))
        argv = ["memoria-buscar"]
        _add(argv, "--query", _req_str(t, args, "query"))
        _add(argv, "--path", _opt_str(t, args, "path", nonempty=True))
        _add(argv, "--proyecto",
             _opt_str(t, args, "proyecto", nonempty=True))
        _add(argv, "--files", _opt_str(t, args, "files", nonempty=True))
        _add(argv, "--repo", _opt_str(t, args, "repo", nonempty=True))
        _add(argv, "--top-k", _opt_int(t, args, "top_k", 1, 20))
    elif t == "board_wait":
        _check_args(t, args, ("agent", "seconds", "since",
                              "include_info"))
        seconds = _opt_number(t, args, "seconds", 0, MAX_WAIT_SECONDS)
        argv = ["wait"]
        _add(argv, "--seconds", seconds)
        _add(argv, "--since", _opt_int(t, args, "since", 0))
        if _opt_bool(t, args, "include_info"):
            argv.append("--include-info")
        _pos(argv, _req_str(t, args, "agent"))
        # El CLI espera seconds (60 por defecto): el subproceso debe
        # vivir mas que la espera, no morir a los 60 s fijos.
        timeout = (seconds if seconds is not None else 60) + 15
    elif t == "board_cost":
        _check_args(t, args, ("task", "input_tokens", "output_tokens",
                              "usd", "provider", "agent", "model",
                              "phase", "idempotency_key", "force"))
        argv = ["cost"]
        _add(argv, "--input-tokens",
             _opt_int(t, args, "input_tokens", 0, MAX_TOKENS))
        _add(argv, "--output-tokens",
             _opt_int(t, args, "output_tokens", 0, MAX_TOKENS))
        _add(argv, "--usd", _opt_number(t, args, "usd", 0, MAX_USD))
        _add(argv, "--provider",
             _opt_str(t, args, "provider", nonempty=True,
                      max_length=MAX_COST_WORD_CHARS))
        _add(argv, "--agent", _opt_str(t, args, "agent", nonempty=True))
        _add(argv, "--model", _opt_str(t, args, "model", nonempty=True,
                      max_length=MAX_COST_WORD_CHARS))
        _add(argv, "--phase", _opt_str(t, args, "phase", nonempty=True,
                      max_length=MAX_COST_WORD_CHARS))
        _add(argv, "--idempotency-key",
             _opt_str(t, args, "idempotency_key", nonempty=True,
                      max_length=MAX_COST_WORD_CHARS))
        if _opt_bool(t, args, "force"):
            argv.append("--force")
        _pos(argv, _req_str(t, args, "task"))
    elif t == "board_dispatch_plan":
        _check_args(t, args, ("clase", "tareas_por_agente",
                              "max_agentes"))
        argv = ["dispatch-plan"]
        _add(argv, "--clase", _opt_csv(t, args, "clase"))
        _add(argv, "--tareas-por-agente",
             _opt_int(t, args, "tareas_por_agente", 1, 20))
        _add(argv, "--max-agentes",
             _opt_int(t, args, "max_agentes", 0, 500))
    elif t == "board_claim_next":
        _check_args(t, args, ("agent", "clase", "kind", "perfil",
                              "max_tareas", "ttl_min", "robar",
                              "paralelo", "bytes_arranque", "ronda"))
        argv = ["claim-next"]
        _add(argv, "--clase", _opt_str(t, args, "clase",
                                       nonempty=True))
        _add(argv, "--kind", _opt_str(t, args, "kind",
                                      nonempty=True))
        _add(argv, "--perfil", _opt_str(t, args, "perfil",
                                        nonempty=True))
        _add(argv, "--max-tareas",
             _opt_int(t, args, "max_tareas", 0, 20))
        _add(argv, "--ttl-min", _opt_number(
            t, args, "ttl_min", MIN_TTL_MIN, MAX_TTL_MIN))
        if _opt_bool(t, args, "robar"):
            argv.append("--robar")
        if _opt_bool(t, args, "paralelo"):
            argv.append("--paralelo")
        _add(argv, "--bytes-arranque",
             _opt_int(t, args, "bytes_arranque", 0))
        _add(argv, "--ronda", _opt_int(t, args, "ronda", 1))
        _pos(argv, _req_str(t, args, "agent"))
    elif t == "board_parte":
        _check_args(t, args, ())
        argv = ["parte"]
    elif t == "board_dispatch_intent":
        _check_args(t, args, ("task", "agent", "by", "attempt",
                              "brief_hash", "brief_path", "deliverable",
                              "deadline", "zone", "coordinator_epoch"))
        argv = ["dispatch-intent"]
        _add(argv, "--agent", _req_str(t, args, "agent"))
        _add(argv, "--by", _req_str(t, args, "by"))
        _add(argv, "--attempt", _opt_int(t, args, "attempt", 1, 1000000))
        _add(argv, "--brief-hash",
             _opt_str(t, args, "brief_hash", nonempty=True,
                      max_length=64))
        _add(argv, "--brief-path",
             _opt_str(t, args, "brief_path", nonempty=True))
        _add(argv, "--deliverable", _req_str(t, args, "deliverable"))
        _add(argv, "--deadline", _req_str(t, args, "deadline"))
        _add(argv, "--zone", _opt_str(t, args, "zone", nonempty=True))
        _add(argv, "--coordinator-epoch",
             _opt_int(t, args, "coordinator_epoch", 0))
        _pos(argv, _req_str(t, args, "task"))
    elif t == "board_recover":
        _check_args(t, args, ("dry_run", "entregables_dir",
                              "ahora"))
        if not _opt_bool(t, args, "dry_run"):
            raise InvalidParams(
                f"{t}: 'dry_run' debe ser true (recover no muta)",
                {"tool": t, "argument": "dry_run"})
        argv = ["recover", "--dry-run"]
        _add(argv, "--entregables-dir",
             _opt_str(t, args, "entregables_dir", nonempty=True))
        _add(argv, "--ahora", _opt_str(t, args, "ahora",
                                       nonempty=True))
    elif t == "board_report":
        _check_args(t, args, ())
        argv = ["report"]
    elif t == "board_restore":
        _check_args(t, args, ("path", "yes", "by"))
        if not _opt_bool(t, args, "yes"):
            raise InvalidParams(f"{t}: 'yes' debe ser true",
                                {"tool": t, "argument": "yes"})
        argv = ["restore", "--yes"]
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        argv = _pos(argv, _req_str(t, args, "path"))
    elif t == "board_integrity":
        _check_args(t, args, ())
        argv = ["integrity"]
    elif t == "board_finding_a_tarea":
        _check_args(t, args, ("seq", "id", "title", "files", "by"))
        argv = ["finding-a-tarea"]
        _add(argv, "--id", _opt_str(t, args, "id", nonempty=True))
        _add(argv, "--title",
             _opt_str(t, args, "title", nonempty=True))
        _add(argv, "--files",
             _opt_str(t, args, "files", nonempty=True))
        _add(argv, "--by", _opt_str(t, args, "by", nonempty=True))
        argv = _pos(argv, str(_req_int(t, args, "seq", 1)))
    elif t == "board_runs":
        _check_args(t, args, ("dir",))
        argv = ["runs"]
        _add(argv, "--dir", _opt_str(t, args, "dir", nonempty=True))
    elif t == "board_close":
        _check_args(t, args, ("outcome", "reason", "force",
                              "cost_unknown_reason", "errors_before",
                              "errors_after", "input_tokens",
                              "output_tokens", "cost_usd", "provider",
                              "agent", "report_resultado",
                              "report_evidencia", "report_pendiente",
                              "report_coverage"))
        argv = ["close"]
        _add(argv, "--outcome", _req_enum(t, args, "outcome", OUTCOMES))
        _add(argv, "--reason", _opt_str(t, args, "reason", nonempty=True))
        if _opt_bool(t, args, "force"):
            argv.append("--force")
        _add(argv, "--cost-unknown-reason",
             _opt_str(t, args, "cost_unknown_reason", nonempty=True))
        _add(argv, "--errors-before",
             _opt_int(t, args, "errors_before", 0, MAX_TOKENS))
        _add(argv, "--errors-after",
             _opt_int(t, args, "errors_after", 0, MAX_TOKENS))
        _add(argv, "--input-tokens",
             _opt_int(t, args, "input_tokens", 0, MAX_TOKENS))
        _add(argv, "--output-tokens",
             _opt_int(t, args, "output_tokens", 0, MAX_TOKENS))
        _add(argv, "--cost-usd",
             _opt_number(t, args, "cost_usd", 0, MAX_USD))
        _add(argv, "--provider",
             _opt_str(t, args, "provider", nonempty=True,
                      max_length=MAX_COST_WORD_CHARS))
        _add(argv, "--agent", _opt_str(t, args, "agent", nonempty=True))
        _add(argv, "--report-resultado",
             _opt_str(t, args, "report_resultado", nonempty=True))
        _add(argv, "--report-evidencia",
             _opt_str(t, args, "report_evidencia", nonempty=True))
        _add(argv, "--report-pendiente",
             _opt_str(t, args, "report_pendiente", nonempty=True))
        _add(argv, "--report-coverage",
             _opt_str(t, args, "report_coverage", nonempty=True))
    else:
        raise InvalidParams(f"herramienta desconocida: {name}",
                            {"tool": name,
                             "available_tools": sorted(TOOL_NAMES)})
    # Opciones ANTES del separador "--" de _pos: tras el, argparse
    # las tomaria por posicionales (agent_token/extra inservibles
    # en toda tool con posicional).
    extras = list(extra_argv)
    if extras:
        if "--" in argv:
            i = argv.index("--")
            argv = argv[:i] + extras + argv[i:]
        else:
            argv = argv + extras
    return run_board(db, t, argv, timeout=timeout,
                     inflight=inflight, env=env)


# --- protocolo JSON-RPC / MCP --------------------------------------------

def _error(mid, code, message, data=None):
    err = {"code": code, "message": message}
    if data:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": err}


def _valid_id(v):
    if v is None:
        return True
    if isinstance(v, str):
        return _is_clean_text(v)
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and (not isinstance(v, float) or math.isfinite(v))


def _find_dirty(value):
    """Primer texto con NUL/surrogates o float no finito del mensaje,
    o None. Iterativo: un JSON muy anidado no debe tumbar por recursion
    (json.loads ya pone su propio limite antes)."""
    stack = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if not _is_clean_text(cur):
                return "texto con NUL o surrogates solitarios"
        elif isinstance(cur, float) and not math.isfinite(cur):
            return "numero no finito"
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _id_key(mid):
    """Clave de registro de una peticion en curso: distingue 1, 1.0 y
    "1" (ids distintos en JSON-RPC aunque Python los iguale)."""
    return json.dumps(mid, ensure_ascii=False, sort_keys=True)


_CURSOR_SECRET = secrets.token_bytes(32)


def _cursor_for(offset):
    firma = hmac.new(_CURSOR_SECRET, f"tools:{offset}".encode("ascii"),
                     hashlib.sha256).hexdigest()[:32]
    return base64.urlsafe_b64encode(
        f"tools:{offset}:{firma}".encode("ascii")).decode("ascii")


def _tools_list(params):
    """tools/list con paginacion MCP (446): cursor opaco FIRMADO
    por este proceso (729: antes bastaba base64 canonico de
    tools:N con cualquier offset, forjable o de otra sesion);
    cursor no emitido aqui, de otro tipo o fuera de rango es
    -32602, no una pagina arbitraria. Sin cursor, primera pagina
    (hoy caben las 28 en una; TOOLS_PAGE_SIZE manda si crece)."""
    unknown = sorted(set(params) - {"cursor", "_meta"})
    if unknown:
        raise InvalidParams(
            f"tools/list: parametros desconocidos: {unknown}",
            {"method": "tools/list", "unknown_arguments": unknown})
    if "_meta" in params and not isinstance(params["_meta"], dict):
        raise InvalidParams("tools/list: '_meta' debe ser un objeto",
                            {"method": "tools/list",
                             "argument": "_meta"})
    offset = 0
    if "cursor" in params:
        cursor = params["cursor"]
        if not isinstance(cursor, str) or not cursor:
            raise InvalidParams(
                "tools/list: 'cursor' debe ser el texto opaco de "
                "un nextCursor anterior",
                {"method": "tools/list", "argument": "cursor"})
        try:
            raw = base64.urlsafe_b64decode(
                cursor.encode("ascii")).decode("ascii")
            partes = raw.split(":")
            if len(partes) != 3 or partes[0] != "tools":
                raise ValueError(raw)
            offset = int(partes[1])
        except (ValueError, UnicodeError, binascii.Error):
            raise InvalidParams(
                f"tools/list: cursor invalido: {cursor!r}",
                {"method": "tools/list", "argument": "cursor"})
        # Firmado por este proceso y en rango: nada de cursores
        # inventados que aterricen en una pagina arbitraria (729).
        if not 0 <= offset <= len(TOOLS) or not hmac.compare_digest(
                cursor, _cursor_for(offset)):
            raise InvalidParams(
                f"tools/list: cursor invalido: {cursor!r}",
                {"method": "tools/list", "argument": "cursor"})
    page = TOOLS[offset:offset + TOOLS_PAGE_SIZE]
    result = {"tools": page}
    if offset + len(page) < len(TOOLS):
        result["nextCursor"] = _cursor_for(offset + len(page))
    return result


def handle(db, msg, registry=None, inflight=None):
    """Procesa un mensaje ya parseado. Devuelve la respuesta o None si
    es una notificacion (sin id) y no hay nada que responder.
    registry: dict _id_key -> [_Inflight] de los board_wait en curso
    (lista: un id duplicado en vuelo no sobrescribe al primero),
    para atender notifications/cancelled. inflight: el _Inflight de
    ESTA peticion si corre en su hilo (board_wait)."""
    if not isinstance(msg, dict):
        return _error(None, -32600,
                      "peticion invalida: el mensaje debe ser un objeto "
                      "JSON-RPC", {"received_type": type(msg).__name__})
    mid = msg.get("id")
    has_id = "id" in msg
    if has_id and not _valid_id(mid):
        return _error(None, -32600,
                      "peticion invalida: id debe ser texto limpio, "
                      "numero finito o null",
                      {"received_type": type(mid).__name__})
    dirty = _find_dirty(msg)
    if dirty is not None:
        if not has_id:
            return None
        return _error(mid, -32602,
                      f"parametros invalidos: {dirty}",
                      {"reason": dirty})
    if msg.get("jsonrpc") != "2.0":
        return _error(mid if has_id else None, -32600,
                      'peticion invalida: jsonrpc debe ser "2.0"',
                      {"received": msg.get("jsonrpc")
                       if isinstance(msg.get("jsonrpc"),
                                     (str, int, float, bool))
                       or msg.get("jsonrpc") is None else
                       type(msg.get("jsonrpc")).__name__})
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
            result = _tools_list(params)
        elif method == "tools/call":
            name = params.get("name")
            if name == "board_wait" and not has_id:
                # Notificacion de espera: nadie puede recibir la
                # respuesta y ocuparia hilo/slot hasta el timeout
                # (hasta 86400 s) colgando el cierre al EOF. No se ejecuta.
                print("board_mcp: board_wait sin id ignorado "
                      "(notificacion sin respuesta posible)",
                      file=sys.stderr)
                return None
            if not isinstance(name, str) or not name:
                raise InvalidParams("tools/call: 'name' obligatorio "
                                    "(texto)", {"method": method,
                                                "argument": "name"})
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            result = call_tool(db, name, arguments, inflight=inflight)
        elif method.startswith("notifications/"):
            if method == "notifications/cancelled" and registry \
                    and "requestId" in params:
                # Sin requestId NO se cancela nada: params.get daria
                # None y mataria el wait legitimo con id null.
                for destino in registry.get(
                        _id_key(params["requestId"]), []):
                    destino.cancel()
            if has_id:
                # Con id no es notificacion: responder, o el cliente
                # espera para siempre una respuesta que nunca llega.
                return _error(mid, -32601,
                              f"metodo no soportado como peticion: "
                              f"{method} (las notificaciones van sin id)",
                              {"method": method})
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


def _read_lines(stream):
    """Lineas de stdin con techo MAX_LINE_BYTES: una linea mayor se
    descarta entera (hasta el siguiente salto) y se entrega como
    (None, True) para responder -32600 sin cargarla en memoria."""
    while True:
        raw = stream.readline(MAX_LINE_BYTES + 2)
        if not raw:
            return
        contenido = len(raw) - (1 if raw.endswith(b"\n") else 0)
        if contenido > MAX_LINE_BYTES:
            while not raw.endswith(b"\n"):
                raw = stream.readline(65536)
                if not raw:
                    break
            yield None, True
            continue
        yield raw, False


def _is_wait_call(msg):
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        return False
    params = msg.get("params")
    return isinstance(params, dict) and params.get("name") == "board_wait"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True, help="ruta de board.db")
    a = ap.parse_args()
    # board_wait en su hilo (ping/otras tools/cancelacion no esperan
    # hasta 86400 s); el resto en linea y en orden, para que una sesion
    # publish->inbox siga viendo el publish. Al EOF se espera a los
    # wait en curso: cerrar stdin tras mandar las peticiones (sesion
    # por lote) no debe perder su respuesta.
    registry = {}
    hilos = []
    for raw, too_long in _read_lines(sys.stdin.buffer):
        if too_long:
            resp = _error(None, -32600,
                          f"linea supera el limite de "
                          f"{MAX_LINE_BYTES} bytes; descartada")
            if not _emit(resp):
                break
            continue
        try:
            line = raw.decode("utf-8").strip()
        except UnicodeDecodeError as e:
            resp = _error(None, -32700, f"linea no es UTF-8 valido: {e}")
            if not _emit(resp):
                break
            continue
        if not line:
            continue
        try:
            msg = _loads_strict(line)
        except (ValueError, RecursionError) as e:
            # JSON roto, NaN/Infinity literales o por desbordamiento,
            # anidamiento excesivo: -32700 y el servidor sigue vivo.
            resp = _error(None, -32700, f"JSON invalido: {e}")
            if not _emit(resp):
                break
            continue
        if _is_wait_call(msg) and "id" in msg:
            hilos = [h for h in hilos if h.is_alive()]  # poda
            if len(hilos) >= MAX_CONCURRENT_WAITS:
                mid = msg.get("id")
                if "id" in msg and _valid_id(mid):
                    if not _emit(_error(
                            mid, -32603,
                            f"demasiados board_wait concurrentes "
                            f"(max {MAX_CONCURRENT_WAITS})")):
                        break
                continue
            inflight = _Inflight()
            clave = _id_key(msg.get("id"))
            registry.setdefault(clave, []).append(inflight)

            def espera(msg=msg, inflight=inflight, clave=clave):
                try:
                    resp = handle(a.db, msg, registry=registry,
                                  inflight=inflight)
                except Exception as e:  # red de seguridad final
                    mid = msg.get("id")
                    resp = _error(mid if _valid_id(mid) else None,
                                  -32603, f"error interno: {e}",
                                  {"exception_type": type(e).__name__})
                finally:
                    lista = registry.get(clave, [])
                    if inflight in lista:
                        lista.remove(inflight)
                    if not lista:
                        registry.pop(clave, None)
                # Cancelada: el cliente ya no espera respuesta.
                if resp is not None and not inflight.cancelled.is_set():
                    _emit(resp)

            hilo = threading.Thread(target=espera, daemon=True)
            hilos.append(hilo)
            hilo.start()
            continue
        try:
            resp = handle(a.db, msg, registry=registry)
        except Exception as e:  # red de seguridad final
            mid = msg.get("id") if isinstance(msg, dict) else None
            resp = _error(mid if _valid_id(mid) else None, -32603,
                          f"error interno: {e}",
                          {"exception_type": type(e).__name__})
        if resp is not None and not _emit(resp):
            for lista in list(registry.values()):
                for inflight in lista:
                    inflight.cancel()
            break
    for hilo in hilos:
        hilo.join()


_EMIT_LOCK = threading.Lock()


def _emit(resp):
    """Escribe una respuesta JSON valida (allow_nan=False: jamas sale
    NaN/Infinity por stdout), atomica entre hilos y con techo de
    tamano. False si el cliente cerro el tubo."""
    try:
        line = json.dumps(resp, ensure_ascii=False, allow_nan=False)
    except (ValueError, UnicodeEncodeError) as e:
        mid = resp.get("id") if isinstance(resp, dict) else None
        line = json.dumps(
            _error(mid if _valid_id(mid) else None, -32603,
                   f"respuesta no serializable: {e}"),
            ensure_ascii=False, allow_nan=False)
    if len(line.encode("utf-8", "replace")) > MAX_RESPONSE_BYTES:
        mid = resp.get("id") if isinstance(resp, dict) else None
        line = json.dumps(
            _error(mid if _valid_id(mid) else None, -32603,
                   f"respuesta supera el limite de "
                   f"{MAX_RESPONSE_BYTES} bytes; pide una vista menor"),
            ensure_ascii=False, allow_nan=False)
    with _EMIT_LOCK:
        try:
            print(line, flush=True)
        except BrokenPipeError:
            return False
    return True


if __name__ == "__main__":
    main()

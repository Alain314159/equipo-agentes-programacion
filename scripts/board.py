#!/usr/bin/env python3
"""Pizarra compartida para un equipo de agentes de programacion.

Memoria comun persistente (SQLite, WAL) con sincronizacion por eventos:
al publicar se crean entregas para los agentes suscritos a esos
temas/archivos (important/critical) o para destinatarios explicitos
(cualquier severidad, incluida info). Solo biblioteca estandar.
Uso: board.py --db <ruta> <comando> ...  (init primero, con --mode)
Todos los comandos imprimen JSON (excepto snapshot/context/parte
en texto). F0: dispatch-intent registra la intencion de despacho
(outbox) ANTES del spawn; parte es el resumen humano <=12 lineas;
important sin destinatario ni zona (topics/files) se degrada a
info con aviso (critical intacto); agents.family nace 'muse'.

Modelo de identidad: launch acuña un token por agente (32 bytes,
solo sha256 en agents.token_hash, migracion aditiva) y lo entrega
en su brief 0600. Si un agente tiene hash, publish/verdict/ack/
claim/task-status/agent-status/cost/reserve/heartbeat/inbox/
context/wait exigen su token (ENJAMBRE_AGENT_TOKEN o
--agent-token); sin hash (pizarra legada) sigue el comportamiento
anterior. La credencial del actor --by viaja en
ENJAMBRE_BY_TOKEN (o --by-token): los subprocesos MCP/enjambre
la pasan por entorno, nunca en argv (615). Crear/promover lider
habiendo lider, acuñar sobre agente legado, rotar token ajeno e
init --force-new (run activo o cerrado, 743) y backup/restore
exigen lider autenticado en pizarra con tokens (606/607/608/
747; remember exige autor autenticado): bootstrap de lider
solo en pizarra sin tokens
(legado sin tokens: primer lider libre, despues --by lider).
Rotacion: agent <nombre> --role <rol> --rotate-token --by
<lider> con su token; auto-rotacion de lider exige el vigente.
Excepcion anti-alias (500): approval independence:<norm_a>:
<norm_b> de lider autenticado ajeno a la pareja declara
independientes dos nombres legitimos que colisionan.
Db, sidecars WAL y backup nacen/quedan 0600 (603).
Datos v4 (F1): task_deps/task_attempts/artifacts/run_limites
aditivas, sin estados de tarea nuevos (ready/claimed/dead se
derivan); limites contables duros con reserva atomica en
claim/reserva-intento (agentes-intento con follow-ups,
concurrencia, rondas, minutos pared, bytes de arranque
total/por agente; defecto seguro por nivel; ampliar solo con
approval limites:<campo>:<valor> registrada; nada de USD ni
tokens ficticios como tope). Migrar desde uv<4 deja backup
previo <db>.bak-v<uv>-<ts>-<hex> 0600 o no migra.
Residual declarado: mismo uid puede leer briefs ajenos o la db;
es integridad de proceso, no frontera OS. El lease_token nunca
se revela por nombre ni token_hash en salidas.
"""
import argparse
import collections
import contextlib
import functools
import stat as _stat
import math
import hashlib
import io
import json
import os
import random
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone

SCHEMA_VERSION = 5  # v5: cadena hash eventos (424)
LEASE_MINUTES = 15
RESERVATION_TTL_MINUTES = 60

# 805: urllib.parse arrastra ipaddress y costaba ~11 ms CPU de
# cada spawn CLI solo para quote/unquote en connect y scopes;
# la canonizacion de URL (rara) lo importa perezoso en norm_url/
# valid_http_url. Codec percent exacto equivalente a
# urllib.parse.quote/unquote (utf-8) para los usos calientes.
_PCT_SAFE = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "0123456789_.-~")


def _pct_quote(text, safe="/"):
    keep = _PCT_SAFE | frozenset(safe)
    return "".join(chr(b) if chr(b) in keep else f"%{b:02X}"
                   for b in str(text).encode("utf-8"))


def _pct_unquote(text):
    raw = bytearray()
    out = []
    i = 0
    text = str(text)
    while i < len(text):
        m = re.match(r"%([0-9a-fA-F]{2})", text[i:])
        if m:
            raw.append(int(m.group(1), 16))
            i += 3
        elif 0xD800 <= ord(text[i]) <= 0xDFFF:
            # urllib conserva surrogates tal cual al decodificar.
            out.append(raw.decode("utf-8", "replace"))
            raw = bytearray()
            out.append(text[i])
            i += 1
        else:
            raw += text[i].encode("utf-8")
            i += 1
    out.append(raw.decode("utf-8", "replace"))
    return "".join(out)

SCHEMA = """
CREATE TABLE IF NOT EXISTS run(
  id INTEGER PRIMARY KEY CHECK(id=1),
  objective TEXT NOT NULL, repo TEXT, acceptance TEXT,
  created_at TEXT NOT NULL, memory_path TEXT,
  mode TEXT, level TEXT, outcome TEXT, outcome_reason TEXT,
  finished_at TEXT, errors_before INTEGER, errors_after INTEGER,
  run_id TEXT, cost_unknown_reason TEXT,
  state_version INTEGER NOT NULL DEFAULT 0,
  modes_visited TEXT NOT NULL DEFAULT '[]',
  close_history TEXT NOT NULL DEFAULT '[]',
  reconciled_seq INTEGER NOT NULL DEFAULT 0,
  coordinator_epoch INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS agents(
  name TEXT PRIMARY KEY, role TEXT NOT NULL,
  topics TEXT NOT NULL DEFAULT '[]', files TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active', heartbeat_at TEXT,
  created_at TEXT NOT NULL,
  last_seen_seq INTEGER NOT NULL DEFAULT 0,
  backfill_from_seq INTEGER NOT NULL DEFAULT 0, token_hash TEXT,
  family TEXT NOT NULL DEFAULT 'muse');
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, detail TEXT DEFAULT '',
  owner TEXT REFERENCES agents(name),
  status TEXT NOT NULL DEFAULT 'pending',
  depends_on TEXT NOT NULL DEFAULT '[]',
  files TEXT NOT NULL DEFAULT '[]',
  evidence TEXT DEFAULT '', result TEXT DEFAULT '',
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  namespace TEXT, lease_expires_at TEXT,
  parent_id TEXT REFERENCES tasks(id),
  meta TEXT NOT NULL DEFAULT '{}',
  reopens INTEGER NOT NULL DEFAULT 0,
  lease_token TEXT, run_id TEXT, cost_unknown_reason TEXT,
  assigned_at TEXT);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, author TEXT NOT NULL REFERENCES agents(name),
  type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  confidence TEXT NOT NULL DEFAULT 'suspected',
  summary TEXT NOT NULL, detail TEXT DEFAULT '', evidence TEXT DEFAULT '',
  topics TEXT NOT NULL DEFAULT '[]', files TEXT NOT NULL DEFAULT '[]',
  task_id TEXT REFERENCES tasks(id),
  supersedes INTEGER REFERENCES events(seq),
  status TEXT NOT NULL DEFAULT 'proposed',
  reply_to INTEGER REFERENCES events(seq),
  namespace TEXT, rejected_by TEXT, reject_reason TEXT,
  meta TEXT NOT NULL DEFAULT '{}', run_id TEXT, location_norm TEXT,
  hash TEXT, prev_hash TEXT);
CREATE TABLE IF NOT EXISTS deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_seq INTEGER NOT NULL REFERENCES events(seq),
  recipient TEXT NOT NULL REFERENCES agents(name),
  created_at TEXT NOT NULL,
  ack_at TEXT, ack_impact TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS reservations(
  pattern TEXT NOT NULL, owner TEXT NOT NULL REFERENCES agents(name),
  created_at TEXT NOT NULL,
  task_id TEXT REFERENCES tasks(id), expires_at TEXT,
  PRIMARY KEY(pattern, owner));
CREATE TABLE IF NOT EXISTS usage(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT REFERENCES tasks(id),
  agent TEXT REFERENCES agents(name),
  provider TEXT, model TEXT, phase TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0, ts TEXT NOT NULL, run_id TEXT,
  idempotency_key TEXT);
CREATE TABLE IF NOT EXISTS agent_topics(
  agent TEXT NOT NULL REFERENCES agents(name), topic TEXT NOT NULL,
  since_seq INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(agent, topic));
CREATE TABLE IF NOT EXISTS agent_files(
  agent TEXT NOT NULL REFERENCES agents(name), pattern TEXT NOT NULL,
  since_seq INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(agent, pattern));
CREATE TABLE IF NOT EXISTS agent_seen(
  agent TEXT NOT NULL REFERENCES agents(name),
  namespace TEXT NOT NULL DEFAULT '',
  last_seen_seq INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(agent, namespace));
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_seq INTEGER NOT NULL REFERENCES events(seq),
  by_agent TEXT NOT NULL REFERENCES agents(name),
  status TEXT NOT NULL, final_severity TEXT, reason TEXT NOT NULL,
  evidence TEXT DEFAULT '', ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dispatch_outbox(
  idempotency_key TEXT PRIMARY KEY,
  run_id TEXT, task_id TEXT NOT NULL REFERENCES tasks(id),
  attempt INTEGER NOT NULL CHECK(attempt>=1),
  agent TEXT NOT NULL, coordinator TEXT,
  coordinator_epoch INTEGER NOT NULL DEFAULT 0
    CHECK(coordinator_epoch>=0),
  brief_hash TEXT NOT NULL, brief_path TEXT,
  deliverable TEXT NOT NULL, deadline_at TEXT NOT NULL,
  zone TEXT,
  status TEXT NOT NULL DEFAULT 'intended'
    CHECK(status IN ('intended','spawn-unknown','claimed','done',
                     'superseded')),
  created_at TEXT NOT NULL,
  event_seq INTEGER REFERENCES events(seq));
CREATE TABLE IF NOT EXISTS task_deps(
  task_id TEXT NOT NULL REFERENCES tasks(id),
  depends_on TEXT NOT NULL REFERENCES tasks(id),
  PRIMARY KEY(task_id, depends_on),
  CHECK(task_id<>depends_on));
CREATE TABLE IF NOT EXISTS task_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT, task_id TEXT REFERENCES tasks(id),
  agent TEXT NOT NULL REFERENCES agents(name),
  ronda INTEGER NOT NULL DEFAULT 1 CHECK(ronda>=1),
  kind TEXT NOT NULL DEFAULT 'claim',
  bytes_arranque INTEGER NOT NULL DEFAULT 0
    CHECK(bytes_arranque>=0),
  token_hash TEXT, reserved_at TEXT NOT NULL,
  claimed_at TEXT, deadline_at TEXT, ended_at TEXT,
  outcome TEXT);
CREATE TABLE IF NOT EXISTS artifacts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT, task_id TEXT REFERENCES tasks(id),
  agent TEXT REFERENCES agents(name),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL CHECK(length(sha256)=64),
  bytes INTEGER CHECK(bytes IS NULL OR bytes>=0),
  kind TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS run_limites(
  id INTEGER PRIMARY KEY CHECK(id=1), run_id TEXT,
  activo INTEGER NOT NULL DEFAULT 1 CHECK(activo IN (0,1)),
  origen TEXT NOT NULL DEFAULT 'defecto',
  max_agentes_intento INTEGER NOT NULL
    CHECK(max_agentes_intento>0),
  max_concurrencia INTEGER NOT NULL CHECK(max_concurrencia>0),
  max_rondas INTEGER NOT NULL CHECK(max_rondas>0),
  max_minutos_pared_agente INTEGER NOT NULL
    CHECK(max_minutos_pared_agente>0),
  max_minutos_pared_run INTEGER NOT NULL
    CHECK(max_minutos_pared_run>0),
  max_bytes_arranque_agente INTEGER NOT NULL
    CHECK(max_bytes_arranque_agente>0),
  max_bytes_arranque_total INTEGER NOT NULL
    CHECK(max_bytes_arranque_total>0),
  ronda_actual INTEGER NOT NULL DEFAULT 1
    CHECK(ronda_actual>=1),
  ampliaciones TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
"""

INDEXES = [
    ("idx_deliveries_recipient",
     "CREATE INDEX IF NOT EXISTS idx_deliveries_recipient"
     " ON deliveries(recipient, ack_at)"),
    ("idx_deliveries_unique",
     "CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_unique"
     " ON deliveries(event_seq, recipient)"),
    ("idx_events_type", "CREATE INDEX IF NOT EXISTS idx_events_type"
     " ON events(type, status)"),
    ("idx_events_severity", "CREATE INDEX IF NOT EXISTS idx_events_severity"
     " ON events(severity, seq)"),
    ("idx_events_task", "CREATE INDEX IF NOT EXISTS idx_events_task"
     " ON events(task_id)"),
    ("idx_events_reply", "CREATE INDEX IF NOT EXISTS idx_events_reply"
     " ON events(reply_to)"),
    ("idx_agent_topics_topic",
     "CREATE INDEX IF NOT EXISTS idx_agent_topics_topic"
     " ON agent_topics(topic)"),
    ("idx_agent_files_agent",
     "CREATE INDEX IF NOT EXISTS idx_agent_files_agent"
     " ON agent_files(agent)"),
    ("idx_tasks_owner", "CREATE INDEX IF NOT EXISTS idx_tasks_owner"
     " ON tasks(owner, status)"),
    ("idx_verdicts_event", "CREATE INDEX IF NOT EXISTS idx_verdicts_event"
     " ON verdicts(event_seq)"),
    ("idx_events_run_type", "CREATE INDEX IF NOT EXISTS idx_events_run_type"
     " ON events(run_id, type, status)"),
    ("idx_events_location", "CREATE INDEX IF NOT EXISTS idx_events_location"
     " ON events(location_norm)"),
    ("idx_usage_run", "CREATE INDEX IF NOT EXISTS idx_usage_run"
     " ON usage(run_id)"),
    ("idx_tasks_run", "CREATE INDEX IF NOT EXISTS idx_tasks_run"
     " ON tasks(run_id, status)"),
    ("idx_usage_idempotency",
     "CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_idempotency"
     " ON usage(run_id, idempotency_key)"
     " WHERE idempotency_key IS NOT NULL"),
    ("idx_events_run_seq", "CREATE INDEX IF NOT EXISTS idx_events_run_seq"
     " ON events(run_id, seq)"),
    ("idx_events_supersedes",
     "CREATE INDEX IF NOT EXISTS idx_events_supersedes"
     " ON events(supersedes) WHERE supersedes IS NOT NULL"),
    ("idx_events_run_type_seq",
     "CREATE INDEX IF NOT EXISTS idx_events_run_type_seq"
     " ON events(run_id, type, seq)"),
    ("idx_events_finding_locnull",
     "CREATE INDEX IF NOT EXISTS idx_events_finding_locnull"
     " ON events(type) WHERE type='finding' AND location_norm IS NULL"),
    # 674/675: autor del run (stuck-many/report GROUP BY) y dueno de
    # tarea por run/estado (EXISTS de stuck sin escanear running).
    ("idx_events_run_author",
     "CREATE INDEX IF NOT EXISTS idx_events_run_author"
     " ON events(run_id, author)"),
    ("idx_tasks_owner_run_status",
     "CREATE INDEX IF NOT EXISTS idx_tasks_owner_run_status"
     " ON tasks(owner, run_id, status)"),
    ("idx_tasks_run_status_owner",
     "CREATE INDEX IF NOT EXISTS idx_tasks_run_status_owner"
     " ON tasks(run_id, status, owner)"),
    # 675/679: pendientes de ack por evento (unacked/ack_gate) sin
    # escanear deliveries enteras ni eventos->deliveries por fila.
    ("idx_deliveries_pending_event",
     "CREATE INDEX IF NOT EXISTS idx_deliveries_pending_event"
     " ON deliveries(event_seq)"
     " WHERE ack_at IS NULL OR ack_impact='bloqueado'"),
    ("idx_events_run_severity",
     "CREATE INDEX IF NOT EXISTS idx_events_run_severity"
     " ON events(run_id, severity, status, seq)"),
    ("idx_tasks_lease_missing",
     "CREATE INDEX IF NOT EXISTS idx_tasks_lease_missing"
     " ON tasks(id) WHERE status IN ('running','blocked','review')"
     " AND owner IS NOT NULL"
     " AND (lease_token IS NULL OR lease_token='')"),
    ("idx_deliveries_recipient_pending",
     "CREATE INDEX IF NOT EXISTS idx_deliveries_recipient_pending"
     " ON deliveries(recipient, event_seq)"
     " WHERE ack_at IS NULL OR ack_impact='bloqueado'"),
    # Agregados de report (ack/fanout/por agente/latencia) sin
    # lookup a la tabla por cada una de 100k entregas.
    ("idx_deliveries_event_cover",
     "CREATE INDEX IF NOT EXISTS idx_deliveries_event_cover"
     " ON deliveries(event_seq, recipient, ack_at, ack_impact,"
     " created_at)"),
    ("idx_reservations_expires",
     "CREATE INDEX IF NOT EXISTS idx_reservations_expires"
     " ON reservations(expires_at)"),
    # 799: superados del run sin escanear el run. El parcial
    # idx_events_supersedes no cubre run_id/status y el
    # planificador elegia idx_events_run_author (escaneo de los
    # 60k del run por verdict/answer/publish-reply: 138 ms CPU
    # con 0 filas frente a 0,13 ms indexado). Parcial covering
    # (run_id, supersedes): seek por run y por run_id IS NULL,
    # solo filas que superan a otro y no estan rechazadas.
    ("idx_events_supersedes_run",
     "CREATE INDEX IF NOT EXISTS idx_events_supersedes_run"
     " ON events(run_id, supersedes)"
     " WHERE supersedes IS NOT NULL AND status<>'rejected'"),
    # 803: context sin suscripciones por ramas indexadas (UNION
    # de seqs con merge y parada al 21 relevante), no escaneo
    # O(run) evaluando EXISTS/LIKE/json_each por evento (168 ms
    # CPU a 60k para 171 B). Entregas del agente en orden de seq
    # sin sort ni lookup a la tabla, y explicitos del run: parcial
    # covering con meta, solo eventos con clave recipients (el
    # mismo literal que exigia el LIKE anterior; la clave con
    # escape unicode ya quedaba fuera del prefiltro y el chequeo
    # Python fail-closed decide igual sobre los candidatos).
    ("idx_deliveries_recipient_event",
     "CREATE INDEX IF NOT EXISTS idx_deliveries_recipient_event"
     " ON deliveries(recipient, event_seq)"),
    ("idx_events_recipients_run",
     "CREATE INDEX IF NOT EXISTS idx_events_recipients_run"
     " ON events(run_id, seq, meta)"
     " WHERE instr(meta,'\"recipients\"')>0"),
    # F0: outbox por tarea/intento y por run/estado (parte/recover).
    ("idx_dispatch_outbox_task",
     "CREATE INDEX IF NOT EXISTS idx_dispatch_outbox_task"
     " ON dispatch_outbox(task_id, attempt)"),
    ("idx_dispatch_outbox_run",
     "CREATE INDEX IF NOT EXISTS idx_dispatch_outbox_run"
     " ON dispatch_outbox(run_id, status)"),
    # v4: ready (pending del run en orden), lease (caducadas),
    # usage por agente/tarea, deps inversas, intentos vivos y
    # artefactos por tarea/hash sin SCAN.
    ("idx_tasks_ready",
     "CREATE INDEX IF NOT EXISTS idx_tasks_ready"
     " ON tasks(run_id, status, created_at, id)"
     " WHERE status='pending'"),
    ("idx_tasks_lease",
     "CREATE INDEX IF NOT EXISTS idx_tasks_lease"
     " ON tasks(lease_expires_at)"
     " WHERE status IN ('running','blocked','review')"
     " AND owner IS NOT NULL"),
    ("idx_usage_run_agent",
     "CREATE INDEX IF NOT EXISTS idx_usage_run_agent"
     " ON usage(run_id, agent, ts)"),
    ("idx_usage_task",
     "CREATE INDEX IF NOT EXISTS idx_usage_task"
     " ON usage(task_id, run_id)"),
    ("idx_task_deps_dep",
     "CREATE INDEX IF NOT EXISTS idx_task_deps_dep"
     " ON task_deps(depends_on, task_id)"),
    ("idx_attempts_run_vivo",
     "CREATE INDEX IF NOT EXISTS idx_attempts_run_vivo"
     " ON task_attempts(run_id, ended_at, deadline_at)"),
    ("idx_attempts_task",
     "CREATE INDEX IF NOT EXISTS idx_attempts_task"
     " ON task_attempts(task_id, agent, ended_at)"),
    ("idx_attempts_token",
     "CREATE UNIQUE INDEX IF NOT EXISTS idx_attempts_token"
     " ON task_attempts(token_hash)"
     " WHERE token_hash IS NOT NULL"),
    ("idx_artifacts_task",
     "CREATE INDEX IF NOT EXISTS idx_artifacts_task"
     " ON artifacts(task_id, sha256)"),
    ("idx_artifacts_sha",
     "CREATE INDEX IF NOT EXISTS idx_artifacts_sha"
     " ON artifacts(sha256)"),
]

EVENT_TYPES = {"discovery", "blocker", "question", "decision",
               "interface-change", "test-result", "delivery", "note",
               "finding", "claim", "source", "hypothesis", "experiment",
               "reproduction", "measurement", "attempt", "parity-result",
               "approval", "approval-request", "incident", "mode-change",
               "integration", "contract", "phase0", "placement",
               "redemption", "protocol", "final-report", "security-scope",
               "poc", "disclosure", "dispatch-intent"}
SEVERITIES = {"info", "important", "critical"}
CONFIDENCES = {"suspected", "verified"}
TASK_STATUSES = {"pending", "running", "blocked", "review", "done", "failed"}
MODES = {"arreglar", "crear", "auditar", "refactorizar", "optimizar",
         "investigar", "desplegar", "seguridad", "datos", "campana"}
# Estado de un placement de campana (meta.status). "warning" = aviso del
# canal/programa sin resolver: parada dura de ese canal hasta que un
# placement posterior de la misma URL lo deje en otro estado.
PLACEMENT_STATUSES = {"planned", "published", "pending", "removed",
                      "expired", "warning"}
LEVELS = {"expres", "estandar", "profundo"}
# Modo seguridad: estados de divulgacion responsable. "no-finding" cierra
# una busqueda negativa honesta (sin hallazgo confirmado que divulgar).
DISCLOSURE_STATUSES = {"draft", "sent", "acknowledged", "cve-assigned",
                       "published", "no-finding"}
DISCLOSURE_DONE = {"sent", "acknowledged", "cve-assigned", "published",
                   "no-finding"}
OUTCOMES = {"success", "failed", "dissolved", "abandoned"}
VERDICT_STATUSES = {"confirmed", "uncertain", "rejected"}
FINAL_SEVERITIES = {"critica", "alta", "media", "baja"}
# Meta que solo escribe la pizarra: se elimina de lo que publica el usuario.
RESERVED_META = {"verdict", "verifier", "verdict_at", "verdict_reason",
                 "verdict_evidence", "verdict_history", "final_severity",
                 "status", "verified_by", "confirmed_by", "rejected_by",
                 "_board", "lease_token", "run_id", "verdict_after_seq",
                 "_zones_declared", "author_lead",
                 # F3 dedup: duplicate_of/variants/dedup los escribe
                 # solo el comando dedup del coordinador.
                 "duplicate_of", "variants", "dedup"}
# Cotas CLI (las mismas que board_mcp): enteros SQLite y coste sano.
MAX_SEQ = 2 ** 63 - 1
MAX_TOKENS = 10 ** 15
# Cota acumulada por run/tarea: sin ella SUM entero desborda int64
# y report/close/next-actions quedan rotos (overflow z01/z14).
# 2^53: maximo entero exacto en float (total()); muy por encima
# de cualquier run real y muy por debajo del overflow int64.
MAX_TOTAL_TOKENS = 2 ** 53
MAX_COST_WORD_CHARS = 128
MAX_USD = 10 ** 9
MAX_META_BYTES = 65536
MAX_META_DEPTH = 32
MAX_META_NODES = 10000
MAX_SUMMARY_CHARS = 4096
MAX_TEXT_CHARS = 65536
MAX_TITLE_CHARS = 4096
MAX_LINE_BYTES = 1048576
MAX_NESTED_ARGV = 256
MAX_NESTED_ARG_CHARS = 262144
SERVE_MAX_HANDLERS = 64
SERVE_READ_TIMEOUT = 30
SERVE_QUEUE_TIMEOUT = 240
SOCKET_CLIENT_TIMEOUT = 300
MAX_PATTERN_CHARS = 256
MAX_PATTERN_SEGMENTS = 32
MAX_PATTERN_STARS = 8
# Topes de cardinalidad (rendimiento: fanout/reserve/context no
# pueden crecer sin cota por un solo comando).
MAX_TOPICS_FILES = 64
MAX_RECIPIENTS = 256
MAX_AGENT_SUBS = 256
MAX_RESERVE_PATTERNS = 128
MAX_RESERVATIONS_PER_AGENT = 256
MAX_REMEMBER_CHARS = 2000
MAX_MEMORY_BYTES = 1048576
BOARD_STATE_CAPS = {"decisions": 50, "open_questions": 100,
                    "unacked": 200, "recent_events": 30,
                    "tasks": 500, "agents": 500,
                    "reservations": 500, "blockers": 20}
MAX_NEXT_ACTIONS_PER_TYPE = 100
# 677: inbox acotado por defecto (antes 5000 pendientes = 5,2 MB);
# --limit sube hasta el techo duro, nunca sin cota.
MAX_INBOX_DEFAULT = 500
MAX_INBOX_LIMIT = 5000
MAX_INBOX_DIGEST = 200
MAX_AGENT_NAME_CHARS = 64
MAX_ROLE_CHARS = 64
MAX_WAIT_SECONDS = 86400
MIN_COST_USD = 0.01
# Horizonte maximo de una approval (152): una aprobacion de run no
# es eterna; 730 dias cubre campanas largas sin 9999-12-31.
MAX_APPROVAL_HORIZON_DAYS = 730
LEAD_ROLES = {"lider", "leader", "lead", "coordinador", "coordinadora",
              "coordinator", "jefe", "jefa", "jefe de equipo",
              "jefa de equipo", "lider adjunto", "lider adjunta"}
# Tipos de gobierno: supersederlos exige autor o lider.
GOVERNANCE_TYPES = {"final-report", "protocol", "security-scope",
                    "mode-change", "phase0", "approval"}
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
FAILURE_EVIDENCE = ("fallaron", "fallo", "fallos", "falla", "fallas",
                    "fallan", "fallamos", "fallaba", "fallaban",
                    "fallaran", "fallara", "fallase", "fallando",
                    "fallar", "failed", "failure", "failures",
                    "failing", "en rojo", "tests rojos", "suite roja",
                    "suite rojo", "tests are red", "suite is red",
                    "build is red", "ci red", "tests red", "build red",
                    "are red", "is red", "no pasa",
                    "no pasan", "sin probar", "no probado",
                    "no esta probado", "no estan probados",
                    "pendiente de probar", "errores", "error", "errors",
                    "hubo errores", "broken", "roto", "rota", "rompio",
                    "rompieron", "regresiones", "regresion",
                    "regressions", "regression", "no compila",
                    "no compilan", "no arranca", "no arrancan",
                    "no funciona", "no funcionan", "not working",
                    "does not compile", "skipped", "untested",
                    "not tested", "not run", "never ran",
                    "not executed", "sin ejecutar", "no ejecutados",
                    "no ejecutadas", "no se ejecutaron",
                    "no se ejecuto", "pendiente de ejecutar",
                    "falharam", "echoue", "fehlgeschlagen",
                    "han fallat", "fallat",
                    # 701: fallo comun que no declaraba (exit code
                    # y rojo-CI van por regex en la funcion, con
                    # su negacion/historico; aqui el vocabulario
                    # de frase, negado/resuelto se limpia antes)
                    "por probar", "falta probar",
                    "falta por probar", "never tested",
                    "no se probo", "no se han probado",
                    "not yet tested", "yet to test",
                    "to be tested", "flaky", "intermitente",
                    "intermittent", "timeout", "timeouts",
                    "timed out", "colgados", "colgado", "colgada",
                    "se cuelga", "se colgo", "segfault",
                    "crasheo", "crashea", "crashed", "crash",
                    "excepcion no capturada",
                    "uncaught exception", "uncaught error",
                    "no verde", "not green", "en amarillo",
                    "yellow ci", "ci yellow", "ci rojo",
                    "build rojo", "sin cobertura",
                    "cobertura cero", "cobertura 0",
                    "no coverage", "zero coverage",
                    "no arranco", "no se pudo ejecutar",
                    "no pudo ejecutarse", "no se pudo correr",
                    "unable to run", "could not run",
                    "cannot run", "failed to run",
                    "did not run", "sin resultados",
                    "sin resultado", "resultados pendientes",
                    "esperando resultados", "awaiting results",
                    "results pending", "pending results",
                    "no termina de compilar",
                    "no termina de pasar", "compilation failed",
                    "compile failed", "build failed",
                    # 705: orden invertido y formas comunes que
                    # no declaraban (red build, fails to build,
                    # exploto, nada funciona, non-zero, FAIL:).
                    # La negacion/resuelto se limpia antes en
                    # la funcion (712: hasn't failed).
                    "red build", "red ci", "red suite",
                    "red tests", "fails to build",
                    "fail to build", "failed to build",
                    "wont compile", "wont build",
                    "exploto", "explotaron", "explota",
                    "nada funciona", "nothing works",
                    "non zero", "nonzero", "no esta verde",
                    "no estan verde", "fail", "fails")
BUCKETS = {"hacer-ya", "planificar", "vigilar", "no-hacer"}
VERDICT_TYPES = {"finding", "claim"}
# Reject retira evidencia/hallazgos; el resto se corrige con supersedes
# del mismo tipo (placement warning, protocol, scope, disclosure,
# mode-change, phase0, approval... no se borran con un reject).
REJECT_TYPES = {"finding", "claim", "discovery", "hypothesis", "source",
                "experiment", "test-result", "measurement",
                "parity-result", "final-report", "reproduction",
                "attempt", "note", "blocker", "approval-request"}
LEVEL_ORDER = {"expres": 0, "estandar": 1, "profundo": 2}
SEVERITY_ORDER = {"info": 0, "important": 1, "critical": 2}
# Transiciones de tarea validas (claim/reclaim aparte).
TASK_TRANSITIONS = {
    "pending": {"failed"},
    "running": {"blocked", "review", "done", "failed"},
    "blocked": {"running", "review", "failed"},
    "review": {"running", "done", "failed"},
    "done": set(),
    "failed": {"pending"},
}
PLACEHOLDERS = {"x", ".", "-", "ok", "si", "no", "ninguno", "ninguna",
                "ningun", "n/a", "na", "todo", "toda", "tbd",
                "placeholder", "lorem", "ipsum", "asdf", "qwerty",
                "none", "null", "pending", "unknown", "desconocido",
                "desconocida", "wip", "empty", "blank", "t0d0"}
# Palabras reales que solo son relleno si componen todo un texto
# largo o se repiten ('test' solo sigue valiendo como motivo corto).
# Incluye el vocabulario lorem completo sin las palabras que son
# espanol/ingles corriente en solitario con otro sentido frecuente
# (de, la, en...): 'dolor sit amet consectetur' es relleno entero,
# 'el dolor de cabeza...' no, porque el resto no es lorem.
PLACEHOLDERS_SOFT = {"dolor", "sit", "amet", "test", "testing",
                     "prueba", "ejemplo", "sample", "aviso", "relleno",
                     "foo", "bar", "baz", "qux", "aplica",
                     "consectetur", "adipiscing", "elit", "eiusmod",
                     "tempor", "incididunt", "labore", "dolore", "magna",
                     "aliqua", "enim", "minim", "veniam", "quis",
                     "nostrud", "exercitation", "ullamco", "laboris",
                     "aliquip", "commodo", "consequat", "duis", "aute",
                     "irure", "reprehenderit", "voluptate", "velit",
                     "esse", "cillum", "fugiat", "nulla", "pariatur",
                     "excepteur", "sint", "occaecat", "cupidatat",
                     "proident", "sunt", "culpa", "officia", "deserunt",
                     "mollit", "anim", "laborum", "blah", "blee", "bloo",
                     "blum", "bla", "ble", "bli", "blo", "blu", "demo",
                     "mock", "stub", "dummy", "fake", "temp",
                     "example"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _plus_minutes(minutes):
    return (datetime.now(timezone.utc)
            + timedelta(minutes=minutes)).isoformat(timespec="milliseconds")


def lease_until():
    return _plus_minutes(LEASE_MINUTES)


def new_token():
    return secrets.token_hex(8)


def _is_busy(exc):
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


@contextlib.contextmanager
def write_txn(db, attempts=5):
    """BEGIN IMMEDIATE con reintentos SQLITE_BUSY (backoff+jitter): el
    lock se adquiere reintentando; el cuerpo corre una sola vez."""
    delay = 0.02
    for i in range(attempts):
        try:
            db.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as e:
            if not _is_busy(e) or i == attempts - 1:
                raise
            time.sleep(delay + random.uniform(0, delay))
            delay = min(delay * 2, 1.0)
    _clear_view_cache(db)
    try:
        yield
        _clear_view_cache(db)
        # Version de estado CAS: toda mutacion la avanza, tambien las
        # que no crean evento (verdict/reject/task/agent/ack...).
        try:
            db.execute("UPDATE run SET state_version=state_version+1"
                       " WHERE id=1")
        except sqlite3.Error:
            pass
        db.execute("COMMIT")
    except BaseException:
        # SystemExit/KeyboardInterrupt son el mecanismo de error de
        # las puertas: sin rollback la txn queda abierta y un COMMIT
        # posterior confirmaria la escritura parcial rechazada.
        with contextlib.suppress(sqlite3.Error):
            db.execute("ROLLBACK")
        raise


MIGRATION_COLUMNS = [
    ("events", "supersedes", "INTEGER"),
    ("run", "memory_path", "TEXT"),
    ("events", "status", "TEXT NOT NULL DEFAULT 'proposed'"),
    ("events", "reply_to", "INTEGER"),
    ("events", "namespace", "TEXT"),
    ("events", "rejected_by", "TEXT"),
    ("events", "reject_reason", "TEXT"),
    ("events", "meta", "TEXT NOT NULL DEFAULT '{}'"),
    ("events", "run_id", "TEXT"),
    ("events", "hash", "TEXT"), ("events", "prev_hash", "TEXT"),
    ("tasks", "namespace", "TEXT"),
    ("tasks", "lease_expires_at", "TEXT"),
    ("tasks", "input_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "output_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "cost_usd", "REAL NOT NULL DEFAULT 0"),
    ("tasks", "parent_id", "TEXT"),
    ("tasks", "meta", "TEXT NOT NULL DEFAULT '{}'"),
    ("tasks", "reopens", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "lease_token", "TEXT"),
    ("tasks", "run_id", "TEXT"),
    ("agents", "last_seen_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("run", "mode", "TEXT"), ("run", "level", "TEXT"),
    ("run", "outcome", "TEXT"), ("run", "outcome_reason", "TEXT"),
    ("run", "finished_at", "TEXT"),
    ("run", "errors_before", "INTEGER"), ("run", "errors_after", "INTEGER"),
    ("run", "run_id", "TEXT"),
    ("run", "cost_unknown_reason", "TEXT"),
    ("reservations", "task_id", "TEXT"),
    ("reservations", "expires_at", "TEXT"),
    ("usage", "run_id", "TEXT"),
    ("usage", "idempotency_key", "TEXT"),
    ("run", "state_version", "INTEGER NOT NULL DEFAULT 0"),
    ("run", "modes_visited", "TEXT NOT NULL DEFAULT '[]'"),
    ("run", "close_history", "TEXT NOT NULL DEFAULT '[]'"),
    ("run", "reconciled_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "backfill_from_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "token_hash", "TEXT"),
    ("tasks", "cost_unknown_reason", "TEXT"),
    ("events", "location_norm", "TEXT"),
    ("agent_topics", "since_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("agent_files", "since_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("run", "repo", "TEXT"), ("run", "acceptance", "TEXT"),
    ("agents", "heartbeat_at", "TEXT"),
    ("tasks", "detail", "TEXT DEFAULT ''"),
    ("tasks", "owner", "TEXT"),
    ("tasks", "depends_on", "TEXT NOT NULL DEFAULT '[]'"),
    ("tasks", "files", "TEXT NOT NULL DEFAULT '[]'"),
    ("tasks", "evidence", "TEXT DEFAULT ''"),
    ("tasks", "result", "TEXT DEFAULT ''"),
    ("tasks", "started_at", "TEXT"), ("tasks", "finished_at", "TEXT"),
    ("events", "detail", "TEXT DEFAULT ''"),
    ("events", "evidence", "TEXT DEFAULT ''"),
    ("events", "topics", "TEXT NOT NULL DEFAULT '[]'"),
    ("events", "files", "TEXT NOT NULL DEFAULT '[]'"),
    ("events", "task_id", "TEXT"),
    ("deliveries", "ack_at", "TEXT"),
    ("deliveries", "ack_impact", "TEXT DEFAULT ''"),
    ("usage", "provider", "TEXT"), ("usage", "model", "TEXT"),
    ("usage", "phase", "TEXT"),
    ("usage", "input_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "output_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "cost_usd", "REAL NOT NULL DEFAULT 0"),
    ("usage", "ts", "TEXT NOT NULL DEFAULT ''"),
    ("usage", "task_id", "TEXT"), ("usage", "agent", "TEXT"),
    ("agent_seen", "namespace", "TEXT NOT NULL DEFAULT ''"),
    ("agent_seen", "last_seen_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("verdicts", "final_severity", "TEXT"),
    ("verdicts", "evidence", "TEXT DEFAULT ''"),
    ("verdicts", "event_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("verdicts", "by_agent", "TEXT NOT NULL DEFAULT ''"),
    ("verdicts", "status", "TEXT NOT NULL DEFAULT 'uncertain'"),
    ("verdicts", "reason", "TEXT NOT NULL DEFAULT ''"),
    ("verdicts", "ts", "TEXT NOT NULL DEFAULT ''"),
    ("agent_topics", "topic", "TEXT NOT NULL DEFAULT ''"),
    ("agent_files", "pattern", "TEXT NOT NULL DEFAULT ''"),
    ("agent_seen", "agent", "TEXT NOT NULL DEFAULT ''"),
    # F0 aditivo (uv sigue 3, como token_hash): family nace muse
    # en filas viejas, assigned_at NULL = asignacion no registrada,
    # epoch 0 = coordinador inicial sin relevo declarado.
    ("agents", "family", "TEXT NOT NULL DEFAULT 'muse'"),
    ("tasks", "assigned_at", "TEXT"),
    ("run", "coordinator_epoch", "INTEGER NOT NULL DEFAULT 0"),
]
# Columnas minimas de una pizarra legada reconocible.
CORE_COLUMNS = {
    "run": {"id", "objective", "created_at"},
    "agents": {"name", "role", "topics", "files", "status", "created_at"},
    "tasks": {"id", "title", "status", "created_at"},
    "events": {"seq", "ts", "author", "type", "severity", "confidence",
               "summary"},
    "deliveries": {"id", "event_seq", "recipient", "created_at"},
    "reservations": {"pattern", "owner", "created_at"},
}
# Columnas anadidas despues de 791e8f0 (uv=2 sin ellas): una pizarra
# uv<=2 a la que solo le faltan estas es legado real migrable; si le
# falta una tabla o cualquier otra columna es esquema incompleto
# manipulado y se rechaza (338).
LEGACY_MIGRATABLE_COLUMNS = {
    ("run", "close_history"), ("run", "modes_visited"),
    ("run", "reconciled_seq"), ("run", "state_version"),
    ("events", "location_norm"), ("usage", "run_id"),
    ("agents", "backfill_from_seq"),
    ("agent_topics", "since_seq"), ("agent_files", "since_seq"),
    ("usage", "idempotency_key"), ("agents", "token_hash"),
    ("tasks", "cost_unknown_reason"),
    ("run", "cost_unknown_reason"),
    ("agents", "family"), ("tasks", "assigned_at"),
    ("run", "coordinator_epoch"),
}
SCHEMA_TABLES = {"run", "agents", "tasks", "events", "deliveries",
                 "reservations", "agent_topics", "agent_files", "agent_seen",
                 "usage", "verdicts", "dispatch_outbox",
                 "task_deps", "task_attempts",
                 "artifacts", "run_limites"}
# Tablas v4 (+outbox F0): una pizarra uv<=3 a la que solo le
# faltan estas (y sus indices) es legado migrable, no esquema
# manipulado.
V4_TABLES = {"task_deps", "task_attempts", "artifacts",
             "run_limites", "dispatch_outbox"}
# Limites contables (F1): lo unico imponible sin medidor de
# coste. Defecto seguro por nivel cuando el plan no fija
# topes; el plan puede estrecharlos (o fijarlos) en el mismo
# bloque `limites` Capy2, sin bloque duplicado. Bytes por
# agente = presupuesto de arranque ya existente (81920).
LIMITES_CAMPOS = ("max_agentes_intento", "max_concurrencia",
                  "max_rondas", "max_minutos_pared_agente",
                  "max_minutos_pared_run",
                  "max_bytes_arranque_agente",
                  "max_bytes_arranque_total")
LIMITES_DEFECTO = {
    "expres": {"max_agentes_intento": 12, "max_concurrencia": 4,
               "max_rondas": 3, "max_minutos_pared_agente": 90,
               "max_minutos_pared_run": 240,
               "max_bytes_arranque_agente": 81920,
               "max_bytes_arranque_total": 12 * 81920},
    "estandar": {"max_agentes_intento": 200,
                 "max_concurrencia": 32, "max_rondas": 8,
                 "max_minutos_pared_agente": 240,
                 "max_minutos_pared_run": 1440,
                 "max_bytes_arranque_agente": 81920,
                 "max_bytes_arranque_total": 200 * 81920},
    "profundo": {"max_agentes_intento": 600,
                 "max_concurrencia": 64, "max_rondas": 16,
                 "max_minutos_pared_agente": 480,
                 "max_minutos_pared_run": 4320,
                 "max_bytes_arranque_agente": 81920,
                 "max_bytes_arranque_total": 600 * 81920},
}
ATTEMPT_KINDS = {"claim", "follow-up", "review", "reclaim",
                 "recover", "reserva", "legado"}

def limites_defecto(level):
    return dict(LIMITES_DEFECTO.get(level or "estandar",
                                    LIMITES_DEFECTO["estandar"]))


def _limites_validar(valores, quien="limites"):
    """Dict parcial de topes contables -> dict validado. Solo
    enteros positivos de campos conocidos: un typo o un USD
    disfrazado no desactiva ni inventa un tope."""
    if valores is None:
        return {}
    if not isinstance(valores, dict):
        raise SystemExit(f"{quien} debe ser objeto JSON de topes")
    out = {}
    for k, v in valores.items():
        if k not in LIMITES_CAMPOS:
            raise SystemExit(
                f"{quien}: campo desconocido {k!r} (validos: "
                f"{list(LIMITES_CAMPOS)}; USD/tokens no son tope "
                "duro sin medidor)")
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
            raise SystemExit(
                f"{quien}.{k} debe ser entero positivo, no {v!r}")
        out[k] = v
    return out


def _limites_resolver(level, valores=None):
    cfg = limites_defecto(level)
    explicitos = _limites_validar(valores)
    cfg.update(explicitos)
    if "max_bytes_arranque_total" not in explicitos:
        cfg["max_bytes_arranque_total"] = (
            cfg["max_agentes_intento"]
            * cfg["max_bytes_arranque_agente"])
    if cfg["max_concurrencia"] > cfg["max_agentes_intento"]:
        if "max_concurrencia" in explicitos:
            raise SystemExit(
                "limites.max_concurrencia mayor que "
                "max_agentes_intento: nunca se alcanzaria")
        cfg["max_concurrencia"] = cfg["max_agentes_intento"]
    if cfg["max_bytes_arranque_total"] < \
            cfg["max_bytes_arranque_agente"]:
        raise SystemExit(
            "limites.max_bytes_arranque_total menor que "
            "max_bytes_arranque_agente: ningun agente cabria")
    return cfg


def _limites_row(db):
    if "run_limites" not in _tables(db):
        return None
    return db.execute(
        "SELECT * FROM run_limites WHERE id=1").fetchone()


def _limites_guardar(db, run, cfg, activo, origen):
    db.execute(
        "INSERT INTO run_limites(id,run_id,activo,origen,"
        + ",".join(LIMITES_CAMPOS)
        + ",ronda_actual,ampliaciones,created_at,updated_at)"
        " VALUES(1,?,?,?,"
        + ",".join("?" * len(LIMITES_CAMPOS))
        + ",1,'[]',?,?)"
        " ON CONFLICT(id) DO UPDATE SET run_id=excluded.run_id,"
        " activo=excluded.activo, origen=excluded.origen,"
        + ",".join(f"{c}=excluded.{c}" for c in LIMITES_CAMPOS)
        + ",ronda_actual=1,ampliaciones='[]',"
        " updated_at=excluded.updated_at",
        (run["run_id"] if run else None, 1 if activo else 0,
         origen, *[cfg[c] for c in LIMITES_CAMPOS],
         now(), now()))


def _limites_uso(db, run_id):
    row = db.execute(
        "SELECT COUNT(*) intentos,"
        " SUM(ended_at IS NULL AND (deadline_at IS NULL"
        "     OR deadline_at>=?)) vivos,"
        " COALESCE(SUM(bytes_arranque),0) bytes_total,"
        " SUM(bytes_arranque=0) sin_bytes,"
        " SUM(ended_at IS NULL AND deadline_at IS NOT NULL"
        "     AND deadline_at<?) vencidos"
        " FROM task_attempts WHERE run_id IS ?"
        .replace("run_id IS ?", "run_id=?" if run_id
                 else "run_id IS NULL"),
        (now(), now(), run_id) if run_id else (now(), now())
        ).fetchone()
    return {"intentos": row[0] or 0, "vivos": row[1] or 0,
            "bytes_arranque_total_declarado": row[2] or 0,
            "intentos_sin_bytes_declarados": row[3] or 0,
            "vencidos_sin_cerrar": row[4] or 0}


def _limites_dict(db, run):
    row = _limites_row(db)
    if row is None:
        return None
    cfg = {c: row[c] for c in LIMITES_CAMPOS}
    uso = _limites_uso(db, run["run_id"] if run else row["run_id"])
    deadline_run = None
    if run and run["created_at"]:
        try:
            base = datetime.fromisoformat(run["created_at"])
            deadline_run = (base + timedelta(
                minutes=cfg["max_minutos_pared_run"])
                ).isoformat(timespec="milliseconds")
        except (ValueError, TypeError):
            deadline_run = None
    try:
        ampliaciones = json.loads(row["ampliaciones"] or "[]")
    except ValueError:
        ampliaciones = []
    return {"activo": bool(row["activo"]), "origen": row["origen"],
            **cfg, "ronda_actual": row["ronda_actual"],
            "deadline_run": deadline_run, "uso": uso,
            "ampliaciones": ampliaciones}


def _attempt_vivo(db, task_id, agent):
    return db.execute(
        "SELECT * FROM task_attempts WHERE task_id=? AND agent=?"
        " AND ended_at IS NULL ORDER BY id DESC LIMIT 1",
        (task_id, agent)).fetchone()


def _attempt_cerrar(db, task_id, agent, outcome):
    """Cierra el intento vivo de (tarea,agente) si lo hay; el
    historial queda en task_attempts (reclaim ya no pisa owner
    sin rastro)."""
    if "task_attempts" not in _tables(db):
        return 0
    return db.execute(
        "UPDATE task_attempts SET ended_at=?,outcome=?"
        " WHERE task_id=? AND agent=? AND ended_at IS NULL",
        (now(), outcome, task_id, agent)).rowcount


def _reservar_intento(db, run, task_id, agent, bytes_arranque=0,
                      ronda=None, kind="claim", token_hash=None):
    """Reserva atomica de un agente-intento. DEBE correr dentro
    de write_txn (BEGIN IMMEDIATE): el conteo y el INSERT son
    la misma transaccion, asi N coordinadores en carrera no
    superan ningun tope (100 claims/tope 10 = 10 vivos).
    Sin fila de limites o con limites inactivos (legado
    migrado) registra el intento sin imponer topes nuevos a
    un run que nacio sin ellos. Devuelve la fila creada."""
    if kind not in ATTEMPT_KINDS:
        raise SystemExit(f"kind de intento invalido: {kind!r}")
    if isinstance(bytes_arranque, bool) or \
            not isinstance(bytes_arranque, int) or \
            bytes_arranque < 0:
        raise SystemExit("bytes de arranque entero >=0")
    if ronda is not None and (isinstance(ronda, bool)
                              or not isinstance(ronda, int)
                              or ronda < 1):
        raise SystemExit("ronda entera >=1")
    row = _limites_row(db)
    cfg = {c: row[c] for c in LIMITES_CAMPOS} if row else None
    activo = bool(row and row["activo"]
                  and row["run_id"] == run["run_id"])
    ronda_ef = ronda or (row["ronda_actual"] if row else 1)
    deadline = None
    if activo:
        # Barrido de vencidos: un intento pasado su deadline de
        # minutos pared deja de contar como vivo (parada
        # cooperativa verificable, no resucita).
        db.execute(
            "UPDATE task_attempts SET ended_at=deadline_at,"
            "outcome='vencido' WHERE run_id=? AND ended_at IS NULL"
            " AND deadline_at IS NOT NULL AND deadline_at<?",
            (run["run_id"], now()))
        uso = _limites_uso(db, run["run_id"])
        def _tope(campo, actual, limite):
            raise SystemExit(
                f"limites.{campo}={limite} alcanzado "
                f"(uso {actual}); parada cooperativa: ampliar "
                "solo con approval registrada "
                f"limites:{campo}:<nuevo> y limites-ampliar")
        if ronda_ef > cfg["max_rondas"]:
            _tope("max_rondas", ronda_ef, cfg["max_rondas"])
        if uso["intentos"] + 1 > cfg["max_agentes_intento"]:
            _tope("max_agentes_intento", uso["intentos"],
                  cfg["max_agentes_intento"])
        if uso["vivos"] + 1 > cfg["max_concurrencia"]:
            _tope("max_concurrencia", uso["vivos"],
                  cfg["max_concurrencia"])
        if bytes_arranque > cfg["max_bytes_arranque_agente"]:
            _tope("max_bytes_arranque_agente", bytes_arranque,
                  cfg["max_bytes_arranque_agente"])
        if uso["bytes_arranque_total_declarado"] + bytes_arranque \
                > cfg["max_bytes_arranque_total"]:
            _tope("max_bytes_arranque_total",
                  uso["bytes_arranque_total_declarado"],
                  cfg["max_bytes_arranque_total"])
        if run["created_at"]:
            try:
                base = datetime.fromisoformat(run["created_at"])
            except (ValueError, TypeError):
                base = None
            if base is not None and datetime.now(timezone.utc) > \
                    base + timedelta(
                        minutes=cfg["max_minutos_pared_run"]):
                _tope("max_minutos_pared_run", run["created_at"],
                      cfg["max_minutos_pared_run"])
        deadline = _plus_minutes(cfg["max_minutos_pared_agente"])
    cur = db.execute(
        "INSERT INTO task_attempts(run_id,task_id,agent,ronda,"
        "kind,bytes_arranque,token_hash,reserved_at,deadline_at)"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        (run["run_id"], task_id, agent, ronda_ef, kind,
         bytes_arranque, token_hash, now(), deadline))
    if row and ronda_ef > row["ronda_actual"]:
        db.execute("UPDATE run_limites SET ronda_actual=?,"
                   "updated_at=? WHERE id=1", (ronda_ef, now()))
    return db.execute("SELECT * FROM task_attempts WHERE id=?",
                      (cur.lastrowid,)).fetchone()


def _consumir_reserva(db, run, task_id, agent, token):
    """Token de reserva de un uso (pre-despacho): casa agente,
    tarea y run, no consumido ni vencido. El intento ya conto
    al reservar; claim solo lo activa (claimed_at)."""
    if not token:
        return None
    digest = hashlib.sha256(str(token).encode()).hexdigest()
    row = db.execute(
        "SELECT * FROM task_attempts WHERE token_hash=?",
        (digest,)).fetchone()
    if row is None:
        raise SystemExit("reserva-token desconocido")
    if row["claimed_at"] or row["ended_at"]:
        raise SystemExit(
            "reserva-token ya consumido o cerrado (un uso)")
    if row["agent"] != agent or row["run_id"] != run["run_id"] \
            or (row["task_id"] and row["task_id"] != task_id):
        raise SystemExit(
            "reserva-token no casa con agente/tarea/run de la "
            "reserva")
    if row["deadline_at"] and row["deadline_at"] < now():
        db.execute(
            "UPDATE task_attempts SET ended_at=deadline_at,"
            "outcome='vencido' WHERE id=?", (row["id"],))
        raise SystemExit(
            "reserva vencida por minutos pared; reserva otra")
    db.execute(
        "UPDATE task_attempts SET claimed_at=?,task_id=?"
        " WHERE id=?", (now(), task_id, row["id"]))
    return db.execute("SELECT * FROM task_attempts WHERE id=?",
                      (row["id"],)).fetchone()


def _deadline_intento_vencido(db, task_id, agent):
    att = _attempt_vivo(db, task_id, agent)
    return bool(att and att["deadline_at"]
                and att["deadline_at"] < now())


def jlist(s):
    """JSON legado seguro: invalido -> [], string -> [string] (no trocear
    en caracteres), lista -> solo strings no vacios."""
    if s is None or s == "":
        return []
    if isinstance(s, list):
        return [x for x in s if isinstance(x, str) and x.strip()]
    try:
        v = json.loads(s)
    except (ValueError, TypeError):
        return []
    if isinstance(v, str):
        return [v] if v.strip() else []
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str) and x.strip()]
    return []


def csv(s):
    return [x.strip() for x in (s or "").split(",") if x.strip()]


_INVISIBLE = {"\u3164", "\u115f", "\u1160", "\uffa0", "\u2800",
              "\u034f", "\u061c", "\u180e", "\u2060", "\ufeff"}
# Confundeables conocidos (cirilico/griego/armenio/cherokee/small-cap
# que se lee como latino): el esqueleto de identidad los pliega, asi
# un homogrifo no crea un agente visualmente identico ni permite
# autoverdict. Nombres en esos alfabetos siguen funcionando: el
# pliegue es consistente en registro y busqueda.
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "А": "a",
    "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o",
    "Р": "p", "С": "c", "Т": "t", "Х": "x", "І": "i", "Ј": "j",
    "Ѕ": "s", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "Α": "a",
    "Β": "b", "Ε": "e", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m",
    "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x", "Ζ": "z",
    # armenio que se lee como latino
    "օ": "o", "Օ": "o", "ո": "n", "Ո": "n", "ս": "u", "Ս": "u",
    "ց": "g", "ա": "a", "Ա": "a", "ե": "e", "Ե": "e", "հ": "h",
    "Հ": "h", "մ": "m", "Մ": "m", "տ": "t", "Տ": "t", "կ": "k",
    "Կ": "k", "վ": "v", "Վ": "v", "խ": "x", "Խ": "x", "ռ": "r",
    "Ռ": "r", "պ": "p", "Պ": "p", "գ": "q", "Գ": "q",
    # cherokee que se lee como latino (mayusculas y minusculas AB70+)
    "Ꭺ": "a", "Ꭰ": "d", "Ꭱ": "r", "Ꭲ": "t", "Ꭳ": "o", "Ꭴ": "u",
    "Ꭵ": "v", "Ꭼ": "e", "Ꭹ": "y", "Ꮋ": "h", "Ꮇ": "m", "Ꮐ": "g",
    "Ꮒ": "h", "Ꮓ": "z", "Ꮝ": "s", "Ꮢ": "r", "Ꮤ": "w", "Ꮮ": "l",
    "Ꮯ": "c", "Ꮲ": "p", "Ꮴ": "v", "Ꮼ": "u", "Ᏸ": "b", "Ᏼ": "b",
    "Ꮃ": "w", "Ꮑ": "n", "Ꮎ": "n", "Ꮜ": "s", "Ꮟ": "s", "Ꮡ": "s",
    # small caps y letras modificadoras
    "ᴀ": "a", "ᴃ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l",
    "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r",
    "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y",
    "ᴢ": "z", "ᵃ": "a", "ᵇ": "b", "ᶜ": "c", "ᵈ": "d", "ᵉ": "e",
    "ᶠ": "f", "ᵍ": "g", "ʰ": "h", "ⁱ": "i", "ʲ": "j", "ᵏ": "k",
    "ˡ": "l", "ᵐ": "m", "ⁿ": "n", "ᵒ": "o", "ᵖ": "p", "ʳ": "r",
    "ˢ": "s", "ᵗ": "t", "ᵘ": "u", "ᵛ": "v", "ʷ": "w", "ˣ": "x",
    "ʸ": "y", "ᶻ": "z", "ℓ": "l", "ı": "i",
}
# IPA/griego/cirilico residual (468): alfa latina ɑ se lee a, eta
# η y pe cirilica п se leen n, pi π idem; resto de lookalikes
# corrientes de esos alfabetos e IPA.
_CONFUSABLES.update({
    "ɑ": "a", "ɒ": "a", "ɐ": "a", "ə": "e", "ɛ": "e", "ɜ": "e",
    # 596: latinas con barra/gancho que se leen como la letra base
    "ƚ": "l", "ø": "o", "ħ": "h", "ŧ": "t", "đ": "d", "ƒ": "f", "ł": "l", "Ł": "l",
    "ŋ": "n", "ʃ": "s", "ƀ": "b", "Ɨ": "i", "Ø": "o", "Ħ": "h",
    "Ŧ": "t", "Đ": "d", "Ŋ": "n",
    "ɡ": "g", "ɥ": "y", "ɦ": "h", "ɨ": "i", "ɩ": "i", "ɫ": "l",
    "ɬ": "l", "ɭ": "l", "ɱ": "m", "ɳ": "n", "ɵ": "o", "ɶ": "o",
    "ɷ": "o", "ʂ": "s", "ʈ": "t", "ʉ": "u", "ʊ": "u", "ʋ": "v",
    "ʌ": "v", "ʍ": "w", "ʐ": "z", "ʒ": "z", "ƨ": "s", "ƹ": "z",
    "η": "n", "π": "n", "Π": "n", "β": "b", "γ": "y", "δ": "d",
    "ζ": "z", "θ": "o", "λ": "a", "μ": "u", "σ": "o", "φ": "o",
    "ψ": "y", "ω": "w", "Γ": "r", "Δ": "a", "Λ": "a", "Ξ": "e",
    "Σ": "e", "Φ": "o", "Ψ": "y", "Ω": "o",
    "п": "n", "П": "n", "г": "r", "Г": "r", "д": "d", "Д": "d",
    "з": "z", "З": "z", "и": "u", "И": "u", "й": "u", "Й": "u",
    "л": "n", "Л": "n", "ф": "o", "Ф": "o", "ц": "u", "Ц": "u",
    "ч": "4", "Ч": "4", "ш": "w", "Ш": "w", "щ": "w", "Щ": "w",
    "ъ": "b", "Ъ": "b", "ы": "b", "Ы": "b", "ь": "b", "Ь": "b",
    "э": "e", "Э": "e", "я": "r", "Я": "r",
    # 675: palochka e iota cirilica/latina, glifo de l/i
    "Ӏ": "l", "ӏ": "l", "Ꙇ": "l", "ꙇ": "l",
})
# Minusculas cherokee (U+AB70..) pliegan igual que sus mayusculas.
for _i in range(0x13A0, 0x13F5):
    _up = chr(_i)
    if _up in _CONFUSABLES:
        _CONFUSABLES[chr(0xAB70 + (_i - 0x13A0))] = _CONFUSABLES[_up]
# Tabla amplia (z09/z41): copto, lunate, cirilico residual, runico,
# wynn/thorn, italico antiguo, georgiano/glagolitico/tifinagh por
# valor fonetico, latinas ext y simbolos-letra. Lo que siga fuera
# de la tabla lo cierra el fail-closed de _alias_units (letra no
# ASCII desconocida = comodin anti-alias), no otra ronda manual.
_CONFUSABLES.update({
    # copto (mayusculas U+2C80 pares, minusculas U+2C81 impares)
    "ⲁ": "a", "ⲃ": "b", "ⲅ": "g", "ⲇ": "d", "ⲉ": "e", "ⲍ": "z",
    "ⲏ": "h", "ⲑ": "o", "ⲓ": "i", "ⲕ": "k", "ⲗ": "l", "ⲙ": "m",
    "ⲛ": "n", "ⲝ": "x", "ⲟ": "o", "ⲡ": "n", "ⲣ": "p", "ⲥ": "c",
    "ⲧ": "t", "ⲩ": "u", "ⲫ": "o", "ⲭ": "x", "ⲯ": "y", "ⲱ": "w",
    "Ⲁ": "a", "Ⲃ": "b", "Ⲅ": "g", "Ⲇ": "d", "Ⲉ": "e", "Ⲍ": "z",
    "Ⲏ": "h", "Ⲑ": "o", "Ⲓ": "i", "Ⲕ": "k", "Ⲗ": "l", "Ⲙ": "m",
    "Ⲛ": "n", "Ⲝ": "x", "Ⲟ": "o", "Ⲡ": "n", "Ⲣ": "p", "Ⲥ": "c",
    "Ⲧ": "t", "Ⲩ": "u", "Ⲫ": "o", "Ⲭ": "x", "Ⲯ": "y", "Ⲱ": "w",
    "ϣ": "w", "ϥ": "f", "ϧ": "h", "ϩ": "h", "ϫ": "j", "ϭ": "c",
    "ϯ": "t", "Ϣ": "w", "Ϥ": "f", "Ϧ": "h", "Ϩ": "h", "Ϫ": "j",
    "Ϭ": "c", "Ϯ": "t",
    # griego lunate/yot y sigma final (se lee c)
    "ϲ": "c", "Ϲ": "c", "ς": "c", "ϳ": "j", "ϸ": "c", "Ϸ": "c",
    "ϴ": "o", "ϵ": "e", "϶": "e", "ϰ": "k", "ϱ": "p",
    # cirilico residual
    "ү": "y", "Ү": "y", "ѵ": "v", "Ѵ": "v", "ѹ": "y", "Ѹ": "y",
    "ө": "o", "Ө": "o", "ә": "e", "Ә": "e", "ҽ": "c", "Ҽ": "c",
    "ꙁ": "z", "Ꙁ": "z", "ѕ": "s", "ҍ": "b", "Ҍ": "b", "ҏ": "p",
    "Ҏ": "p", "ҭ": "t", "Ҭ": "t", "ҩ": "o", "Ҩ": "o", "ҵ": "u",
    "Ҵ": "u", "һ": "h", "Һ": "h", "ҿ": "c", "Ҿ": "c", "ӏ": "l",
    "Ӏ": "l", "ӑ": "a", "Ӑ": "a", "ӗ": "e", "Ӗ": "e", "ӝ": "e",
    "Ӝ": "e", "ӟ": "z", "Ӟ": "z", "ӡ": "z", "Ӡ": "z", "ӣ": "u",
    "Ӣ": "u", "ӥ": "u", "Ӥ": "u", "ӧ": "o", "Ӧ": "o", "ӫ": "e",
    "Ӫ": "e", "ӭ": "e", "Ӭ": "e", "ӯ": "y", "Ӯ": "y", "ӱ": "y",
    "Ӱ": "y", "ӳ": "y", "Ӳ": "y", "ӵ": "u", "Ӵ": "u", "ӹ": "b",
    "Ӹ": "b", "ӻ": "x", "Ӻ": "x", "ӽ": "x", "Ӽ": "x", "ӿ": "x",
    "Ӿ": "x",
    # runico (valor fonetico: ᛚᛁᛞᛖᚱ = lider)
    "ᚠ": "f", "ᚢ": "u", "ᚦ": "o", "ᚨ": "a", "ᚱ": "r", "ᚲ": "k",
    "ᚷ": "g", "ᚹ": "w", "ᚺ": "h", "ᚾ": "n", "ᛁ": "i", "ᛃ": "j",
    "ᛇ": "i", "ᛈ": "p", "ᛉ": "z", "ᛋ": "s", "ᛏ": "t", "ᛒ": "b",
    "ᛖ": "e", "ᛗ": "m", "ᛚ": "l", "ᛜ": "n", "ᛞ": "d", "ᛟ": "o",
    "ᚥ": "e", "ᚫ": "a", "ᚬ": "o", "ᚭ": "a", "ᚮ": "o", "ᚯ": "o",
    "ᚰ": "o", "ᚴ": "k", "ᚵ": "g", "ᚶ": "g", "ᚸ": "g", "ᚻ": "h",
    "ᚼ": "h", "ᚽ": "h", "ᚿ": "n", "ᛀ": "n", "ᛂ": "e", "ᛄ": "j",
    "ᛅ": "a", "ᛆ": "a", "ᛊ": "s", "ᛌ": "s",
    "ᛍ": "c", "ᛎ": "z", "ᛐ": "t", "ᛑ": "d", "ᛓ": "b", "ᛔ": "p",
    "ᛕ": "p", "ᛘ": "m", "ᛙ": "m", "ᛛ": "l", "ᛝ": "n", "ᛡ": "i",
    "ᛢ": "k", "ᛣ": "k", "ᛤ": "k", "ᛥ": "s", "ᛦ": "r", "ᛧ": "x",
    "ᛨ": "x", "ᛩ": "q", "ᛪ": "x",
    # wynn/thorn/eth y latinas ext con barra/gancho
    "Ƿ": "p", "ƿ": "p", "þ": "p", "Þ": "p", "ð": "d", "Ð": "d",
    "ꞁ": "l", "Ꞁ": "l", "ꝁ": "k", "Ꝁ": "k", "ꝏ": "o", "Ꝏ": "o",
    "ꝋ": "o", "Ꝋ": "o", "ꝍ": "o", "Ꝍ": "o", "℮": "e",
    # italico antiguo
    "𐌀": "a", "𐌁": "b", "𐌂": "c", "𐌃": "d", "𐌄": "e", "𐌅": "v",
    "𐌆": "z", "𐌇": "h", "𐌈": "o", "𐌉": "i", "𐌊": "k", "𐌋": "l",
    "𐌌": "m", "𐌍": "n", "𐌎": "o", "𐌏": "p", "𐌐": "q", "𐌓": "r",
    "𐌔": "s", "𐌕": "t", "𐌖": "u", "𐌗": "x", "𐌘": "p", "𐌙": "k",
    "𐌚": "f",
    # georgiano (fonetico)
    "ა": "a", "ბ": "b", "გ": "g", "დ": "d", "ე": "e", "ვ": "v",
    "ზ": "z", "თ": "t", "ი": "i", "კ": "k", "ლ": "l", "მ": "m",
    "ნ": "n", "ო": "o", "პ": "p", "ჟ": "j", "რ": "r", "ს": "s",
    "ტ": "t", "უ": "u", "ფ": "p", "ქ": "k", "ღ": "g", "ყ": "q",
    "შ": "w", "ჩ": "c", "ც": "c", "ძ": "z", "წ": "c", "ჭ": "c",
    "ხ": "x", "ჯ": "j", "ჰ": "h",
    # glagolitico (fonetico)
    "ⰰ": "a", "ⰱ": "b", "ⰲ": "v", "ⰳ": "g", "ⰴ": "d", "ⰵ": "e",
    "ⰶ": "j", "ⰷ": "z", "ⰸ": "z", "ⰹ": "i", "ⰺ": "i", "ⰻ": "i",
    "ⰼ": "j", "ⰽ": "k", "ⰾ": "l", "ⰿ": "m", "ⱀ": "n", "ⱁ": "o",
    "ⱂ": "p", "ⱃ": "r", "ⱄ": "s", "ⱅ": "t", "ⱆ": "u", "ⱇ": "f",
    "ⱈ": "x", "ⱉ": "o", "ⱊ": "w", "ⱋ": "c", "ⱌ": "c", "ⱍ": "w",
    "ⱎ": "w", "ⱏ": "b", "ⱐ": "b", "ⱑ": "e", "ⱒ": "a", "ⱓ": "y",
    "ⱔ": "a",
    # tifinagh (fonetico)
    "ⴰ": "a", "ⴱ": "b", "ⴳ": "g", "ⴷ": "d", "ⴹ": "d", "ⴻ": "e",
    "ⴼ": "f", "ⴽ": "k", "ⵀ": "h", "ⵃ": "h", "ⵄ": "a", "ⵅ": "x",
    "ⵇ": "q", "ⵉ": "i", "ⵊ": "j", "ⵍ": "l", "ⵎ": "m", "ⵏ": "n",
    "ⵓ": "u", "ⵔ": "r", "ⵕ": "r", "ⵖ": "g", "ⵙ": "s", "ⵚ": "s",
    "ⵛ": "w", "ⵜ": "t", "ⵟ": "t", "ⵡ": "w", "ⵢ": "y", "ⵣ": "z",
    "ⵥ": "z",
})
# Simbolos-letra sin descomposicion NFKD: regional, squared y
# negative squared (A-Z), braille a-z. Sin esto alias_units los
# descartaba como separadores (🅰na = na, no ana).
for _i in range(26):
    _letter = chr(ord("a") + _i)
    _CONFUSABLES[chr(0x1F1E6 + _i)] = _letter
    _CONFUSABLES[chr(0x1F130 + _i)] = _letter
    _CONFUSABLES[chr(0x1F170 + _i)] = _letter
    _CONFUSABLES[chr(0x1F150 + _i)] = _letter
for _ch, _letter in zip(
        "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵",
        "abcdefghijklmnopqrstuvwxyz"):
    _CONFUSABLES[_ch] = _letter


# Default-ignorable sin glifo que no son Cf: Mn invisibles
# (U+17B4/17B5, U+180B-180F) y no-caracteres/PUA (Cn/Co: un
# literal PUA no debe colisionar con el centinela de la ñ ni
# crear identidad visualmente vacia).
_DEFAULT_IGNORABLE = {0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D,
                      0x180F, 0x034F, 0x061C, 0x115F, 0x1160,
                      0x2060, 0x3164, 0xFEFF, 0xFFA0}


def _is_invisible_char(c):
    o = ord(c)
    return (c in _INVISIBLE or o in _DEFAULT_IGNORABLE
            or unicodedata.category(c) in ("Cf", "Cn", "Co")
            or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF
            or 0xE0000 <= o <= 0xE0FFF
            or 0xFDD0 <= o <= 0xFDEF
            or (o & 0xFFFE) == 0xFFFE)


@functools.lru_cache(maxsize=8192)
def _char_invisible(c):
    return _is_invisible_char(c)


@functools.lru_cache(maxsize=8192)
def _char_category(c):
    return unicodedata.category(c)


def _strip_format(s):
    """Quita invisibles: Cf (ZWSP/ZWNJ/ZWJ, FEFF, soft-hyphen, bidi,
    tags), selectores de variacion (incl. suplementarios E0100-E01EF),
    CGJ, default-ignorables Mn, Cn/Co y blancos sin glifo. Los Zs
    raros (NBSP, figure/narrow space) y Zl/Zp pasan a espacio.
    681: ASCII no tiene invisibles ni Zs raros: identidad sin
    escanear caracter a caracter (las puertas lo llaman en bucle)."""
    s = str(s or "")
    if s.isascii():
        return s
    out = []
    for c in s:
        if _char_invisible(c):
            continue
        if _char_category(c) in ("Zs", "Zl", "Zp"):
            out.append(" ")
        else:
            out.append(c)
    return "".join(out)


_ASCII_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_CTRL_NL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _has_controls(s, allow_newline=False):
    """Cc/Cf/Zl/Zp/default-ignorable en un campo de una linea:
    ESC/ANSI, saltos y bidi no entran en nombre/rol/summary."""
    s = str(s or "")
    if s.isascii():
        # Cc ASCII = <0x20 y 0x7f; sin Cf/Zl/Zp/default-ignorable.
        bad = _ASCII_CTRL_NL if allow_newline else _ASCII_CTRL
        return bad.search(s) is not None
    for c in s:
        if allow_newline and c in "\n\t":
            continue
        if c in "\u200b\u200c\u200d":
            continue  # ZWSP/ZWNJ/ZWJ: la identidad los pliega y
            # colisiona con error claro; bidi/tags si se rechazan
        if _char_category(c) in ("Cc", "Cf", "Zl", "Zp") \
                or ord(c) in _DEFAULT_IGNORABLE:
            return True
    return False


def _render_text(s):
    """Render de una linea seguro para snapshot/context (tambien
    pizarras legadas envenenadas): Cc/Cf/Zl/Zp/ANSI/bidi y
    default-ignorables se sustituyen por U+FFFD visible; un salto
    de linea no puede fabricar una seccion/evento falso."""
    s = str(s if s is not None else "")
    if s.isascii() and not _ASCII_CTRL.search(s):
        return s
    out = []
    for c in s:
        if c in "\n\r":
            out.append(" ⏎ ")
        elif c == "\t":
            out.append(" ")
        elif c in "\u200c\u200d":
            out.append(c)
        elif _char_category(c) in ("Cc", "Cf", "Zl", "Zp") \
                or _char_invisible(c):
            out.append("�")
        else:
            out.append(c)
    return "".join(out)


def _fold_accents(t, keep_enye=False):
    """NFKD sin diacriticos combinantes, con casefold DESPUES de
    NFKD (z41 F1: 𝐀/ℂ/ᴬ descomponen a mayuscula ASCII que un
    casefold previo no veia) y NFC antes (z09: n+U+0303 es la
    misma ñ que la precompuesta, no una n). En identidad la ñ se
    conserva como letra propia (nino != niño, josé == jose); en
    palabras/modos pliega (campaña == campana). El centinela PUA
    es seguro porque _strip_format ya quito todo Co de la entrada
    en los caminos de identidad/esqueleto; aqui ademas se quita
    cualquier PUA literal antes de proteger la ñ."""
    t = str(t or "")
    if t.isascii():
        return t.casefold()
    t = unicodedata.normalize("NFC", t)
    t = "".join(c for c in t
                if _char_category(c) not in ("Cn", "Co"))
    if keep_enye:
        t = t.replace("ñ", "\ue001").replace("Ñ", "\ue002")
    for _ in range(2):
        t = unicodedata.normalize("NFKD", t)
        t = "".join(c for c in t if not unicodedata.combining(c)
                    and _char_category(c) not in ("Mn", "Me"))
        t = t.casefold()
        if t.isascii():
            break
    if keep_enye:
        t = t.replace("\ue001", "ñ").replace("\ue002", "ñ")
    return t


def _skeleton(s, keep_enye=False):
    """Esqueleto confundeable compartido por identidad, roles y
    evidencia: invisibles fuera, confundeables a latino (antes y
    despues de NFKD/casefold, que pueden introducir glifos
    nuevos), acentos plegados, espacios colapsados."""
    t = _strip_format(s)
    if t.isascii():
        return " ".join(t.casefold().split())
    t = "".join(_CONFUSABLES.get(c, c) for c in t)
    t = _fold_accents(t, keep_enye=keep_enye)
    t2 = "".join(_CONFUSABLES.get(c, c) for c in t)
    if t2 != t:
        t = _fold_accents(t2, keep_enye=keep_enye)
    return " ".join(t.split())


def _norm_word(s):
    return _skeleton(s)


# Identidad exacta vs esqueleto anti-alias (595/596/605/622):
# norm_agent RESUELVE identidad (registro/inbox/ack/agent-status/
# publish): solo pliega case, acentos e invisibles. Numerados
# (a01/a03, z01/z03, w01/w03 legado), lina/lena, separadores y
# leet son agentes DISTINTOS que coexisten; registrar un raw
# distinto que colisiona en norm_agent es error claro, nunca
# sobrescribe en silencio. La ñ es letra propia (niño != nino).
# El esqueleto confundeable (_alias_same) se usa SOLO en
# comprobaciones anti-alias fail-closed: independencia
# verdict/retest/PoC/answer, autoria de cadena, rol lider
# (Iider/ƚider no es lider) y supersede de autor. Ahi un alias
# registrado distinto sigue sin contar como otro agente.
@functools.lru_cache(maxsize=8192)
def _norm_agent_cached(name):
    t = _strip_format(name)
    t = _fold_accents(t, keep_enye=True)
    return " ".join(t.split())


def norm_agent(name):
    """Identidad exacta normalizada: invisibles fuera, acentos
    plegados (ñ conservada), casefold, espacios colapsados.
    'ÁNA', 'ana' y 'ana<ZW>' resuelven al mismo agente; 'ana.',
    'a-na', '4na', 'аna' (cirilica) y 'z03' son otros agentes.
    Cacheada (513): next-actions/stuck la llamaban x2 por evento."""
    name = str(name or "")
    return _norm_agent_cached(name) if len(name) <= 512 else \
        " ".join(_fold_accents(_strip_format(name),
                               keep_enye=True).split())


# Pre-mapeo anti-alias: glifos que el esqueleto general lee de
# otra forma (ʌ->v) pero como nombre se leen a/l, y glifos que
# valen DOS letras (610/F5): ligaduras latinas Ꜳ/Ꜵ/Ꜷ/Ꜹ/Ꜽ (y
# Ꜻ con barra), digrafos IPA ʣ/ʤ/ʦ/ʧ/ʨ, ŉ (NFKD lo parte en
# ʼ+n y el comodín alargaba el esqueleto), squared de dos o mas
# letras (🆎=ab...) y cirilicos cuya descomposicion cambia la
# letra (ѓ->г=r en esqueleto, ю/я no expanden): lectura fonetica
# antes de NFKD. Sin esto un solo glifo sustituia dos letras y
# el alias ganaba independencia (Ꜳna verificaba a aana).
_ALIAS_PRE = {"ᶏ": "a", "ʌ": "a", "ꮁ": "l", "Ꮁ": "l", "æ": "ae",
              "Æ": "ae", "œ": "oe", "Œ": "oe",
              "Ꜳ": "aa", "ꜳ": "aa", "Ꜵ": "ao", "ꜵ": "ao",
              "Ꜷ": "au", "ꜷ": "au", "Ꜹ": "av", "ꜹ": "av",
              "Ꜻ": "av", "ꜻ": "av", "Ꜽ": "ay", "ꜽ": "ay",
              "ʣ": "dz", "ʤ": "dʒ", "ʦ": "ts", "ʧ": "tʃ",
              "ʨ": "tɕ", "ŉ": "n",
              "🆎": "ab", "🆑": "cl", "🆒": "cool", "🆓": "free",
              "🆔": "id", "🆕": "new", "🆖": "ng", "🆗": "ok",
              "🆘": "sos", "🆙": "up", "🆚": "vs",
              "ѓ": "g", "Ѓ": "g", "ќ": "k", "Ќ": "k",
              "ґ": "g", "Ґ": "g", "ю": "yu", "Ю": "yu",
              "я": "ya", "Я": "ya"}
# 738: el resto de glifos multiletra sin descomposicion NFKD.
# Sin expansion un solo glifo sustituia 2-3 letras y el alias
# ganaba independencia (ѯenia verificaba a ksenia). Lectura
# fonetica/ortografica de cada ligadura/digrafo/iotificada;
# lo que siga fuera de tabla lo cierra el comodin variable de
# _alias_same (un glifo desconocido puede valer varias letras).
_ALIAS_PRE.update({
    # cirilico: iotificadas, ksi/psi, ligaduras en-ghe/te-tse/a-ie
    "\u0465": "ye", "\u0464": "ye", "\u0469": "ya",
    "\u0468": "ya", "\u046d": "yu", "\u046c": "yu",
    "\u046f": "ks", "\u046e": "ks", "\u0471": "ps",
    "\u0470": "ps", "\u04a5": "ng", "\u04a4": "ng",
    "\u04b5": "ts", "\u04b4": "ts", "\u04d5": "ae",
    "\u04d4": "ae", "\ua653": "ye", "\ua652": "ye",
    "\ua657": "ya", "\ua656": "ya", "\ua65d": "ya",
    "\ua65c": "ya", "\ua65f": "yn", "\ua65e": "yn",
    # komi: ligaduras con ve (dwe/dzwe/zhwe/cche/dzze/twe/...)
    "\ua681": "dv", "\ua680": "dv", "\ua683": "dzv",
    "\ua682": "dzv", "\ua685": "zhv", "\ua684": "zhv",
    "\ua687": "ch", "\ua686": "ch", "\ua689": "dz",
    "\ua688": "dz", "\ua68d": "tv", "\ua68c": "tv",
    "\ua68f": "tsv", "\ua68e": "tsv", "\ua691": "ts",
    "\ua690": "ts", "\ua693": "ch", "\ua692": "ch",
    "\ua695": "hv", "\ua694": "hv", "\ua697": "shv",
    "\ua696": "shv",
    # latino: vy, digrafos IPA restantes, iotified e, dz/ts
    "\ua761": "vy", "\ua760": "vy", "\u02a5": "d\u0291",
    "\u02a9": "f\u014b", "\u02aa": "ls", "\u02ab": "lz",
    "\u0238": "db", "\u0239": "qp", "\uab61": "ye",
    "\uab66": "dz", "\uab67": "ts", "\uab50": "ui",
    "\uab63": "uo", "\uab62": "oe", "\uab40": "oe",
    "\uab48": "rr", "\uab4a": "rr",
    # griego kai (kappa+alpha+iota) y armenio/hebreo ligaduras
    "\u03d7": "kai", "\u03cf": "kai", "\u0587": "ev",
    "\u05f0": "vv", "\u05f1": "vy", "\u05f2": "yy",
    # squared/negative-squared multiletra sin NFKD
    "\U0001f14a": "hv", "\U0001f14b": "mv",
    "\U0001f14c": "sd", "\U0001f14d": "ss",
    "\U0001f14e": "ppv", "\U0001f14f": "wc",
    "\U0001f16c": "cc", "\U0001f18b": "ic",
    "\U0001f18c": "pa", "\U0001f18d": "sa",
    "\U0001f18f": "wc", "\U0001f1a6": "hc",
    "\U0001f1a7": "hdr", "\U0001f1a8": "hires",
    "\U0001f1a9": "lossless", "\U0001f1aa": "shv",
    "\U0001f1ab": "uhd", "\U0001f1ac": "vod",
})
# 738: letras combinantes (Mn/Me con LETTER en el nombre
# Unicode). _fold_accents descarta Mn/Me como diacriticos, asi
# que una letra combinante inicial desaparecia del esqueleto
# (U+0363+na registraba y verificaba a ana). Se expanden a su
# letra antes del esqueleto; la combinante desconocida pasa a
# comodin en _alias_units, nunca se descarta.
_ALIAS_COMBINING = {
    "\u0363": "a", "\u0364": "e", "\u0365": "i",
    "\u0366": "o", "\u0367": "u", "\u0368": "c",
    "\u0369": "d", "\u036a": "h", "\u036b": "m",
    "\u036c": "r", "\u036d": "t", "\u036e": "v",
    "\u036f": "x", "\u1abf": "w", "\u1ac0": "w",
    "\u1acc": "g", "\u1acd": "r", "\u1ace": "t",
    "\u1dca": "r", "\u1dd3": "a", "\u1dd4": "ae",
    "\u1dd5": "ao", "\u1dd6": "av", "\u1dd7": "c",
    "\u1dd8": "d", "\u1dd9": "d", "\u1dda": "g",
    "\u1ddb": "g", "\u1ddc": "k", "\u1ddd": "l",
    "\u1dde": "l", "\u1ddf": "m", "\u1de0": "n",
    "\u1de1": "n", "\u1de2": "r", "\u1de3": "r",
    "\u1de4": "s", "\u1de5": "s", "\u1de6": "z",
    "\u1de7": "a", "\u1de8": "b", "\u1de9": "b",
    "\u1dea": "e", "\u1deb": "f", "\u1dec": "l",
    "\u1ded": "o", "\u1dee": "p", "\u1def": "sh",
    "\u1df0": "u", "\u1df1": "w", "\u1df2": "a",
    "\u1df3": "o", "\u1df4": "u",
    # cirilicas combinantes por lectura fonetica
    "\u2de0": "b", "\u2de1": "v", "\u2de2": "g",
    "\u2de3": "d", "\u2de4": "zh", "\u2de5": "z",
    "\u2de6": "k", "\u2de7": "l", "\u2de8": "m",
    "\u2de9": "n", "\u2dea": "o", "\u2deb": "p",
    "\u2dec": "r", "\u2ded": "s", "\u2dee": "t",
    "\u2def": "h", "\u2df0": "ts", "\u2df1": "ch",
    "\u2df2": "sh", "\u2df3": "shch", "\u2df4": "f",
    "\u2df5": "st", "\u2df6": "a", "\u2df7": "e",
    "\u2df8": "g", "\u2df9": "u", "\u2dfa": "e",
    "\u2dfb": "yu", "\u2dfc": "ya", "\u2dfd": "a",
    "\u2dfe": "u", "\u2dff": "yu", "\ua674": "e",
    "\ua675": "i", "\ua676": "i", "\ua677": "u",
    "\ua678": "", "\ua679": "y", "\ua67a": "",
    "\ua67b": "o", "\ua69e": "f", "\ua69f": "ye",
    "\U0001e08f": "i",
}
_ALIAS_WILDCARD = frozenset("abcdefghijklmnopqrstuvwxyz\u00f1")
# Leet ambiguo por clases: 3 puede ser e o i (l3der y lid3r son
# lider), 1 es i/l, 6 es b/g, 9 es g/q. La i/l literal tambien
# es una clase (Iider = lider); la e literal no se pliega con
# i/l (lina != lena, beto != bito).
_ALIAS_LEET = {"0": "o", "1": "il", "2": "z", "3": "ei", "4": "a",
               "5": "s", "6": "bg", "7": "t", "8": "b", "9": "gq"}
# Simbolos que se leen como letra (493): moneda/copyright no se
# descartan (€va=eva, £ider=lider, ©lara=clara); el resto de
# simbolos no-ASCII (categoria S*) es comodin fail-closed en
# _alias_units, como las letras fuera de tabla.
_ALIAS_SYMBOLS = {"@": "a", "$": "s", "|": "il", "!": "il", "+": "t",
                  "€": "e", "£": "l", "¢": "c", "¥": "y",
                  "©": "c", "®": "r", "§": "s", "₿": "b",
                  "₽": "p", "₹": "r", "₩": "w", "₺": "t",
                  "₸": "t", "¶": "p", "†": "t"}


def _alias_units(name):
    """(chars, tokens) del esqueleto confundeable: cada token es
    el conjunto de letras que ese glifo puede ser.
    Confundeables (cirilico, griego, armenio, cherokee,
    small-cap, ƚ/ø/ħ/ŧ...), separadores/puntuacion/emoji fuera,
    leet entre letras o inicial (4na, 20e, 9abi, 6eto). Digitos
    finales: una numeracion de >=2 digitos es identidad tambien
    en esqueleto (a01 != a03); un solo digito final es ambiguo
    con su leet (bet0 = beto, an4 = ana) pero ana1 != ana. Los
    digrafos rn/vv/cl no se fusionan aqui: son ambiguos
    (rn=m o r+n, cl=d o c+l en alicla) y los resuelve el DP de
    _alias_same."""
    # 738: pre-expansion antes del esqueleto (que descarta
    # Mn/Me): glifos multiletra a su lectura y letras
    # combinantes a su letra; combinante-letra desconocida a
    # comodin (¤, simbolo sin lectura) en vez de desaparecer.
    partes = []
    for c in str(name or ""):
        if c in _ALIAS_PRE:
            partes.append(_ALIAS_PRE[c])
        elif c in _ALIAS_COMBINING:
            partes.append(_ALIAS_COMBINING[c])
        elif unicodedata.category(c) in ("Mn", "Me") \
                and "LETTER" in unicodedata.name(c, ""):
            partes.append("\u00a4")
        else:
            partes.append(c)
    raw = "".join(partes)
    t = _skeleton(raw, keep_enye=True)
    chars = []
    for c in t:
        if 0x1F3FB <= ord(c) <= 0x1F3FF:
            continue  # modificador de tono emoji: no es letra
            # (a🏽na = ana, F5); sin esto era comodin y alargaba.
        if c.isdigit() and not c.isascii():
            d = unicodedata.digit(c, None)
            c = str(d) if d is not None else c
        if c.isalnum() or c in _ALIAS_SYMBOLS or (
                not c.isascii()
                and unicodedata.category(c)[0] in "SP"):
            # Puntuacion no-ASCII (610): ¡/¿/«/·... no se descarta
            # como separador; sustituyendo una letra acortaba el
            # esqueleto (¡ider lideraba, an¡ verificaba a ana).
            # Comodin fail-closed abajo, como los simbolos S*.
            # La puntuacion ASCII (.-_) sigue siendo separador.
            chars.append(c)
    trailing = 0
    while trailing < len(chars) and chars[-1 - trailing].isdigit():
        trailing += 1
    tokens = []
    for idx, c in enumerate(chars):
        if c.isdigit():
            if idx >= len(chars) - trailing and trailing >= 2:
                tokens.append(frozenset(c))
            elif idx >= len(chars) - trailing:
                tokens.append(frozenset(c + _ALIAS_LEET.get(c, "")))
            else:
                tokens.append(frozenset(_ALIAS_LEET.get(c, c)))
        elif c in _ALIAS_SYMBOLS:
            tokens.append(frozenset(_ALIAS_SYMBOLS[c]))
        elif not c.isascii() \
                and unicodedata.category(c)[0] in "SP":
            # Simbolo/puntuacion no-ASCII sin lectura conocida
            # (¤, ™, ⌘, ¡, ¿, «...): comodin, no separador:
            # sustituir una letra por el glifo no acorta el
            # esqueleto ni da independencia (493/610).
            tokens.append(_ALIAS_WILDCARD)
        elif c in "il":
            tokens.append(frozenset("il"))
        elif not c.isascii() and c != "ñ" \
                and unicodedata.category(c).startswith("L"):
            # Fail-closed (z41 F2 + 738): letra de un script
            # fuera de la tabla = comodin anti-alias, y en el
            # DP puede valer 1-4 letras (digrafo/ligadura/
            # silaba sin expandir: no se afirma su lectura, se
            # niega la independencia si puede alinearse; el
            # rol lider tampoco casa). Coste declarado: un
            # nombre en CJK/otro script no verifica a un autor
            # latino alineable; registrarse y actuar si puede,
            # y la excepcion independence (500) lo exime.
            tokens.append(_ALIAS_WILDCARD)
        else:
            tokens.append(frozenset(c))
    return chars, tokens


# Digrafos que se leen como una letra (675: cl=d, como rn=m y
# vv=w; F5: uu=w, la w historica es doble u), ambiguos con su
# lectura letra a letra.
_ALIAS_DIGRAPHS = {("r", "n"): "m", ("v", "v"): "w",
                   ("c", "l"): "d", ("u", "u"): "w",
                   ("i", "j"): "y", ("i", "i"): "u"}


def _alias_same(a, b):
    """Mismo esqueleto confundeable (anti-alias, fail-closed):
    alineacion DP donde cada lado puede consumir un digrafo
    rn/vv/cl/uu como una letra o letra a letra (clara=dara y
    alicla=alicia a la vez), y un comodin (glifo sin lectura
    conocida, 738) puede valer 1-4 letras del otro lado: un
    digrafo/ligadura/silaba sin expandir no acorta el
    esqueleto ni gana independencia."""
    # Pre-cota por longitud cruda: la expansion maxima de un
    # glifo es ~8 letras (squared lossless); ratio mayor no
    # puede alinearse y evita esqueletizar un nombre legado de
    # 100k contra 'lider'.
    la, lb = len(str(a or "")), len(str(b or ""))
    if la > 8 * lb + 8 or lb > 8 * la + 8:
        return False
    ca, ta = _alias_units(a)
    cb, tb = _alias_units(b)
    if not ta or not tb:
        return False
    # Cotas anti-DoS (z09 F2): el registro capa nombre/rol a 64,
    # pero una pizarra legada envenenada no debe colgar publish/
    # verdict. Cada token consume como mucho 4 del otro lado.
    if len(ta) > 4 * len(tb) or len(tb) > 4 * len(ta):
        return False
    if ta == tb:
        return True
    if max(len(ta), len(tb)) > 256:
        # Legado gigante: sin DP cuadratico; solo igualdad de
        # tokens (el registro nuevo ya no crea estos nombres).
        return False

    def digraph(chars, i):
        if i + 1 < len(chars):
            letter = _ALIAS_DIGRAPHS.get((chars[i], chars[i + 1]))
            if letter:
                return frozenset(letter)
        return None

    # DP completa (nombres <=64 al registrar; legado <=256):
    # transiciones 1-1, digrafo 2-1/1-2/2-2 y comodin 1-k/k-1
    # con k<=4 (solo sobre tokens con letra: un comodin no se
    # lee como numeracion).
    dp = [[False] * (len(tb) + 1) for _ in range(len(ta) + 1)]
    dp[0][0] = True
    for i in range(len(ta) + 1):
        da = digraph(ca, i)
        for j in range(len(tb) + 1):
            if not dp[i][j]:
                continue
            db = digraph(cb, j)
            if i < len(ta) and j < len(tb) and ta[i] & tb[j]:
                dp[i + 1][j + 1] = True
            if da and j < len(tb) and da & tb[j]:
                dp[i + 2][j + 1] = True
            if db and i < len(ta) and db & ta[i]:
                dp[i + 1][j + 2] = True
            if da and db and da & db:
                dp[i + 2][j + 2] = True
            if i < len(ta) and ta[i] == _ALIAS_WILDCARD:
                for k in range(2, 5):
                    if j + k <= len(tb) and all(
                            tb[j + m] & _ALIAS_WILDCARD
                            for m in range(k)):
                        dp[i + 1][j + k] = True
            if j < len(tb) and tb[j] == _ALIAS_WILDCARD:
                for k in range(2, 5):
                    if i + k <= len(ta) and all(
                            ta[i + m] & _ALIAS_WILDCARD
                            for m in range(k)):
                        dp[i + k][j + 1] = True
    return dp[len(ta)][len(tb)]

def _independence_same(a, b):
    """No independiente: mismo esqueleto, o mismo tallo con
    numeracion final distinta (z01 no verifica a z03 ni ana1 a
    ana: el tallo numerado es el mismo puesto, no otro agente
    independiente; pero coexisten con inbox/ack separados)."""
    if _alias_same(a, b):
        return True
    def stem(name):
        t = _skeleton(str(name or ""), keep_enye=True)
        return re.sub(r"\d+$", "", t), bool(re.search(r"\d+$", t))
    sa, da = stem(a)
    sb, db = stem(b)
    if sa and sb and (da or db) and _alias_same(sa, sb):
        return True
    # 480: genero de rol no es independencia (lista cerrada de
    # roles del sistema, no regla general -o/-a: mario/maria y
    # lina/lena siguen siendo agentes distintos).
    roles = {frozenset(x) for x in (
        ("coordinador", "coordinadora"),
        ("verificador", "verificadora"), ("jefe", "jefa"),
        ("auditor", "auditora"), ("revisor", "revisora"),
        ("autor", "autora"), ("lider", "lidera"))}
    return frozenset((sa, sb)) in roles and sa != sb


def _in_chain(name, chain_names):
    return any(_independence_same(name, other)
               for other in chain_names)


def _authors_overlap(names_a, names_b):
    return any(_independence_same(a, b)
               for a in names_a for b in names_b)


def _visible_text(s):
    return _strip_format(s).strip()


def _finite_number(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    if isinstance(v, int):
        return abs(v) <= MAX_SEQ
    return math.isfinite(v)


_CLEAN_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertzuiop",
        "azertyuiop", "qazwsxedc", "wsxedcrfv", "edcrfvtgb",
        "rfvtgbyhn", "tgbyhnujm")

_CLEAN_FILLER_PHRASES = (
    ("texto", "de", "relleno"), ("esto", "es", "relleno"),
    ("es", "relleno"), ("relleno", "total"),
    ("relleno", "para", "completar"), ("sin", "contenido"),
    ("sin", "texto"), ("nada", "que", "decir"),
    ("esto", "es", "una", "prueba"), ("esto", "es", "un", "ejemplo"),
    ("esto", "es", "una", "ejemplo"), ("esto", "es", "un", "prueba"),
    ("contenido", "de", "prueba"), ("texto", "de", "prueba"),
    ("texto", "de", "ejemplo"), ("palabras", "sin", "sentido"),
    ("texto", "sin", "sentido"), ("contenido", "sin", "sentido"),
    ("cualquier", "cosa"), ("completar", "el", "campo"),
    ("no", "hay", "contenido"), ("texto", "aqui"),
    ("contenido", "aqui"), ("escribe", "aqui"),
    ("escribir", "aqui"), ("filler", "text"),
    ("placeholder", "text"), ("dummy", "text"),
    ("this", "is", "filler"), ("this", "is", "a", "test"),
    ("this", "is", "an", "example"), ("nothing", "to", "say"),
    ("no", "real", "content"), ("insert", "text"),
    ("your", "text", "here"), ("text", "here"),
    # 599: vacio/pendiente/en-construccion semanticos ES/EN
    ("contenido", "vacio"), ("contenido", "vacia"),
    ("sin", "informacion"), ("sin", "descripcion"),
    ("sin", "datos"), ("no", "hay", "nada"),
    ("no", "dice", "nada"), ("nada", "escrito"),
    ("pendiente", "de", "completar"),
    ("pendiente", "de", "escribir"),
    ("pendiente", "de", "rellenar"),
    ("por", "completar"), ("en", "construccion"),
    ("under", "construction"), ("coming", "soon"),
    ("texto", "generico"), ("descripcion", "pendiente"),
    ("escribe", "algo", "aqui"), ("escribir", "algo", "aqui"),
    ("insertar", "descripcion"), ("no", "disponible"),
    ("not", "available"), ("empty", "content"),
    ("no", "information"), ("no", "description"),
    ("to", "be", "completed"), ("to", "be", "written"),
    ("pending", "completion"), ("palabras", "vacias"),
    # 677: variantes EN/ES con coartada generica
    ("rellenar", "aqui"), ("por", "rellenar"),
    ("sin", "rellenar"), ("pagina", "vacia"),
    ("pagina", "vacio"), ("descripcion", "vacia"),
    ("descripcion", "generica"), ("generica", "de", "relleno"),
    ("ejemplo", "de", "relleno"), ("solo", "un", "ejemplo"),
    ("check", "back", "later"), ("come", "back", "soon"),
    ("come", "back", "later"), ("no", "description", "yet"),
    ("fill", "in"), ("description", "here"),
    ("pagina", "en", "blanco"), ("blank", "page"),
    ("empty", "page"), ("falta", "descripcion"),
    ("falta", "contenido"), ("contenido", "pendiente"),
    # z10: variantes semanticas comunes ES/EN
    ("a", "completar"), ("to", "be", "done"),
    ("to", "be", "determined"), ("work", "in", "progress"),
    ("sample", "text"), ("example", "text"),
    ("por", "definir"), ("sin", "definir"),
    ("ninguno", "todavia"), ("ninguna", "todavia"),
    ("nada", "por", "ahora"), ("no", "hay", "datos", "todavia"),
    ("datos", "por", "venir"), ("your", "description", "goes",
     "here"), ("descripcion", "aqui"),
    ("escribe", "la", "descripcion", "aqui"),
    ("rellena", "este", "campo"), ("fill", "this", "field"),
    ("fill", "in", "the", "blank"), ("todo", "completar"),
    ("por", "escribir"), ("sin", "escribir"),
    ("a", "determinar"), ("to", "be", "filled"),
    # 462/v19 F3: diferimiento semantico ES/EN; el campo se
    # promete para luego en vez de contener el dato.
    ("texto", "provisional"), ("a", "rellenar"),
    ("a", "definir"), ("se", "completara"),
    ("completara", "mas", "adelante"), ("mas", "adelante"),
    ("por", "hacer"), ("sin", "hacer"), ("queda", "pendiente"),
    ("quedan", "pendientes"), ("queda", "por", "hacer"),
    ("queda", "por", "definir"), ("queda", "por", "completar"),
    ("aun", "no"), ("todavia", "no"), ("en", "curso"),
    ("en", "proceso"), ("en", "preparacion"),
    ("en", "elaboracion"), ("mas", "tarde"), ("ya", "veremos"),
    ("pendiente", "de", "definir"), ("por", "ahora", "nada"),
    ("nada", "de", "momento"), ("nada", "por", "el", "momento"),
    ("contenido", "por", "venir"), ("descripcion", "por",
     "venir"), ("por", "venir"), ("rellenar", "luego"),
    ("se", "completa", "despues"), ("completa", "despues"),
    ("se", "escribe"), ("falta", "completar"),
    ("falta", "definir"), ("falta", "escribir"),
    ("sin", "completar"), ("to", "do"), ("not", "yet"),
    ("in", "progress"), ("work", "pending"),
    ("pending", "for", "now"), ("to", "be", "added"),
    ("will", "fill"), ("fill", "later"), ("fill", "me"),
    ("change", "me"), ("edit", "me"), ("replace", "me"),
    ("your", "text"), ("your", "description"),
    ("add", "description", "later"), ("description", "coming"),
    ("coming", "eventually"), ("text", "to", "come"),
    ("content", "to", "come"), ("description", "to", "come"),
    # 579/F3: diferimiento de redaccion ES/EN y otros idiomas;
    # el campo promete el texto para luego, no lo contiene.
    ("queda", "por", "redactar"), ("pendiente", "de", "redactar"),
    ("sin", "redactar"), ("por", "redactar"), ("a", "redactar"),
    ("falta", "redactar"), ("se", "redactara"),
    ("redactar", "luego"), ("redactar", "despues"),
    ("se", "anadira"), ("se", "agregara"), ("se", "escribira"),
    ("se", "terminara"), ("se", "definira"), ("se", "rellenara"),
    ("por", "anadir"), ("por", "agregar"), ("falta", "anadir"),
    ("falta", "agregar"), ("anadir", "luego"),
    ("agregar", "luego"), ("details", "to", "follow"),
    ("detail", "to", "follow"), ("more", "details", "later"),
    ("will", "be", "written"), ("written", "soon"),
    ("blank", "for", "now"), ("still", "blank"),
    ("left", "blank"), ("en", "blanco", "todavia"),
    ("en", "blanco", "aun"), ("sigue", "en", "blanco"),
    ("esta", "en", "blanco"), ("pendiente", "de", "revision"),
    ("a", "la", "espera"), ("en", "espera"),
    ("por", "confirmar"), ("no", "esta", "listo"),
    ("no", "esta", "lista"), ("no", "esta", "terminado"),
    ("no", "esta", "terminada"), ("falta", "terminar"),
    ("queda", "por", "terminar"), ("lo", "escribo"),
    ("escribo", "luego"), ("lo", "hare", "luego"),
    ("hare", "luego"), ("no", "hay", "informacion"),
    ("informacion", "generica"), ("contenido", "generico"),
    ("generic", "content"), ("generic", "information"),
    ("pendente", "de", "definir"), ("texte", "de", "remplissage"),
    ("remplissage",), ("noch", "zu", "tun"), ("a", "fazer"),
    ("a", "faire"), ("da", "fare"), ("te", "doen"),
    ("per", "fer"), ("will", "be", "added"),
    # 711: diferimiento comun EN/ES que pasaba la puerta de
    # texto en finding/done/coverage (pending content, empty
    # for now, falta el contenido, por concretar...).
    ("pending", "content"), ("content", "pending"),
    ("content", "here"), ("empty", "for", "now"),
    ("nothing", "here"), ("nada", "por", "aqui"),
    ("pendiente", "de", "cargar"),
    ("pendientes", "de", "cargar"),
    ("redacto", "manana"), ("escribo", "manana"),
    ("writing", "later"),
    ("writing", "pending"), ("sin", "terminar"),
    ("falta", "el", "contenido"), ("contenido", "faltante"),
    ("missing", "content"), ("content", "missing"),
    ("awaiting", "content"), ("esperando", "el", "contenido"),
    ("esperando", "contenido"), ("texto", "de", "muestra"),
    ("pendiente", "definir"), ("definir", "luego"),
    ("por", "concretar"), ("a", "concretar"),
    ("concretar", "luego"), ("pendiente", "de", "concretar"),
    # 720: diferimiento nuevo ES/EN que pasaba min10
    # (se completa en la siguiente iteracion, rellenar cuando,
    # contenido temporal/ejemplo, sample/draft only, details
    # will follow, content to be supplied...).
    ("quedan", "detalles", "por", "pulir"),
    ("detalles", "por", "pulir"), ("por", "pulir"),
    ("se", "completa", "en", "la", "siguiente", "iteracion"),
    ("completa", "en", "la", "siguiente"),
    ("rellenar", "cuando"), ("contenido", "temporal"),
    ("fill", "this", "in"), ("sample", "content", "only"),
    ("sample", "content"), ("draft", "only"),
    ("details", "will", "follow"),
    ("more", "information", "coming"),
    ("information", "coming", "at", "a", "later"),
    ("content", "to", "be", "supplied"),
    ("a", "completar", "cuando"),
    ("se", "completara", "cuando", "esten"),
    ("contenido", "de", "ejemplo"),
    ("the", "quick", "brown", "fox", "jumps", "over"))

_CLEAN_GENERICOS = {"aqui", "total", "solo", "esto", "es", "un",
             "una", "texto", "contenido", "pagina",
             "descripcion", "de", "del", "la", "el", "los",
             "las", "en", "esta", "este", "estos", "estas",
             "zona", "equipo", "favor", "manana", "todavia",
             "aun", "ya", "mas", "adelante", "pronto", "breve",
             "momento", "ahora", "por", "para", "con", "sin",
             "que", "se", "lo", "al", "su", "sus", "calma",
             "gracias", "thanks", "please", "later", "soon",
             "now", "here", "this", "that", "the", "a", "an",
             "for", "of", "to", "in", "on", "will", "be",
             "added", "add", "fill", "coming", "eventually",
             "pending", "provisional", "definir", "rellenar",
             "completar", "escribir", "venir", "hacer", "curso",
             "proceso", "pendiente", "palabras", "adicionales",
             "varias", "distintas", "superar", "minimo",
             "exigido", "campo", "completo", "completa",
             "entrega", "final", "documento", "revisado",
             "revisada", "version", "required", "field",
             "form", "generic", "generica", "generico",
             "ejemplo", "informacion", "formulario",
             "delivery", "complete", "document", "reviewed",
             "completely", "agregara", "anadira", "escribira",
             "redactara", "terminara", "entregar", "disponible",
             "available", "details", "detail"}

# Indice por primera palabra: escanear palabras x frases era
# O(palabras x 200) en cada puerta (681).
_CLEAN_FILLER_BY_FIRST = {}
for _ph in _CLEAN_FILLER_PHRASES:
    _CLEAN_FILLER_BY_FIRST.setdefault(_ph[0], []).append(_ph)
del _ph


def _clean_text(v, minimum=2, numeric_placeholder=False):
    """Texto real, no placeholder ni relleno repetido: tokens
    normalizados sin acentos/confundeables ('sí.', 'nó', 'tódo',
    'ningún' no valen), sin token/frase repetida ('aviso aviso
    aviso', 'no aplica no aplica', 'a1 a1 a1'), sin lorem/ipsum,
    y en textos largos (minimum>=10: disclosure/coverage) con
    letras y >=2 tokens distintos con letras (digitos solos como
    '1234567890' no valen). Textos cortos legitimos de una palabra
    ('test' como motivo) siguen valiendo."""
    if not isinstance(v, str):
        return False
    # 681: cota ANTES de escanear. Ningun campo legitimo pasa de
    # MAX_TEXT_CHARS (summary/titulo 4096, detail/evidence/meta
    # 65536); un titulo de 7,5 MB quemaba decenas de segundos CPU
    # en _visible/_skeleton antes de que cmd_task mirara la cota.
    if len(v) > MAX_TEXT_CHARS:
        return False
    t = _visible_text(v)
    if len(t) < minimum:
        return False
    core = [c for c in _skeleton(t) if c.isalnum()]
    if not core:
        return False
    raw_tokens = [tok.strip(".,;:!?¡¿()[]{}<>\"'«»-_/\\|")
                  for tok in t.split()]
    tokens = [_skeleton(tok) for tok in raw_tokens]
    tokens = [tok for tok in tokens if tok]
    if not tokens:
        return False
    # Forma compacta (462/v19 F3): separadores dentro del token y
    # leet de digitos no crean una palabra nueva ('t.o.d.o',
    # 't-o-d-o', 't0do', 'tod0', '7bd', 'p1aceholder', 'l0rem').
    _leet = str.maketrans("01345789", "oleastbg")
    def _compact(tok):
        c = re.sub(r"[^0-9a-zñ]+", "", tok)
        if any(ch.isalpha() for ch in c):
            c = c.translate(_leet)
        return c
    compact = [_compact(tok) for tok in tokens]
    compact = [c for c in compact if c]
    # Sin leet: 'test123'/'a1b2c3' se juzgan por su forma cruda,
    # el leet convertiria el sufijo numerico en letras.
    compact_raw = [re.sub(r"[^0-9a-zñ]+", "", tok) for tok in tokens]
    compact_raw = [c for c in compact_raw if c]
    if compact and all(c in PLACEHOLDERS or c in ("na", "naa")
                       or len(set(c)) == 1 for c in compact):
        return False
    if any(any(w in c for w in ("lorem", "ipsum", "placeholder",
                                 "fillertext", "dummytext",
                                 "sampletext", "yourtext"))
           for c in compact):
        return False
    # Token blando/de secuencia con digitos de coartada, patron
    # alternante o secuencia numerica, en solitario o componiendo
    # todo el texto ('test123', 'ejemplo123', 'foo123', 'abc123',
    # 'a1b2c3', '123456', 'xyxy', 'abab'): en min=2 tambien.
    def _token_relleno(c):
        if c in ("foo", "bar", "baz", "qux", "blah"):
            return True
        bare_c = c.rstrip("0123456789")
        if bare_c != c and bare_c and (
                bare_c in PLACEHOLDERS | PLACEHOLDERS_SOFT
                or (len(bare_c) >= 3 and bare_c.isalpha() and (
                    bare_c in "abcdefghijklmnopqrstuvwxyz"
                    or bare_c in "abcdefghijklmnopqrstuvwxyz"[::-1]))):
            return True
        if re.fullmatch(r"(?:[a-z][0-9]){2,}[a-z]?", c) or \
                re.fullmatch(r"(?:[0-9][a-z]){2,}[0-9]?", c):
            return True
        if len(c) >= 4 and re.fullmatch(r"(.)(.)(?:\1\2)+\1?", c):
            return True
        if c.isdigit() and len(c) >= 4:
            digs = [int(ch) for ch in c]
            if all(digs[i + 1] - digs[i] == 1
                   for i in range(len(digs) - 1)) or all(
                    digs[i] - digs[i + 1] == 1
                    for i in range(len(digs) - 1)):
                return True
        return False
    if compact_raw and all(_token_relleno(c) for c in compact_raw):
        return False
    if all(tok in PLACEHOLDERS or len(set(tok)) == 1 for tok in tokens):
        return False
    # Lorem tambien pegado ('loremipsum') o como subcadena del token.
    if any("lorem" in tok or "ipsum" in tok for tok in tokens):
        return False
    # Teclado: token que es tramo de una fila qwerty/asdf/zxcv
    # ('asdf', 'qwer', 'zxcv'); ninguna palabra real es tramo asi.
    rows = _CLEAN_ROWS
    if any(3 <= len(tok) <= 10 and tok.isalpha() and any(
            tok in row or tok in row[::-1] for row in rows)
           for tok in tokens + compact + compact_raw):
        return False
    # Repeticion de token o de frase corta = relleno. Los digitos
    # finales no distinguen ('test123 test124' = test test).
    bare = [tok.rstrip("0123456789") or tok for tok in tokens]
    if len(bare) >= 2:
        # Periodo minimo por funcion prefijo (KMP) O(n): el bucle
        # por tamanos era O(n^2) con textos de miles de tokens.
        pi = [0] * len(bare)
        k = 0
        for i in range(1, len(bare)):
            while k and bare[i] != bare[k]:
                k = pi[k - 1]
            if bare[i] == bare[k]:
                k += 1
            pi[i] = k
        period = len(bare) - pi[-1]
        if period <= len(bare) // 2 and len(bare) % period == 0:
            return False
        if len(set(bare)) == 1:
            return False
        # Repeticion dominante con un token de coartada:
        # 'aviso aviso aviso real' (maximo >= mitad de los tokens).
        if len(bare) >= 3 and max(
                collections.Counter(bare).values()) * 2 >= len(bare):
            return False
    if all(tok in PLACEHOLDERS | PLACEHOLDERS_SOFT
           or len(set(tok)) == 1 for tok in bare) and (
            len(bare) >= 2 or minimum >= 10):
        return False
    # Mayoria de tokens placeholder/blandos con coartada:
    # 'no aplica no aplica hoy', 'aviso aviso aviso real'.
    if len(bare) >= 3 and sum(
            tok in PLACEHOLDERS | PLACEHOLDERS_SOFT
            for tok in bare) * 2 > len(bare):
        return False
    if len(core) >= 2 and len(set(core)) == 1:
        return False
    # Placeholder semantico autorreferente (543): el relleno que se
    # declara relleno ('texto de relleno aqui', 'esto es una prueba',
    # 'sin contenido real', 'filler text'). Solo bloquea si las
    # frases de relleno cubren >= mitad de los tokens: un texto real
    # largo que las menciona una vez ('prueba de concepto en VM',
    # 'ejemplo de uso del canal') no se bloquea.
    # Palabras para frases de relleno: el guion tambien separa
    # ('en-construccion' = en construccion).
    words = []
    # camelCase pegado tambien separa (F3: ToDoLater/comingSoon/
    # underConstruction/fillInLater son las frases de siempre).
    camel = []
    for tok in raw_tokens:
        if tok.isascii() and tok.isalpha() and \
                any(c.isupper() for c in tok[1:]):
            camel.extend(re.findall(
                r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+", tok))
        else:
            camel.append(tok)
    for tok in [_skeleton(c).rstrip("0123456789") or _skeleton(c)
                for c in camel]:
        parts = [w for w in re.split(r"[^0-9a-zñ]+", tok) if w]
        if parts and all(len(w) == 1 for w in parts) and len(parts) > 1:
            words.append(_compact(tok))
        else:
            words.extend(_compact(w) for w in parts)
    # Negacion legitima de pendiente/datos (z10#8): 'sin datos
    # nuevos', 'no hay nada pendiente' es respuesta real, no
    # relleno; 'sin datos' a secas sigue bloqueado por filler.
    if re.fullmatch(
            r"(sin|no hay|no queda|no quedan|nada) "
            r"(datos nuevos|novedades|nada pendiente|"
            r"pendientes|pendiente|nada por hacer)", " ".join(words)):
        return True
    # Secuencias de relleno: griego ('alpha beta gamma') y
    # numerales ES/EN ('uno dos tres', 'one two three').
    for seq_words in (
            ("alpha", "beta", "gamma", "delta", "epsilon", "zeta",
             "eta", "theta", "iota", "kappa", "lambda", "mu", "nu",
             "xi", "omicron", "pi", "rho", "sigma", "tau",
             "upsilon", "phi", "chi", "psi", "omega"),
            ("uno", "dos", "tres", "cuatro", "cinco", "seis",
             "siete", "ocho", "nueve", "diez"),
            ("one", "two", "three", "four", "five", "six",
             "seven", "eight", "nine", "ten"),
            ("primero", "segundo", "tercero", "cuarto", "quinto",
             "sexto", "septimo", "octavo", "noveno", "decimo",
             "primera", "segunda", "tercera", "cuarta", "quinta"),
            ("first", "second", "third", "fourth", "fifth"),
            ("lunes", "martes", "miercoles", "jueves", "viernes",
             "sabado", "domingo"),
            ("monday", "tuesday", "wednesday", "thursday",
             "friday", "saturday", "sunday"),
            ("enero", "febrero", "marzo", "abril", "mayo", "junio",
             "julio", "agosto", "septiembre", "octubre",
             "noviembre", "diciembre"),
            ("january", "february", "march", "april", "may",
             "june", "july", "august", "september", "october",
             "november", "december"),
            ("rojo", "verde", "azul", "amarillo", "naranja",
             "violeta", "morado", "rosa", "negro", "blanco",
             "gris", "marron", "celeste", "turquesa"),
            ("red", "green", "blue", "yellow", "orange", "purple",
             "pink", "black", "white", "gray", "grey", "brown"),
            ("norte", "sur", "este", "oeste", "noreste",
             "noroeste", "sureste", "suroeste"),
            ("north", "south", "east", "west", "northeast",
             "northwest", "southeast", "southwest"),
            ("alfa", "beta", "gama", "delta", "epsilon", "zeta",
             "eta", "theta", "iota", "kappa", "lambda"),
            # 711: planetas como secuencia de relleno
            ("mercurio", "venus", "tierra", "marte", "jupiter",
             "saturno", "urano", "neptuno", "pluton"),
            ("mercury", "venus", "earth", "mars", "jupiter",
             "saturn", "uranus", "neptune", "pluto"),
            # 720: numerales FR/DE/PT/NL y JP/CN/KR
            # romanizados, NATO, estaciones ES/EN y colores
            # FR como secuencia de relleno min10.
            ("un", "deux", "trois", "quatre", "cinq", "six",
             "sept", "huit", "neuf", "dix"),
            ("eins", "zwei", "drei", "vier", "funf", "sechs",
             "sieben", "acht", "neun", "zehn"),
            ("um", "dois", "tres", "quatro", "cinco", "seis",
             "sete", "oito", "nove", "dez"),
            ("een", "twee", "drie", "vier", "vijf", "zes",
             "zeven", "acht", "negen", "tien"),
            ("ichi", "ni", "san", "shi", "yon", "go", "roku",
             "nana", "shichi", "hachi", "kyu", "ju"),
            ("yi", "er", "san", "si", "wu", "liu", "qi", "ba",
             "jiu", "shi"),
            ("hana", "dul", "set", "net", "daseot", "yeoseot",
             "ilgop", "yeodeol", "ahop", "yeol"),
            ("alpha", "bravo", "charlie", "delta", "echo",
             "foxtrot", "golf", "hotel", "india", "juliett",
             "kilo", "lima", "mike", "november", "oscar",
             "papa", "quebec", "romeo", "sierra", "tango",
             "uniform", "victor", "whiskey", "xray", "yankee",
             "zulu"),
            ("primavera", "verano", "otono", "invierno"),
            ("spring", "summer", "autumn", "fall", "winter"),
            ("rouge", "vert", "bleu", "jaune", "orange",
             "violet", "rose", "noir", "blanc", "gris",
             "marron"),
            # griego en su grafia, por su esqueleto confundeable
            ("aaoa", "bnta", "yauua")):
        if len(words) >= 2 and all(w in seq_words for w in words):
            return False
    covered = set()
    phrase_covered = set()
    matched_phrases = set()
    matched_spans = []
    for i, word in enumerate(words):
        for phrase in _CLEAN_FILLER_BY_FIRST.get(word, ()):
            n = len(phrase)
            if tuple(words[i:i + n]) != phrase:
                continue
            # 'esto es una prueba de concepto...' es texto real
            # (599): la frase de relleno no cubre ese caso.
            if phrase in (("esto", "es", "una", "prueba"),
                          ("esto", "es", "un", "prueba")) and \
                    tuple(words[i + n:i + n + 2]) == ("de", "concepto"):
                continue
            covered.update(range(i, i + n))
            phrase_covered.update(range(i, i + n))
            matched_phrases.add(phrase)
            matched_spans.append((i, n, phrase))
    # Token suelto de relleno tambien cubre ('relleno' a secas),
    # pero como adjetivo en texto real no bloquea ('artefacto
    # pendiente', 'zona vacia de usos'): solo si todo el texto es
    # relleno/generico o la frase ya cubre la mitad.
    single = {i for i, tok in enumerate(words)
              if tok in ("relleno", "filler", "placeholder",
                         "vacio", "vacia", "pendiente", "pending",
                         "luego", "despues", "proximamente",
                         "provisional", "eventualmente", "later",
                         # 711: 'esto esta incompleto' sin contenido
                         "incompleto", "incompleta", "incomplete",
                         "eventually")}
    covered.update(single)
    # 580: afirmar verificacion/cierre rescata las frases debiles
    # de estado ('en curso el despliegue verificado', 'mas tarde
    # se confirmo el arreglo', 'texto provisional revisado y
    # aprobado'); el diferimiento fuerte ('queda por redactar
    # verificado', 'texto de relleno revisado') no se rescata.
    _afirma = {"verificado", "verificada", "verificados",
               "confirmado", "confirmada", "confirmo", "verifico",
               "aprobado", "aprobada", "aprobo", "completado",
               "completada", "terminado", "terminada", "finalizado",
               "resuelto", "resuelta", "corregido", "corregida",
               "verified", "confirmed", "approved", "completed",
               "finished", "resolved", "fixed"}
    _debiles = {("en", "curso"), ("en", "proceso"),
                ("en", "preparacion"), ("en", "elaboracion"),
                ("mas", "tarde"), ("texto", "provisional"),
                ("in", "progress"), ("work", "in", "progress"),
                # 715: estado de espera ya resuelto ('pendiente
                # de revision del cliente, aprobado ayer') no es
                # diferimiento si el texto afirma el cierre; sin
                # afirmacion sigue bloqueando (579).
                ("pendiente", "de", "revision"),
                ("a", "la", "espera"), ("en", "espera"),
                ("por", "confirmar")}
    # 715: correccion explicita de la frase de diferimiento
    # ('sin redactar no: redactado y aprobado') la niega: el
    # 'no' tras la frase y un participio del mismo tallo
    # (redactar->redactado, escribir->escrito) justo despues.
    # Sin tallo compartido no rescata ('queda por redactar no
    # verificado' sigue diferimiento).
    def _tallo_comun(a, b):
        n = 0
        for ca, cb in zip(a, b):
            if ca != cb:
                break
            n += 1
        return n
    _corregidos = set()
    for idx, (i, n, phrase) in enumerate(matched_spans):
        j = i + n
        if j >= len(words) or words[j] != "no":
            continue
        for w in words[j + 1:j + 4]:
            if (w in _afirma or w.endswith(
                    ("ado", "ada", "ados", "adas", "ido", "ida",
                     "ito", "ita"))) and any(
                    len(p) >= 6 and _tallo_comun(w, p) >= 4
                    for p in phrase):
                _corregidos.add(idx)
                break
    if _corregidos:
        matched_spans = [s for k, s in enumerate(matched_spans)
                         if k not in _corregidos]
        matched_phrases = {s[2] for s in matched_spans}
        phrase_covered = set()
        for i, n, _phrase in matched_spans:
            phrase_covered.update(range(i, i + n))
        covered = phrase_covered | single
    if matched_phrases and matched_phrases <= _debiles and \
            _afirma & set(words):
        phrase_covered = set()
        covered = {i for i in covered
                   if words[i] not in ("provisional", "luego",
                                       "despues", "pending",
                                       "pendiente")}
        single = {i for i in single if i in covered}
    genericos = _CLEAN_GENERICOS
    if phrase_covered and len(phrase_covered) * 2 >= len(words):
        return False
    # Coartada generica larga: frase + vocabulario generico
    # cubren casi todo (>=4/5); un texto real que menciona la
    # frase con contenido propio no cae por las stopwords.
    if phrase_covered and sum(
            1 for i, w in enumerate(words)
            if i in phrase_covered or w in genericos) * 5 >= \
            len(words) * 4:
        return False
    if single and all(
            i in single or words[i] in genericos
            for i in range(len(words))):
        return False
    # 677: una frase autorreferente de relleno es fuerte: con
    # coartada generica ('coming soon, check back later') basta
    # que cubra un tercio; mencionarla en un texto real largo
    # (menos de un tercio) sigue valiendo.
    if phrase_covered and len(phrase_covered) * 3 >= len(words):
        return False
    # Secuencia alfabetica ('abcd efgh ijkl', 'abc def ghi'): la
    # concatenacion de tokens alfa es tramo del alfabeto (o inverso).
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    if all(tok.isalpha() for tok in bare):
        joined = "".join(bare)
        if len(joined) >= 4 and (joined in alphabet
                                 or joined in alphabet[::-1]):
            return False
    # 603: secuencia alfabetica corta suelta tambien placeholder
    # en este contexto (phase0/protocol clean=3: scope='abc',
    # decision='def', options=['ghi','jkl'], reuse=['mno']).
    # Ninguna palabra real ES/EN de >=3 letras es tramo asi; un
    # texto real que la menciona con mas palabras no se bloquea.
    def _alpha_seq(tok):
        return len(tok) >= 3 and tok.isalpha() and (
            tok in alphabet or tok in alphabet[::-1])
    if tokens and all(_alpha_seq(tok) or tok in PLACEHOLDERS
                      or len(set(tok)) == 1 for tok in tokens):
        return False
    # 680: secuencia numerica ('123', '456 789') igual que la
    # alfabetica, solo en campos phase0/protocol que lo piden
    # (numeric_placeholder): una version '124' de security-scope
    # o un umbral con unidad/operador ('mejora >=10%') valen.
    if numeric_placeholder and tokens and all(
            tok.isdigit() for tok in tokens):
        return False
    if minimum >= 10:
        letter_tokens = {tok for tok in tokens
                         if any(c.isalpha() for c in tok)}
        if len(letter_tokens) < 2:
            return False
        # Dos tokens cortos no son texto de puerta aunque sumen
        # 10 caracteres ('por definir' ya cae por frase; esto
        # cubre el resto): >=3 tokens con letras o texto largo.
        if len(letter_tokens) < 3 and len(t) < 25:
            return False
        if not any(c.isalpha() for c in core):
            return False
    return True


# Query default-deny (542): solo sobreviven parametros
# identificadores del recurso; presentacion/sesion/cache/tracking/
# idioma/formato (format=amp, lang, sessionid, token, cachebust...)
# se descartan por defecto, no por lista. 'v'/'version' solo
# identifican con valor no numerico ('?v=abc123' video; '?v=2' es
# version de presentacion).
_ID_PARAMS = {"id", "page", "pag", "p", "doi", "pmid", "pmcid",
              "arxiv", "isbn", "issn", "slug", "article", "post",
              "doc", "document", "paper", "item", "product", "sku",
              "name", "title", "refid", "objectid", "chapter"}
_VERSION_PARAMS = {"v", "version", "ver", "_v", "rev"}
# Subdominios de presentacion/idioma/cdn/api (542): no son otra raiz.
_PRESENTATION_SUBDOMAINS = {"www", "m", "amp", "mobile", "cdn",
                            "api", "static", "assets", "media",
                            "img", "images"}
# Idiomas reales (598): un subdominio/segmento de 2 letras que no
# es idioma ('io', 'ai', 'go') si es otra raiz.
_LANG_CODES = {"es", "en", "fr", "de", "pt", "it", "ca", "gl",
               "eu", "nl", "ja", "zh", "ko", "ru", "ar", "hi",
               "sv", "da", "no", "fi", "pl", "tr", "uk", "cs",
               "el", "he", "id", "vi", "th", "ro", "hu", "bg"}
# Segmentos de presentacion en la ruta (598/682): /mobile/, /m/,
# /print/, /amp/, /img/, /cdn1/, /static1/ no son otro recurso;
# misma clase que los subdominios de presentacion, con digito
# opcional (img1 = img = mobile1 en la raiz de la fuente).
_PRESENTATION_SEGMENT_RE = re.compile(
    r"(?:amp|mobile|m|print|desktop|tablet|www|cdn|api|static|"
    r"assets|media|img|images)(?:[-_]?\d{1,3})?")
# Extension de documento/formato/servidor del mismo recurso
# (542/598: .do/.cgi/.action/.pl/.py son el mismo paper).
_DOC_EXTENSIONS = (".html", ".htm", ".shtml", ".xhtml", ".php",
                   ".php5", ".html5",
                   ".asp", ".aspx", ".jsp", ".jspx", ".cfm", ".pdf",
                   ".amp", ".xml", ".json", ".txt", ".md", ".do",
                   ".action", ".cgi", ".pl", ".py", ".rb", ".ashx",
                   ".asmx", ".docx", ".epub")


def _canonical_param_key(key):
    """Clave query canonica unica (473/479/F4): camelCase, kebab,
    array/indexado y clave fullwidth/ZW son la misma clave y la
    guardada es esa forma, asi re-normalizar no pierde el
    parametro (articleId -> article_id, article[id] ->
    article_id, id[0]/id.0 -> id, id[] -> id)."""
    k = unicodedata.normalize("NFKC", _strip_format(str(key)))
    k = re.sub(r"\[([^\]]*)\]", r"_\1", k)
    k = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", k)
    k = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", k)
    lk = k.casefold().replace("-", "_").replace(".", "_")
    lk = re.sub(r"_+", "_", lk).strip("_")
    lk = re.sub(r"_\d+$", "", lk)
    return lk


def _is_identifier_param(key, value):
    lk = _canonical_param_key(key)
    compact = lk.replace("_", "")
    if lk in _VERSION_PARAMS:
        return not re.fullmatch(r"\d+(\.\d+)*", value.strip())
    # Secretos y sesion/cache/tracking nunca identifican el
    # recurso ni se guardan: key/api_key/token/session... fuera
    # (la URL normalizada se almacena y se muestra).
    if compact in ("key", "apikey", "secret", "password",
                   "passwd", "signature", "sig", "credential",
                   "credentials") or any(
            w in compact for w in ("session", "token", "cache",
                                   "track", "click", "visitor",
                                   "device", "auth", "csrf", "nonce",
                                   "secret", "password", "apikey")):
        return False
    return lk in _ID_PARAMS or lk.endswith("_id")


# Sufijos publicos frecuentes: www.co.uk / es.github.io NO son
# presentacion de co.uk/github.io, son otro tenant/raiz.
_PUBLIC_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
                    "com.au", "net.au", "org.au", "co.jp", "or.jp",
                    "com.br", "com.mx", "com.ar", "co.nz", "co.za",
                    "github.io", "gitlab.io", "pages.dev",
                    "herokuapp.com", "netlify.app", "vercel.app",
                    "appspot.com", "firebaseapp.com", "web.app",
                    "s3.amazonaws.com", "blogspot.com",
                    "wordpress.com", "githubusercontent.com",
                    "tumblr.com", "typepad.com", "livejournal.com",
                    "substack.com", "ghost.io", "notion.site",
                    "webflow.io", "squarespace.com", "wixsite.com",
                    "weebly.com", "neocities.org", "gitbook.io",
                    "readthedocs.io", "pythonanywhere.com",
                    "replit.dev", "deno.dev", "fly.dev",
                    "railway.app", "onrender.com", "streamlit.app",
                    "hf.space", "medium.com", "carrd.co",
                    # F4: tenant en sufijo publico antes no listado
                    "surge.sh", "workers.dev", "bitbucket.io",
                    "glitch.me", "azurewebsites.net", "r2.dev",
                    "cloudfront.net", "supabase.co", "codepen.io",
                    "codesandbox.io", "stackblitz.io",
                    "jsfiddle.net", "deno.net", "vercel.dev",
                    "replit.app", "repl.co", "shinyapps.io",
                    "posit.app", "gradio.app", "ngrok.io",
                    "ngrok-free.app", "trycloudflare.com",
                    "loca.lt", "serveo.net", "pagekite.me",
                    # 703: tenant en sufijo publico antes no listado
                    "modal.run", "framer.website", "bubbleapps.io",
                    "softr.app", "glide.page", "adalo.com"}


def _parse_ipv4_form(host):
    """Forma IPv4 de navegador (inet_aton): 1-4 partes decimales/
    octales/hex (127.1, 0177.1, 0x5d.0xd8.0xd8.0x22, entero solo)
    -> dotted-quad canonico, o None si no es esa forma."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    values = []
    for part in parts:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
            values.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]+", part):
            values.append(int(part, 8))
        elif re.fullmatch(r"(0|[1-9][0-9]*)", part):
            values.append(int(part, 10))
        else:
            return None
    if any(v >= 256 for v in values[:-1]):
        return None
    if values[-1] >= 256 ** (5 - len(values)):
        return None
    addr = values[-1]
    for i, v in enumerate(values[:-1]):
        addr += v << (8 * (3 - i))
    # 805: ipaddress solo para canonizar hosts URL (raro); fuera
    # del import de cada spawn CLI.
    import ipaddress
    return str(ipaddress.IPv4Address(addr))


def _canonical_host(raw):
    """Host canonico para identidad o None si invalido: percent-
    decode, NFC, IDNA/punycode por etiqueta, IP literal
    canonica (v4 formas de navegador, v6 comprimida con
    corchetes), punto final fuera, etiquetas LDH."""
    if not raw:
        return None
    host = _pct_unquote(str(raw))
    # lower, no casefold: casefold mapea ß->ss (479)
    host = unicodedata.normalize("NFC", host).strip().lower()
    # 709: separadores de etiqueta IDNA (UTS46): punto ideografico
    # U+3002, medio ancho U+FF61 y fullwidth U+FF0E son '.'; sin
    # mapearlos example。com normalizaba a vacio y escapaba a la
    # identidad de example.com.
    host = re.sub(r"[。｡．]", ".", host)
    host = host.rstrip(".")  # F4: example.com.. es example.com
    if not host or any(c.isspace() for c in host) or "_" in host:
        return None
    if ":" in host:  # IPv6 literal (urlsplit ya quito corchetes)
        import ipaddress  # 805: perezoso, ver _parse_ipv4_form
        try:
            return "[" + ipaddress.IPv6Address(host).compressed + "]"
        except ValueError:
            return None
    ip = _parse_ipv4_form(host)
    if ip is not None:
        return ip
    if all(re.fullmatch(r"[0-9a-fx]+", label)
           for label in host.split(".")) and any(
            c.isdigit() for c in host) and "." in host and \
            host.rsplit(".", 1)[-1].isdigit():
        return None  # parece IP pero no parsea (999.1.1.1)
    labels = host.split(".")
    if len(host) > 253 or any(not label or len(label) > 63
                              for label in labels):
        return None
    canon = []
    for label in labels:
        try:
            if any(c in label for c in "ßς"):
                # IDNA2003 (codec stdlib) mapea ß->ss y ς->σ y
                # fusiona dominios distintos (479); punycode
                # directo es la forma IDNA2008.
                ascii_label = "xn--" + label.encode(
                    "punycode").decode("ascii")
            else:
                ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?",
                            ascii_label):
            return None
        canon.append(ascii_label)
    return ".".join(canon)


def _lang_label(label):
    """Etiqueta de idioma con region/script: es, pt-br, es-419,
    zh-hans, zh-hans-cn (479)."""
    m = re.fullmatch(
        r"([a-z]{2,3})(?:-([a-z]{4}))?(?:-([a-z]{2}|[0-9]{3}))?",
        label.replace("_", "-"))
    return bool(m and m.group(1) in _LANG_CODES
                and (m.group(2) or m.group(3) or "-" not in label))


def _unquote_segment(seg, strict=False):
    """Percent-decode UTF-8 de un segmento sin crear
    delimitadores: %2F/%5C/%3F/%23/%26/%3D/%3B quedan
    codificados canonicos (465/479: a%2Fb no es a/b). Raiz
    decodifica hasta punto fijo (%252e%252e = .., idempotente);
    estricta solo unreserved en una pasada (%252e sigue %252e,
    %C3%A9 sigue %C3%A9 y casa con la forma unicode al citar)."""
    reserved = "/\\?#&=;"
    unreserved = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "abcdefghijklmnopqrstuvwxyz0123456789-._~")
    def one_pass(text):
        raw = bytearray()
        i = 0
        while i < len(text):
            m = re.match(r"%([0-9a-fA-F]{2})", text[i:])
            if m:
                byte = int(m.group(1), 16)
                ch = chr(byte)
                if (strict and ch not in unreserved) or \
                        (not strict and ch in reserved):
                    raw += ("%" + m.group(1).upper()).encode()
                else:
                    raw.append(byte)
                i += 3
            else:
                raw += text[i].encode()
                i += 1
        return raw.decode("utf-8", "replace")
    out = seg
    for _ in range(len(seg) + 1):
        new = one_pass(out)
        if new == out or strict:
            out = new
            break
        out = new
    return unicodedata.normalize("NFC", out)


def norm_url(url, strict=False):
    """URL normalizada e IDEMPOTENTE (473: norm(norm(u))==norm(u)).

    Raiz (strict=False, fuentes/independencia): http=https,
    userinfo fuera, host canonico (IDNA/NFC/percent/IP),
    subdominios de presentacion/idioma fuera salvo sufijo
    publico/tenant, path en minusculas, backslash = barra,
    puerto por defecto y fragmento de seccion fuera, ruta SPA
    del fragmento como recurso, dot-segments resueltos,
    ;params fuera, presentacion/idioma solo al principio/final
    de la ruta (a/m/b conserva m), extension de documento e
    index fuera hasta punto fijo, query default-deny salvo
    identificadores con clave canonica snake (secretos fuera;
    name/title se guardan hasheados, nunca en claro).

    Estricta (strict=True, identidad de placement 465/576): lo
    anterior sin fusionar esquema http/https, caso de path ni
    de id, %2F/%5C, www/api/idioma, segmentos de presentacion/
    extension, barra final, fragmento de seccion, puerto
    explicito ni userinfo (hasheado, nunca en claro): un warning
    solo lo resuelve la misma URL, no una variante que el
    servidor puede distinguir. Las canonicalizaciones
    semanticas (id=05=id=5.0=id=0x5, duplicados, clave
    fullwidth, article[id], query en fragmento) si fusionan en
    ambas; en raiz el parametro matrix ';id=5' es el mismo
    identificador que '?id=5' (703) y en estricta queda literal
    en la ruta, como variante distinguible.
    URL invalida -> '' en ambas."""
    import urllib.parse  # 805: perezoso, ver _pct_quote
    if not isinstance(url, str):
        return ""
    u = url.strip()
    # 709: protocol-relative (//example.com/paper, tambien con
    # barras invertidas) hereda el esquema de la pagina: en raiz
    # es la misma fuente que https://example.com/paper y no
    # normaliza a vacio; en estricta el esquema ausente se
    # conserva (//host no resuelve un warning de https://host).
    protocol_relative = bool(re.match(r"[/\\]{2}", u))
    if protocol_relative:
        u = "https://" + re.sub(r"^[/\\]+", "", u).replace("\\", "/")
    elif re.match(r"(?i)https?:", u):
        u = u.replace("\\", "/")
        # F4: esquema sin barras (https:example.com/paper,
        # https:/example.com/paper) es la misma URL.
        u = re.sub(r"(?i)^(https?):/*", r"\1://", u)
    try:
        parts = urllib.parse.urlsplit(u)
        port = parts.port
    except ValueError:
        return ""
    scheme = parts.scheme.casefold()
    if scheme not in ("http", "https"):
        return ""
    if strict and protocol_relative:
        scheme = ""
    host = _canonical_host(parts.hostname or "")
    if host is None:
        return ""
    if not strict:
        while "." in host and not host.startswith("["):
            label, rest = host.split(".", 1)
            if "." not in rest or rest in _PUBLIC_SUFFIXES:
                break
            if (label in _PRESENTATION_SUBDOMAINS
                    or re.fullmatch(
                        r"(?:www|m|amp|mobile|cdn|api|static|assets|"
                        r"media|img|images)(?:[-_]v?\d+|\d+)", label)
                    or _lang_label(label)):
                host = rest
            else:
                break
    if strict:
        # 576: esquema/puerto/userinfo distinguen en estricta;
        # el userinfo va hasheado (puede llevar secreto).
        userinfo = ""
        if parts.username and not parts.password and \
                re.fullmatch(r"u[0-9a-f]{12}", parts.username):
            userinfo = parts.username + "@"  # ya hasheado
        elif parts.username or parts.password:
            raw_ui = urllib.parse.unquote(parts.username or "")
            if parts.password:
                raw_ui += ":" + urllib.parse.unquote(parts.password)
            userinfo = "u" + hashlib.sha256(
                raw_ui.encode()).hexdigest()[:12] + "@"
        netloc = userinfo + host + \
            (f":{port}" if port is not None else "")
    else:
        scheme = "https"
        if port in (80, 443):
            port = None
        netloc = host + (f":{port}" if port is not None else "")
    frag = parts.fragment or ""
    if frag.startswith("#"):
        frag = frag[1:]
    frag_path, frag_query = "", ""
    if frag.startswith("!/"):
        frag_path, _, frag_query = frag[1:].partition("?")
    elif frag.startswith("/"):
        frag_path, _, frag_query = frag.partition("?")
    elif frag.startswith("?"):
        frag_query = frag[1:]  # F4: /paper#?id=5 lleva el id
    elif re.fullmatch(r"[A-Za-z0-9_\[\].-]+=[^#]*", frag):
        frag_query = frag  # /paper#id=5 idem
    frag_section = frag if strict and not frag_path \
        and not frag_query else ""
    raw_segments = (parts.path or "/").split("/")
    if frag_path:
        # SPA: en raiz la ruta del fragmento ES el recurso
        # (/app#/paper = /paper, 479); en estricta el prefijo
        # de la app forma parte de la identidad.
        raw_segments = frag_path.split("/") if not strict else \
            raw_segments + frag_path.split("/")
    segments = []
    matrix_params = []
    for seg in raw_segments:
        if not strict and ";" in seg:
            # 703: parametro matrix ('/p;id=5', '/p;jsessionid=x')
            # no se pierde ni se guarda crudo: entra en el mismo
            # filtro default-deny que la query (id sobrevive,
            # sesion/tracking fuera), asi ';id=5' y '?id=5' son
            # la misma raiz. '+' en ruta es literal, no espacio.
            seg, *params = seg.split(";")
            matrix_params.extend(
                p.replace("+", "%2B") for p in params if p)
        seg = _unquote_segment(seg, strict=strict)
        if not strict:
            seg = re.sub(r"%([0-9a-f]{2})",
                         lambda m: "%" + m.group(1).upper(),
                         seg.casefold())
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    if not strict:
        while segments and (
                _PRESENTATION_SEGMENT_RE.fullmatch(segments[0])
                or _lang_label(segments[0])):
            segments.pop(0)
        while segments and _PRESENTATION_SEGMENT_RE.fullmatch(
                segments[-1]):
            segments.pop()
        while segments:
            last = segments[-1]
            peeled = last
            for suffix in _DOC_EXTENSIONS:
                while peeled.endswith(suffix) and \
                        len(peeled) > len(suffix):
                    peeled = peeled[:-len(suffix)]
            if peeled in ("index", "default", "home"):
                segments.pop()
                continue
            segments[-1] = peeled
            break
        while segments and _PRESENTATION_SEGMENT_RE.fullmatch(
                segments[-1]):
            segments.pop()
    path = "/" + "/".join(
        urllib.parse.quote(seg, safe="-._~!$&'()*+,;=:@%")
        for seg in segments) if segments else "/"
    if strict and segments and (parts.path or "").endswith("/"):
        path += "/"  # 576: /paper/ no es /paper en estricta
    kept = []
    for query in (parts.query, frag_query,
                  "&".join(matrix_params)):
        for pair in re.split(r"[&;]", query):
            if not pair:
                continue
            k, _, v = pair.partition("=")
            k = urllib.parse.unquote_plus(k)
            # Solo la primera pasada es plus: repetir unquote_plus
            # convertia el '+' de %2B (id=5E%2B0) en espacio.
            v = urllib.parse.unquote_plus(v)
            for _ in range(len(v) + 1):
                nv = urllib.parse.unquote(v)
                if nv == v:
                    break
                v = nv
            if not _is_identifier_param(k, v):
                continue
            ck = _canonical_param_key(k)
            v = unicodedata.normalize("NFKC", v).strip()
            if ck == "id" or ck.endswith("_id"):
                # 709: id=5%00 es id=5 (el NUL truncaba en el
                # servidor y aqui quedaba %00 en la identidad).
                v = v.split("\x00", 1)[0].strip()
            if v.isdigit():
                # F4: id=05 = id=5 y digito fullwidth/arabigo.
                # Sin int() gigante: ceros fuera y la forma
                # canonica es la cadena sin ceros (idempotente).
                v = "".join(
                    str(unicodedata.digit(c)) for c in v
                ).lstrip("0") or "0"
            elif ck == "id" or ck.endswith("_id"):
                # 703: la misma identidad numerica en otra forma
                # (id=5.0, id=0x5, id=+05) no es otro recurso.
                # Solo id/*_id: un slug '5.0' o una version no se
                # tocan. Hex enorme queda en hex canonico sin
                # ceros (convertirlo seria int sin cota).
                m = re.fullmatch(r"([+-]?)(\d+)\.0+", v)
                if m:
                    digits = m.group(2).lstrip("0") or "0"
                    v = ("-" if m.group(1) == "-" and digits != "0"
                         else "") + digits
                elif re.fullmatch(
                        r"[+-]?\d+(?:\.\d+)?[eE][+-]?\d{1,18}", v):
                    # 709: notacion cientifica del mismo id
                    # (id=5e0 = id=50e-1 = id=5.0e0 = id=5). Sin
                    # expandir exponentes enormes: mas de 64
                    # digitos queda en forma cientifica canonica
                    # (50e99 = 5e100), idempotente.
                    m = re.fullmatch(
                        r"([+-]?)(\d+)(?:\.(\d+))?[eE]([+-]?\d+)",
                        v)
                    sign = "-" if m.group(1) == "-" else ""
                    frac = m.group(3) or ""
                    digits = (m.group(2) + frac).lstrip("0")
                    if not digits:
                        v = "0"
                    else:
                        shift = int(m.group(4)) - len(frac)
                        core = digits.rstrip("0")
                        trailing = len(digits) - len(core)
                        if shift >= 0:
                            if len(digits) + shift <= 64:
                                v = sign + digits + "0" * shift
                            else:
                                v = (f"{sign}{core}"
                                     f"e{shift + trailing}")
                        elif trailing >= -shift:
                            v = sign + digits[:len(digits) + shift]
                        elif -shift <= 64:
                            entero = digits[:len(digits) + shift] \
                                if len(digits) + shift > 0 else ""
                            resto = digits[len(entero):].rjust(
                                -shift, "0").rstrip("0")
                            v = (sign + (entero or "0")
                                 + ("." + resto if resto else ""))
                        else:
                            v = f"{sign}{core}e{shift + trailing}"
                else:
                    m = re.fullmatch(
                        r"([+-]?)0[xX]([0-9a-fA-F]+)", v)
                    if m:
                        hexd = m.group(2).lower().lstrip("0") \
                            or "0"
                        if len(hexd) <= 18:
                            num = int(hexd, 16)
                            v = ("-" if m.group(1) == "-"
                                 and num else "") + str(num)
                        else:
                            v = m.group(1).replace("+", "") \
                                + "0x" + hexd
            if ck in ("name", "title"):
                # Identifica sin guardar el valor en claro (479);
                # la forma hasheada se reconoce al re-normalizar.
                if not re.fullmatch(r"h[0-9a-f]{16}", v):
                    v = "h" + hashlib.sha256(
                        v.encode()).hexdigest()[:16]
            elif (ck == "id" or ck.endswith("_id")) and not strict:
                v = v.casefold()  # 576: estricta distingue ABC/abc
            kept.append((ck, v))
    query = urllib.parse.urlencode(
        sorted(set(kept)), quote_via=urllib.parse.quote,
        safe="-._~")
    out_url = urllib.parse.urlunsplit(
        (scheme, netloc, path, query, ""))
    if frag_section:
        out_url += "#" + urllib.parse.quote(
            frag_section, safe="-._~!$&'()*+,;=:@/?%")
    return out_url


def _norm_group(g):
    """Grupo de independencia sin separadores: 'estudio-a',
    'estudio a' y 'estudio_a' son el mismo grupo."""
    return re.sub(r"[^0-9a-zñ]+", "", _skeleton(str(g or "")))


def valid_http_url(url):
    import urllib.parse  # 805: perezoso, ver _pct_quote
    if not isinstance(url, str) or any(c.isspace() for c in url.strip()):
        return False
    u = url.strip()
    if re.match(r"[/\\]{2}", u):
        # 709: protocol-relative valida como la https que hereda.
        u = "https://" + re.sub(r"^[/\\]+", "", u).replace("\\", "/")
    elif re.match(r"(?i)https?:", u):
        u = u.replace("\\", "/")
        u = re.sub(r"(?i)^(https?):/*", r"\1://", u)
    try:
        parts = urllib.parse.urlsplit(u)
        port = parts.port
    except ValueError:
        return False
    if parts.scheme.casefold() not in ("http", "https"):
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    host = _canonical_host(parts.hostname or "")
    if host is None:
        return False
    return (host.startswith("[") or "." in host
            or host == "localhost")


@functools.lru_cache(maxsize=8192)
def _norm_topic_cached(t):
    return _norm_word(t).strip("/")


def norm_topic(t):
    t = str(t or "")
    return _norm_topic_cached(t) if len(t) <= 512 else _norm_word(t).strip("/")


@functools.lru_cache(maxsize=8192)
def _norm_path_cached(p):
    return _norm_path_uncached(p)


def norm_path(p):
    p = str(p or "")
    return _norm_path_cached(p) if len(p) <= 512 else _norm_path_uncached(p)


def _norm_path_uncached(p):
    """Ruta normalizada: sin ./, barras unificadas, sin barra final,
    segmentos . resueltos, minusculas (matching insensible a caso)."""
    p = unicodedata.normalize(
        "NFC", _strip_format(p)).strip().replace("\\", "/")
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            # Tras un segmento glob, .. no se resuelve: ** puede
            # casar cero o varios directorios y * puede casar '.';
            # hacer pop inventaba una ruta distinta de la real y
            # dos reservas solapadas coexistian (z13 F1).
            # validate_pattern lo rechaza al registrar; aqui se
            # conserva literal como defensa para legado/eventos.
            if parts and parts[-1] != ".." \
                    and not _has_glob(parts[-1]):
                parts.pop()
            else:
                parts.append(seg)
        else:
            parts.append(seg)
    return "/".join(parts).casefold()


def norm_topics(topics):
    return sorted({norm_topic(t) for t in topics if norm_topic(t)})


def norm_files(files):
    return sorted({norm_path(f) for f in files if norm_path(f)})


# 708: clases POSIX [[:alpha:]] dentro de una clase glob. Antes
# se parseaban como clase "[:alpha:" + ']' literal: el patron se
# aceptaba, no casaba src/a.py y la reserva coexistia sin
# proteccion. Intervalos ASCII + letras Latin-1 (ñ, á...); la
# gramatica compara en casefold, asi que upper/lower casan
# ambas cajas (como [A-Z] ya casaba a.py). Misma tabla en
# enjambre.py: mantener en sincro.
_POSIX_CLASSES = {
    "alnum": ((48, 57), (65, 90), (97, 122), (192, 214),
              (216, 246), (248, 255)),
    "alpha": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "ascii": ((0, 127),),
    "blank": ((9, 9), (32, 32)),
    "cntrl": ((0, 31), (127, 127)),
    "digit": ((48, 57),),
    "graph": ((33, 126), (161, 255)),
    "lower": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "print": ((32, 126), (161, 255)),
    "punct": ((33, 47), (58, 64), (91, 96), (123, 126),
              (161, 191), (215, 215), (247, 247)),
    "space": ((9, 13), (32, 32)),
    "upper": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "word": ((48, 57), (65, 90), (95, 95), (97, 122),
             (192, 214), (216, 246), (248, 255)),
    "xdigit": ((48, 57), (65, 70), (97, 102)),
}
_POSIX_RE = re.compile(r"\[:([a-z]+):\]")


def _fin_clase(pattern, i):
    """Indice del ']' que cierra la clase que abre en i, o -1.
    Salta trozos POSIX [:nombre:] (su ']' no cierra la clase
    externa: [[:alpha:]] cierra en el segundo ']')."""
    n = len(pattern)
    j = i + 1
    if j < n and pattern[j] in "!^":
        j += 1
    if j < n and pattern[j] == "]":
        j += 1
    while j < n:
        m = _POSIX_RE.match(pattern, j)
        if m:
            j = m.end()
            continue
        if pattern[j] == "]":
            return j
        j += 1
    return -1


def _glob_tokens(pattern, kind="file"):
    """Tokens glob unificados para match y overlap (misma gramatica):
    ('lit',c) ('any',) ? sin cruzar / en rutas, ('star',) * sin
    cruzar /, ('globstar',) ** cruzando / tambien dentro de segmento
    (a**b, src/**.py), ('globstar_slash',) **/ = cero+ directorios,
    ('slash_globstar',) /** final = el directorio y todo debajo,
    ('class',neg,intervalos) clase que NUNCA casa / en rutas
    ([!a] y [^a] niegan y no cruzan directorios; [/] explicito
    se rechaza al validar).
    ] inicial en clase es literal incluido en el cuerpo ([]a] casa
    ] y a; [!]a] niega ambos). Rangos como intervalos: [a-Ω] no se
    degrada. Clase invalida legada ([z-a]) = literales."""
    if kind == "file":
        # Segmentos ** consecutivos son uno solo (478): src/**/**
        # = src/** y **/** = **; sin colapsar, el par
        # globstar_slash+slash_globstar exigia una segunda barra
        # y dos reservas solapadas coexistian.
        pattern = re.sub(r"(^|/)(?:\*\*/)+", r"\1**/", pattern)
        pattern = re.sub(r"(^|/)\*\*(?:/\*\*)+$", r"\1**", pattern)
    toks, i, n = [], 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                if pattern[i:i + 3] == "**/" and kind == "file":
                    toks.append(("globstar_slash",))
                    toks.append(("globstar_slash_mid",)); i += 3
                elif kind == "file" and i > 0 and pattern[i - 1] == "/" \
                        and i + 2 == n:
                    if toks and toks[-1] == ("lit", "/"):
                        toks.pop()
                    toks.append(("slash_globstar",))
                    toks.append(("slash_globstar_mid",)); i += 2
                else:
                    toks.append(("globstar",)); i += 2
            else:
                toks.append(("star",)); i += 1
        elif c == "?":
            toks.append(("any",)); i += 1
        elif c == "[":
            j = _fin_clase(pattern, i)
            neg = i + 1 < n and pattern[i + 1] in "!^"
            if j < 0:
                toks.append(("lit", c)); i += 1
                continue
            body = pattern[i + 1 + (1 if neg else 0):j]
            intervals, k, valid = [], 0, bool(body)
            while k < len(body):
                m = _POSIX_RE.match(body, k)
                if m:
                    if m.group(1) not in _POSIX_CLASSES:
                        valid = False
                        break
                    intervals.extend(_POSIX_CLASSES[m.group(1)])
                    k = m.end()
                elif k + 2 < len(body) and body[k + 1] == "-":
                    lo, hi = ord(body[k]), ord(body[k + 2])
                    if hi < lo:
                        valid = False
                        break
                    intervals.append((lo, hi)); k += 3
                else:
                    intervals.append((ord(body[k]), ord(body[k])))
                    k += 1
            if valid and intervals:
                toks.append(("class", neg, tuple(intervals)))
            else:
                toks.extend(("lit", ch) for ch in pattern[i:j + 1])
            i = j + 1
        else:
            toks.append(("lit", c)); i += 1
    return toks


def _has_glob(p):
    return any(c in p for c in "*?[")


def validate_pattern(pattern, kind="file"):
    """Patron aceptable al registrarlo (reserva/suscripcion/evento):
    cotas de longitud/segmentos/estrellas (sin ReDoS ni overlap
    explosivo), clase invalida [z-a] y clase con / explicito se
    rechazan aqui, no envenenan la pizarra para otros agentes."""
    if len(str(pattern or "")) > 4096:
        raise SystemExit(
            f"patron demasiado largo: {len(str(pattern))} caracteres"
            f" (max {MAX_PATTERN_CHARS})")
    if kind == "file":
        # Fail-closed (z13 F1/F7): '..' tras segmento glob no tiene
        # resolucion unica (** = cero+ directorios) y las llaves
        # {a,b} no se expanden (csv las partiria en zonas falsas).
        raw = unicodedata.normalize(
            "NFC", _strip_format(pattern)).strip().replace("\\", "/")
        if "{" in raw or "}" in raw:
            raise SystemExit(
                f"patron invalido: {pattern!r} (sin expansion de"
                " llaves {a,b}; lista cada patron por separado)")
        seen_glob = False
        for seg in raw.split("/"):
            if seg == ".." and seen_glob:
                raise SystemExit(
                    f"patron invalido: {pattern!r} ('..' tras un"
                    " segmento glob no se resuelve de forma unica;"
                    " escribe la ruta final sin '..')")
            if _has_glob(seg):
                seen_glob = True
    p = norm_path(pattern) if kind == "file" else norm_topic(pattern)
    if len(p) > MAX_PATTERN_CHARS:
        raise SystemExit(
            f"patron demasiado largo: {len(p)} caracteres"
            f" (max {MAX_PATTERN_CHARS})")
    if kind == "file" and p.count("/") + 1 > MAX_PATTERN_SEGMENTS:
        raise SystemExit(
            f"patron con demasiados segmentos: {p.count('/') + 1}"
            f" (max {MAX_PATTERN_SEGMENTS})")
    toks = _glob_tokens(p, kind)
    stars = sum(1 for t in toks if t[0] in (
        "star", "globstar", "globstar_slash", "slash_globstar"))
    if stars > MAX_PATTERN_STARS:
        raise SystemExit(
            f"patron con demasiadas estrellas: {stars}"
            f" (max {MAX_PATTERN_STARS})")
    i, n = 0, len(p)
    while i < n:
        if p[i] != "[":
            i += 1
            continue
        neg = i + 1 < n and p[i + 1] in "!^"  # F7: [^a] niega
        j = _fin_clase(p, i)  # 708: salta [:posix:]
        if j < 0:
            # 702: '[!]', '[^]' y '[]' sin otro ']' son una clase
            # vacia pretendida, no un literal: con la gramatica
            # (']' inicial es literal del cuerpo) quedaban como
            # literales que no casan casi nada y la reserva
            # coexistia sin proteccion ni aviso. Se rechaza con
            # la forma valida; '[]a]'/'[!]a]'/'[]]' si cierran
            # (cuerpo ']a'/']') y un '[' suelto sigue literal.
            if p[i + 1:i + 3] in ("!]", "^]") or \
                    p[i + 1:i + 2] == "]":
                raise SystemExit(
                    f"patron invalido: {pattern!r} (clase vacia"
                    " '[!]'/'[^]'/'[]' no casa nada; escribe la"
                    " clase con contenido, p. ej. '[^a]' o '[]a]')")
            break  # '[' sin cerrar: literal
        body = p[i + 1 + (1 if neg else 0):j]
        if "/" in body and not neg:
            # [/] o [./] explicitamente cruzando /: la clase no casa
            # / en rutas; se rechaza en vez de patron muerto. En
            # clase negada [!/] es legitimo: nunca casa / (499).
            if kind == "file":
                raise SystemExit(
                    f"patron invalido: {pattern!r} (la clase [{body}]"
                    " no puede casar /; usa ** para cruzar directorios)")
        k = 0
        while k < len(body):
            m = _POSIX_RE.match(body, k)
            if m:
                # 708: POSIX conocida casa (ver _POSIX_CLASSES);
                # desconocida seria patron muerto en silencio.
                if m.group(1) not in _POSIX_CLASSES:
                    raise SystemExit(
                        f"patron invalido: {pattern!r} (clase POSIX"
                        f" desconocida [:{m.group(1)}:]; validas: "
                        + ", ".join(sorted(_POSIX_CLASSES)) + ")")
                k = m.end()
            elif k + 2 < len(body) and body[k + 1] == "-":
                if ord(body[k]) > ord(body[k + 2]):
                    raise SystemExit(
                        f"patron invalido: {pattern!r} (rango de clase"
                        f" invertido [{body}])")
                if kind == "file" and not neg \
                        and ord(body[k]) <= ord("/") \
                        <= ord(body[k + 2]) and body[k] != "/":
                    raise SystemExit(
                        f"patron invalido: {pattern!r} (el rango"
                        f" [{body}] incluye /; la clase no cruza /)")
                k += 3
            else:
                k += 1
        i = j + 1
    return p


def validate_patterns(patterns, kind="file"):
    for p in patterns:
        validate_pattern(p, kind)


def _token_matches(tok, ch, kind="file"):
    kind_tok = tok[0]
    if kind_tok == "lit":
        return tok[1] == ch
    if kind_tok == "any":
        return kind == "topic" or ch != "/"
    if kind_tok == "star":
        return kind == "topic" or ch != "/"
    if kind_tok in ("globstar", "globstar_slash", "slash_globstar"):
        return True
    if kind_tok == "class":
        if kind == "file" and ch == "/":
            return False
        inside = any(lo <= ord(ch) <= hi for lo, hi in tok[2])
        return inside != tok[1]
    return False


_EPSILON_TOKENS = {"star", "globstar"}


def _closure(states, toks):
    out = set(states)
    stack = list(states)
    while stack:
        i = stack.pop()
        if i >= len(toks):
            continue
        t = toks[i][0]
        nxt = None
        if t in _EPSILON_TOKENS or t == "slash_globstar_mid":
            nxt = i + 1
        elif t in ("globstar_slash", "slash_globstar"):
            nxt = i + 2  # saltar el par entero (cero directorios)
        if nxt is not None and nxt not in out:
            out.add(nxt); stack.append(nxt)
    return frozenset(out)


def _advance(states, toks, ch, kind="file"):
    """Un paso del NFA: las estrellas consumen quedandose, el resto
    avanza. globstar_slash/slash_globstar consumen cualquier cosa
    (su semantica de / opcional vive en la clausura epsilon mas el
    consumo libre: **/a casa a y x/a; a/** casa a y a/b)."""
    nxt = set()
    for i in states:
        if i >= len(toks):
            continue
        tok = toks[i]
        t = tok[0]
        if t == "globstar_slash":
            nxt.add(i + 1)  # entra en el tramo .*/ obligatorio
        elif t == "globstar_slash_mid":
            nxt.add(i)
            if ch == "/":
                nxt.add(i + 1)
        elif t == "slash_globstar":
            if ch == "/":
                nxt.add(i + 1)
        elif t == "slash_globstar_mid":
            nxt.add(i)
        elif t in _EPSILON_TOKENS:
            if _token_matches(tok, ch, kind):
                nxt.add(i)
        elif _token_matches(tok, ch, kind):
            nxt.add(i + 1)
    return _closure(nxt, toks) if nxt else frozenset()


def _nfa_match(toks, value, kind="file"):
    """Matching DP/NFA sin backtracking: O(tokens x len), un patron
    *a repetido no cuelga publish ajeno."""
    states = _closure({0}, toks)
    for ch in value:
        states = _advance(states, toks, ch, kind)
        if not states:
            return False
    return len(toks) in states


@functools.lru_cache(maxsize=8192)
def pattern_match(pattern, value, kind="file"):
    """Direccion unica patron->valor (NO simetrico). Un patron sin glob
    que es directorio casa con todo lo que cuelga de el; un valor que es
    directorio casa con patrones que cuelgan de el."""
    if kind == "file":
        pattern, value = norm_path(pattern), norm_path(value)
    else:
        pattern, value = norm_topic(pattern), norm_topic(value)
    if not pattern or not value:
        return False
    if pattern == value:
        return True
    if not _has_glob(pattern):
        return value.startswith(pattern + "/")
    if _nfa_match(_glob_tokens(pattern, kind), value, kind):
        return True
    if kind == "file" and not _has_glob(value):
        return patterns_overlap(pattern, value)
    return False


def match_any(patterns, values, kind="file"):
    return any(pattern_match(p, v, kind) for p in patterns for v in values)


@functools.lru_cache(maxsize=8192)
def patterns_overlap(p1, p2):
    """Solape entre dos patrones de ruta con la MISMA gramatica que
    pattern_match: existe una ruta que casa ambos, contando que un
    literal es tambien directorio ('src' solapa con '*/a.py').
    NFA producto sobre la cadena entera: ** dentro de segmento y
    clases se comportan igual que en el match. Representantes por
    fronteras de intervalos de clase (sin expandir rangos)."""
    a, b = norm_path(p1), norm_path(p2)
    if not a or not b:
        return False
    if a == b:
        return True
    if not _has_glob(a):
        a = a + "/**"
    if not _has_glob(b):
        b = b + "/**"
    ta, tb = _glob_tokens(a), _glob_tokens(b)
    # Patron legado enorme ya guardado: conservador (conflicto) en
    # vez de explotar (527); los nuevos se acotan al validar
    # (8 estrellas/256 chars), asi que fuera de cotas no se exige
    # exactitud: >32 estrellas, o >8 estrellas con >160 tokens, o
    # >512 tokens = True conservador, nunca falso negativo.
    def _stars(toks):
        return sum(1 for tok in toks if tok[0] in (
            "star", "globstar", "globstar_slash", "slash_globstar",
            "globstar_slash_mid", "slash_globstar_mid"))
    if (_stars(ta) > 32 or _stars(tb) > 32
            or (_stars(ta) > 8 and len(ta) > 160)
            or (_stars(tb) > 8 and len(tb) > 160)
            or len(ta) > 512 or len(tb) > 512):
        return True
    reps = {"/"}
    intervals = []
    for tok in ta + tb:
        if tok[0] == "lit":
            reps.add(tok[1])
        elif tok[0] == "class":
            intervals.extend(tok[2])
            for lo, hi in tok[2]:
                # Fronteras en todo el rango Unicode valido (z13
                # F2: el techo 0x2FFFF/suelo 0x20 dejaba clases
                # altas/de control sin representante = falso
                # negativo). Surrogados fuera: no son nombre UTF-8.
                for cp in (lo - 1, lo, hi, hi + 1):
                    if 0 <= cp <= 0x10FFFF and chr(cp) != "/" \
                            and not 0xD800 <= cp <= 0xDFFF:
                        reps.add(chr(cp))
    # 'other': caracter fuera de todo intervalo y de los literales,
    # para representar la region exterior a las clases.
    other = None
    cp = 0xE000
    while cp <= 0x10FFFF:
        jump = [hi + 1 for lo, hi in intervals if lo <= cp <= hi]
        if jump:
            cp = max(jump)
            continue
        if chr(cp) not in reps and chr(cp) != "/":
            other = chr(cp)
            break
        cp += 1
    if other is None:  # clases cubren todo: cualquier frontera vale
        other = "\ue000"
    reps.add(other)
    # NFA producto con estados como bitmask (498): la version con
    # conjuntos tardaba 24s en un patron legado *a x100; con
    # mascaras precalculadas por representante es ordenes mas
    # rapida, y un presupuesto de estados acota el resto: si se
    # agota devuelve conservador True (conflicto), nunca un falso
    # negativo que deje pasar dos reservas solapadas.
    def masks(toks):
        eps1 = eps2 = 0
        adv = {ch: 0 for ch in reps}
        stay = {ch: 0 for ch in reps}
        for i, tok in enumerate(toks):
            bit = 1 << i
            if tok[0] in ("star", "globstar", "slash_globstar_mid"):
                eps1 |= bit
            if tok[0] in ("globstar_slash", "slash_globstar"):
                eps2 |= bit
            for ch in reps:
                if tok[0] == "globstar_slash":
                    adv[ch] |= bit
                elif tok[0] == "globstar_slash_mid":
                    stay[ch] |= bit
                    if ch == "/":
                        adv[ch] |= bit
                elif tok[0] == "slash_globstar":
                    if ch == "/":
                        adv[ch] |= bit
                elif tok[0] == "slash_globstar_mid":
                    stay[ch] |= bit
                elif tok[0] in _EPSILON_TOKENS:
                    if _token_matches(tok, ch):
                        stay[ch] |= bit
                elif _token_matches(tok, ch):
                    adv[ch] |= bit
        return eps1, eps2, adv, stay

    def closure(mask, eps1, eps2):
        while True:
            grown = mask | ((mask & eps1) << 1) | ((mask & eps2) << 2)
            if grown == mask:
                return mask
            mask = grown

    ea, eb = masks(ta), masks(tb)
    start = (closure(1, ea[0], ea[1]), closure(1, eb[0], eb[1]))
    accept_a, accept_b = 1 << len(ta), 1 << len(tb)
    seen, stack = {start}, [start]
    budget = 12000
    while stack:
        sa, sb = stack.pop()
        if sa & accept_a and sb & accept_b:
            return True
        if len(seen) > budget:
            return True  # conservador: conflicto, nunca falso negativo
        for ch in reps:
            na = closure(((sa & ea[2][ch]) << 1) | (sa & ea[3][ch]),
                         ea[0], ea[1])
            if not na:
                continue
            nb = closure(((sb & eb[2][ch]) << 1) | (sb & eb[3][ch]),
                         eb[0], eb[1])
            if not nb:
                continue
            state = (na, nb)
            if state not in seen:
                seen.add(state); stack.append(state)
    return False


@functools.lru_cache(maxsize=8192)
def _literal_segments(pattern):
    segs = []
    for seg in norm_path(pattern).split("/"):
        if _has_glob(seg):
            break
        segs.append(seg)
    return tuple(segs)


@functools.lru_cache(maxsize=8192)
def _pattern_shape(pattern):
    """Forma para el prefiltro de solape (678): prefijo/sufijo
    literal, segmentos anclados al inicio/fin y conteo minimo/
    exacto de segmentos. Un literal es tambien directorio
    (literal/**): ancla inicio, no fin, sin maximo."""
    p = norm_path(pattern)
    segs = tuple(p.split("/")) if p else ()
    glob = _has_glob(p)
    first_meta = min((p.find(c) for c in "*?[" if c in p),
                     default=len(p))
    prefix = p[:first_meta]
    suffix = None
    if glob:
        last_meta = max(p.rfind(c) for c in "*?[")
        # ']' de clase tambien es meta: el sufijo literal empieza
        # tras el ultimo meta de cualquier tipo.
        last_meta = max(last_meta, p.rfind("]"))
        suffix = p[last_meta + 1:]
    barriers = [i for i, seg in enumerate(segs) if "**" in seg]
    if not glob:
        start, end, exact, minimum = segs, (), None, len(segs)
    elif not barriers:
        start, end, exact, minimum = segs, segs, len(segs), len(segs)
    else:
        start = segs[:barriers[0]]
        end = segs[barriers[-1] + 1:]
        exact = None
        minimum = sum(1 for seg in segs if seg != "**")
    return (p, glob, prefix, suffix, segs, start, end, exact, minimum)


def _segment_may_overlap(a, b):
    if not _has_glob(a) and not _has_glob(b):
        return a == b
    if not _has_glob(a):
        return _nfa_match(_glob_tokens(b), a)
    if not _has_glob(b):
        return _nfa_match(_glob_tokens(a), b)
    # Ambos glob en el segmento: prefijo/sufijo literal compatibles.
    for x, y in ((a, b), (b, a)):
        pre_x = re.split(r"[*?\[]", x, maxsplit=1)[0]
        pre_y = re.split(r"[*?\[]", y, maxsplit=1)[0]
        if not (pre_x.startswith(pre_y) or pre_y.startswith(pre_x)):
            return False
        suf_x = re.split(r"[*?\[\]]", x)[-1]
        suf_y = re.split(r"[*?\[\]]", y)[-1]
        if not (suf_x.endswith(suf_y) or suf_y.endswith(suf_x)):
            return False
    return True


def _patterns_may_overlap(p1, p2):
    """Prefiltro sano (sin falsos negativos) antes del NFA producto
    (678): antes solo miraba segmentos literales iniciales, asi un
    glob inicial ('**/*.py') pagaba el NFA contra 2000 reservas
    bajo el write-lock (1,44 s CPU; 128 patrones = minutos).
    Ahora: prefijo literal de caracteres, sufijo literal (solo
    patrones glob: un literal-directorio no tiene sufijo fijo),
    segmentos anclados inicio/fin y conteo de segmentos."""
    a = _pattern_shape(p1)
    b = _pattern_shape(p2)
    if not a[0] or not b[0]:
        return False
    if not (a[2].startswith(b[2]) or b[2].startswith(a[2])):
        return False
    if a[3] is not None and b[3] is not None and not (
            a[3].endswith(b[3]) or b[3].endswith(a[3])):
        return False
    if a[7] is not None and b[7] is not None and a[7] != b[7]:
        return False
    if a[7] is not None and a[7] < b[8]:
        return False
    if b[7] is not None and b[7] < a[8]:
        return False
    for x, y in zip(a[5], b[5]):
        if not _segment_may_overlap(x, y):
            return False
    for x, y in zip(reversed(a[6]), reversed(b[6])):
        if not _segment_may_overlap(x, y):
            return False
    # Anclas de inicio contra el patron exacto ajeno en su posicion
    # (y viceversa): el segmento i de un exacto es fijo.
    for shape, other in ((a, b), (b, a)):
        if other[7] is not None:
            for i, seg in enumerate(shape[5]):
                if i < len(other[4]) and not _segment_may_overlap(
                        seg, other[4][i]):
                    return False
            for i, seg in enumerate(reversed(shape[6])):
                pos = other[7] - 1 - i
                if pos >= 0 and not _segment_may_overlap(
                        seg, other[4][pos]):
                    return False
    return True




def _overlap(p1, p2):
    return _patterns_may_overlap(p1, p2) and patterns_overlap(p1, p2)

def _tables(db):
    return {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(db, table):
    return [r[1] for r in db.execute(f"PRAGMA table_info({table})")]


def _superseded_by_vigente(db, run_id=None):
    """Seqs superados por un evento vigente (no rechazado). Si el
    superseding se rechaza, el original resucita: deja de estar aqui."""
    # UNION de dos seeks (run_id=? / IS NULL) en vez de OR, que
    # escaneaba el run entero (514); el indice parcial de
    # supersedes acota a eventos que superan a otro.
    if run_id is None:
        q = ("SELECT supersedes FROM events"
             " WHERE supersedes IS NOT NULL AND status<>'rejected'")
        return {r[0] for r in db.execute(q)}
    q = ("SELECT supersedes FROM events WHERE supersedes IS NOT NULL"
         " AND status<>'rejected' AND run_id=?"
         " UNION SELECT supersedes FROM events"
         " WHERE supersedes IS NOT NULL AND status<>'rejected'"
         " AND run_id IS NULL")
    return {r[0] for r in db.execute(q, (run_id,))}


def _subscriptions(db):
    """676: desde el JSON de agents (201 filas) + solo since_seq>0,
    no 201x32 filas de agent_topics/files por publish/connect. La
    deriva JSON<->tablas la detecta _reconcile_needed al conectar y
    _migrate la sincroniza antes de backfill; aqui ambas fuentes ya
    coinciden (si no, manda el JSON, que es lo que ve el agente)."""
    subs = {}
    for ag in db.execute(
            "SELECT name,status,backfill_from_seq,topics,files"
            " FROM agents"):
        topics = jlist(ag["topics"])
        files = jlist(ag["files"])
        subs[ag["name"]] = {"status": ag["status"], "topics": topics,
                            "files": files,
                            "topic_since": {t: 0 for t in topics},
                            "file_since": {f: 0 for f in files},
                            "backfill_from": ag["backfill_from_seq"] or 0}
    for r in db.execute(
            "SELECT agent,topic,since_seq FROM agent_topics"
            " WHERE since_seq>0"):
        sub = subs.get(r["agent"])
        if sub is not None and r["topic"] in sub["topic_since"]:
            sub["topic_since"][r["topic"]] = r["since_seq"] or 0
    for r in db.execute(
            "SELECT agent,pattern,since_seq FROM agent_files"
            " WHERE since_seq>0"):
        sub = subs.get(r["agent"])
        if sub is not None and r["pattern"] in sub["file_since"]:
            sub["file_since"][r["pattern"]] = r["since_seq"] or 0
    return subs


def _event_recipients(db, e, subs, ignore_backfill_from=False):
    """Destinatarios que deberia tener un evento ya publicado, segun su
    routing registrado (meta._board) o, en legado, suscripciones.
    Solo agentes activos; el backfill respeta since_seq de cada
    suscripcion y backfill_from_seq del agente (done reactivado)."""
    meta = meta_of(e)
    routing = (meta.get("_board") or {}) if isinstance(
        meta.get("_board"), dict) else {}
    explicit = routing.get("recipients")
    if explicit is not None:
        if not isinstance(explicit, list):
            return set()  # legado/manipulado: fail-closed, no substring
        # Manda delivered_to registrado al publicar (z03 F4): un
        # destinatario planned/done al que publish dijo "no se le
        # entrega" no hereda deuda de ack al activarse. Legado sin
        # delivered_to: recipients crudos.
        delivered = routing.get("delivered_to")
        base = delivered if isinstance(delivered, list) else explicit
        return {r for r in base if isinstance(r, str)
                and r in subs and r != e["author"]
                and subs[r]["status"] == "active"
                and (ignore_backfill_from
                     or e["seq"] > subs[r]["backfill_from"])}
    if e["severity"] == "info":
        return set()
    topics, files = jlist(e["topics"]), jlist(e["files"])
    if e["severity"] == "important" and not topics and not files:
        # F0: important sin destinatario ni zona se degrada a info
        # al publicar; el historico equivalente no crea entregas
        # nuevas en backfill/migracion (las ya creadas no se tocan).
        # Critical sin zona sigue broadcast intacto.
        return set()
    out = set()
    # 679: indice de suscripciones literales (backfill/migracion
    # sobre 60k eventos x 201 agentes x 32 topics era el grueso de
    # _migrate). Solo candidatos: topic literal exacto, patrones
    # glob de topic, agentes con files (si el evento trae files) o
    # broadcast. El resto ni se evalua; semantica identica porque
    # pattern_match topic literal solo casa el valor exacto
    # normalizado (o bajo su jerarquia: 'a' casa 'a/b').
    candidates = None
    index = subs.get("_index") if isinstance(subs, dict) else None
    if index is not None and (topics or files):
        candidates = set(index["glob_topic_agents"])
        for t in topics:
            nt = norm_topic(t)
            candidates.update(index["topic_exact"].get(nt, ()))
            # Patron literal 'a' casa valores 'a/b': prefijos.
            parts = nt.split("/")
            for i in range(1, len(parts)):
                candidates.update(
                    index["topic_exact"].get("/".join(parts[:i]), ()))
        if files:
            candidates.update(index["file_agents"])
    for name, s in subs.items():
        if name == "_index":
            continue
        if candidates is not None and name not in candidates:
            continue
        if name == e["author"] or s["status"] != "active":
            continue
        if e["seq"] <= s["backfill_from"] \
                and not ignore_backfill_from:
            continue
        if not topics and not files:
            out.add(name)
            continue
        topic_hit = any(
            pattern_match(p, t, "topic")
            and e["seq"] > s["topic_since"].get(p, 0)
            for p in s["topics"] for t in topics)
        file_hit = any(
            (_overlap(p, f) if _has_glob(f)
             else pattern_match(p, f))
            and e["seq"] > s["file_since"].get(p, 0)
            for p in s["files"] for f in files)
        if topic_hit or file_hit:
            out.add(name)
    return out


def _backfill_deliveries(db, only_agent=None,
                         historical_unresolved=False):
    """Entregas que faltan SOLO del run vigente. Idempotente.
    Con only_agent (claim/agent/wait/reclaim) el trabajo es solo
    de ese agente: suscripciones filtradas, eventos desde su
    backfill_from_seq y NOT EXISTS de entrega ya creada (indice
    unico), asi repetir claim sobre historial enorme no re-escanea
    ni recalcula destinatarios de los demas bajo el write-lock.
    Sin only_agent (migracion) se reconcilia todo el run."""
    run = db.execute("SELECT run_id FROM run WHERE id=1").fetchone()
    rid = run["run_id"] if run else None
    subs = _subscriptions(db)
    if only_agent is not None:
        if only_agent not in subs:
            return 0
        subs = {only_agent: subs[only_agent]}
    else:
        topic_exact, glob_topic_agents, file_agents = {}, set(), set()
        for name, sub in subs.items():
            for pat in sub["topics"]:
                if _has_glob(pat):
                    glob_topic_agents.add(name)
                else:
                    topic_exact.setdefault(norm_topic(pat),
                                           set()).add(name)
            if sub["files"]:
                file_agents.add(name)
        subs["_index"] = {"topic_exact": topic_exact,
                          "glob_topic_agents": glob_topic_agents,
                          "file_agents": file_agents}
    superseded = _superseded_by_vigente(db, rid)
    floor = subs[only_agent]["backfill_from"] if only_agent else 0
    # 577: agente nuevo no hereda deuda historica ya ack-eada por
    # el equipo: de antes de su registro solo critical o
    # important aun sin ack de nadie (salvo eso, desde registro).
    query_floor = 0 if historical_unresolved else floor
    q = ("SELECT * FROM events WHERE status<>'rejected' AND seq>?"
         " AND (run_id IS NULL OR run_id=?)"
         " AND (severity IN ('important','critical')"
         " OR meta LIKE '%\"recipients\"%')")
    params = [query_floor, rid]
    if only_agent:
        q += (" AND author<>? AND NOT EXISTS(SELECT 1 FROM deliveries d"
              " WHERE d.event_seq=events.seq AND d.recipient=?)")
        params += [only_agent, only_agent]
        # Prefiltro de candidatos en SQL: explicitos, broadcast y
        # prefijo literal de cada suscripcion. Si alguna suscripcion
        # empieza con glob no hay prefiltro sano y se escanea (con
        # pattern_match cacheado); el resto no trae el historial a
        # Python en cada claim.
        sub = subs[only_agent]
        clauses = ["meta LIKE '%\"recipients\"%'",
                   "(topics='[]' AND files='[]')"]
        prefilter = True
        for col, pats in (("topics", sub["topics"]),
                          ("files", sub["files"])):
            for pat in pats:
                static = re.split(r"[*?\[]", pat, maxsplit=1)[0]
                if not static:
                    prefilter = False
                    break
                esc = (static.replace("\\", "\\\\")
                       .replace("%", "\\%").replace("_", "\\_"))
                clauses.append(f"{col} LIKE ? ESCAPE '\\'")
                params.append(f'%"{esc}%')
            if not prefilter:
                break
        if prefilter:
            q += " AND (" + " OR ".join(clauses) + ")"
        else:
            params = params[:4]
    have = set() if only_agent else {(r[0], r[1]) for r in db.execute(
        "SELECT event_seq,recipient FROM deliveries WHERE event_seq>?",
        (floor,))}
    created = 0
    for e in db.execute(q + " ORDER BY seq", params).fetchall():
        if e["seq"] in superseded:
            continue
        historical = historical_unresolved and e["seq"] <= floor
        if historical:
            # 577 residual: critical historico ya ack-eado tampoco
            # es deuda del agente nuevo.
            if e["severity"] not in ("important", "critical") \
                    or db.execute(
                    "SELECT 1 FROM deliveries WHERE event_seq=?"
                    " AND ack_at IS NOT NULL AND COALESCE"
                    "(ack_impact,'') NOT IN"
                    " ('rechazado','superado','bloqueado')"
                    " LIMIT 1", (e["seq"],)).fetchone():
                continue
        for name in sorted(_event_recipients(
                db, e, subs, ignore_backfill_from=historical)):
            if (e["seq"], name) in have:
                continue
            cur = db.execute(
                "INSERT OR IGNORE INTO deliveries(event_seq,recipient,"
                "created_at) VALUES(?,?,?)", (e["seq"], name, now()))
            created += cur.rowcount
    return created

@functools.lru_cache(maxsize=4096)
def _subs_canonical(topics_text, files_text):
    """(topics, files) normalizados si el JSON ya es canonico
    (ordenado, normalizado, sin duplicados); None si hay deriva.
    Cacheado por texto: connect lo pide por agente y comando."""
    topics = jlist(topics_text)
    files = jlist(files_text)
    want_t = norm_topics(topics)
    want_f = norm_files(files)
    if topics != want_t or files != want_f:
        return None
    return (tuple(want_t), tuple(want_f))


def _reconcile_needed(db):
    """Deriva barata de versiones mezcladas. La parte cara (entregas
    perdidas) solo mira eventos posteriores al watermark
    run.reconciled_seq: una version vieja que publique no lo avanza,
    asi que sus eventos se reconcilian al conectar; el historial ya
    reconciliado no se reescanea en cada comando."""
    try:
        # 676: canonico cacheado por texto JSON (los agentes
        # comparten suscripciones y cada connect revalidaba
        # 201x32 normas) y deriva JSON<->tablas por GROUP_CONCAT
        # (201 filas agregadas en C, no 12.864 filas a Python ni
        # json_each con NOT IN por elemento: 132 ms/connect).
        want_by_agent = {}
        for ag in db.execute("SELECT name,topics,files FROM agents"):
            want = _subs_canonical(ag["topics"], ag["files"])
            if want is None:
                return True
            want_by_agent[ag["name"]] = want
        for idx, table, key in ((0, "agent_topics", "topic"),
                                (1, "agent_files", "pattern")):
            seen = {}
            for r in db.execute(
                    f"SELECT agent, GROUP_CONCAT({key}, char(31))"
                    f" FROM {table} GROUP BY agent"):
                seen[r[0]] = set(r[1].split("\x1f")) if r[1] else set()
            for name, want in want_by_agent.items():
                if seen.get(name, set()) != set(want[idx]):
                    return True
            if set(seen) - set(want_by_agent):
                return True
        if db.execute(
                "SELECT 1 FROM agents ag WHERE ag.last_seen_seq>0 AND NOT"
                " EXISTS(SELECT 1 FROM agent_seen s WHERE s.agent=ag.name"
                " AND s.namespace='' AND"
                " s.last_seen_seq>=ag.last_seen_seq) LIMIT 1").fetchone():
            return True
        if db.execute("SELECT 1 FROM reservations WHERE expires_at IS NULL"
                      " LIMIT 1").fetchone():
            return True
        if db.execute("SELECT 1 FROM tasks WHERE status IN"
                      " ('running','blocked','review')"
                      " AND owner IS NOT NULL AND (lease_token IS NULL"
                      " OR lease_token='') LIMIT 1").fetchone():
            return True
        indexes = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        if "idx_deliveries_unique" not in indexes and db.execute(
                "SELECT 1 FROM deliveries GROUP BY event_seq,recipient"
                " HAVING COUNT(*)>1 LIMIT 1").fetchone():
            return True  # con el indice unico, duplicados imposibles
        if db.execute("SELECT 1 FROM events WHERE type='finding'"
                      " AND location_norm IS NULL LIMIT 1").fetchone():
            return True
        run = db.execute("SELECT run_id,reconciled_seq FROM run"
                         " WHERE id=1").fetchone()
        if not run:
            return False
        watermark = run["reconciled_seq"] or 0
        max_seq = db.execute("SELECT COALESCE(MAX(seq),0) FROM events"
                             ).fetchone()[0]
        if max_seq <= watermark:
            return False
        # Solo el tramo nuevo: entregas que falten ahi.
        subs = _subscriptions(db)
        superseded = _superseded_by_vigente(db, run["run_id"])
        have = {(r[0], r[1]) for r in db.execute(
            "SELECT event_seq,recipient FROM deliveries"
            " WHERE event_seq>?", (watermark,))}
        for e in db.execute(
                "SELECT * FROM events WHERE seq>? AND status<>'rejected'"
                " AND (run_id IS NULL OR run_id=?)"
                " AND (severity IN ('important','critical')"
                " OR meta LIKE '%\"recipients\"%')",
                (watermark, run["run_id"])):
            if e["seq"] in superseded:
                continue
            want = _event_recipients(db, e, subs)
            if any((e["seq"], name) not in have for name in want):
                return True
        # Sin entregas perdidas en el tramo: avanzar watermark es
        # escritura; se marca necesario solo si hay tramo grande o
        # deriva previa. Para no escribir en cada connect, el
        # watermark avanza en _migrate y en publish.
        return False
    except sqlite3.Error:
        return True


def _migration_schema_needed(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        return True
    if not SCHEMA_TABLES <= _tables(db):
        return True
    indexes = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    if not {name for name, _ in INDEXES} <= indexes:
        return True
    cols = {t: set(_cols(db, t)) for t in SCHEMA_TABLES}
    for table, col, _ddl in MIGRATION_COLUMNS:
        if col not in cols.get(table, set()):
            return True
    if _definition_gaps(db):
        return True
    return False


def _migration_needed(db):
    if _schema_cached(db, "migration_schema",
                      lambda: _migration_schema_needed(db)):
        return True
    # Reconcile cacheado por estado visible: data_version mueve
    # commits ajenos, total_changes las escrituras propias y
    # state_version/max_seq el avance del run. connect lo llama
    # dos veces (fuera y dentro de la txn) sin cambios entre medias.
    try:
        run = db.execute(
            "SELECT state_version,reconciled_seq FROM run WHERE id=1"
        ).fetchone()
        key = (db.execute("PRAGMA data_version").fetchone()[0],
               db.total_changes,
               tuple(run) if run else None,
               db.execute("SELECT COALESCE(MAX(seq),0) FROM events")
               .fetchone()[0])
    except sqlite3.Error:
        return _reconcile_needed(db)
    cached = getattr(db, "_reconcile_cache", None)
    if cached is not None and cached[0] == key:
        return cached[1]
    result = _reconcile_needed(db)
    try:
        db._reconcile_cache = (key, result)
    except (AttributeError, TypeError):
        pass
    return result


_FULL_SCHEMA = None


def _full_schema():
    """Tablas/columnas del esquema actual, derivadas de SCHEMA."""
    global _FULL_SCHEMA
    if _FULL_SCHEMA is None:
        mem = sqlite3.connect(":memory:")
        try:
            mem.executescript(SCHEMA)
            _FULL_SCHEMA = {t: set(_cols(mem, t)) for t in _tables(mem)}
        finally:
            mem.close()
    return _FULL_SCHEMA


# 676: validacion de esquema cacheada por huella de sqlite_master.
# _schema_problems/_schema_gaps/_is_board_schema son funcion pura
# del esquema (sql de objetos + user_version): misma huella, mismo
# resultado, sin 129 PRAGMA por connect. La huella se calcula con
# UNA consulta; en la conexion se reutiliza mientras schema_version
# y data_version no cambien (DDL propio o ajeno los mueve).
_SCHEMA_CACHE = {}


def _schema_fingerprint(db):
    try:
        key = (db.execute("PRAGMA schema_version").fetchone()[0],
               db.execute("PRAGMA data_version").fetchone()[0],
               db.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.Error:
        key = None
    cached = getattr(db, "_schema_fp", None)
    if key is not None and cached is not None and cached[0] == key:
        return cached[1]
    h = hashlib.sha256()
    h.update(repr(key).encode())
    for row in db.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master"
            " ORDER BY type,name"):
        h.update(repr(tuple(row)).encode())
    fp = h.hexdigest()
    try:
        db._schema_fp = (key, fp)
    except (AttributeError, TypeError):
        pass
    return fp


def _schema_cached(db, kind, compute):
    fp = _schema_fingerprint(db)
    hit = _SCHEMA_CACHE.get((kind, fp))
    if hit is None:
        if len(_SCHEMA_CACHE) > 128:
            _SCHEMA_CACHE.clear()
        hit = compute()
        _SCHEMA_CACHE[(kind, fp)] = hit
    return hit


def _schema_gaps_uncached(db):
    """(tablas que faltan, {tabla: columnas que faltan}) frente al
    esquema completo actual."""
    full = _full_schema()
    tables = _tables(db)
    missing_tables = sorted(set(full) - tables)
    missing_cols = {}
    for table, cols in full.items():
        if table in tables:
            miss = sorted(cols - set(_cols(db, table)))
            if miss:
                missing_cols[table] = miss
    return missing_tables, missing_cols


def _schema_gaps(db):
    return _schema_cached(db, "gaps", lambda: _schema_gaps_uncached(db))


def _legacy_migratable_gaps(db, version):
    """(migrable, miss_t, miss_c): uv==2 solo migra si faltan
    unicamente columnas post-791e8f0 y ninguna tabla; uv<2 es
    legado antiguo (core comprobado aparte) y migra aditivo;
    uv actual exige esquema completo."""
    miss_t, miss_c = _schema_gaps(db)
    if version < 2:
        # Legado migrable solo si el nucleo reconocible esta: sin
        # core no hay migracion posible y decir migrable era el
        # ok=true falso de integrity en pizarra inabrible (z23).
        return bool(_tables(db)) and _is_board_schema(db), miss_t, miss_c
    if version == 2:
        bad_cols = {(t, c) for t, cols in miss_c.items() for c in cols} \
            - LEGACY_MIGRATABLE_COLUMNS
        # v4+outbox aditivas: faltar solo esas tablas tambien
        # es legado (se crean vacias al migrar).
        return (set(miss_t) <= V4_TABLES and not bad_cols), \
            miss_t, miss_c
    if version == 3:
        # Pizarra v3 genuina: solo faltan las tablas v4/outbox
        # (y sus indices) y, si es pre-F0, las columnas aditivas
        # family/assigned_at/coordinator_epoch; cualquier otra
        # tabla/columna caida es esquema incompleto manipulado
        # y se rechaza.
        bad_cols = {(t, c) for t, cols in miss_c.items()
                    for c in cols} - {
            ("agents", "family"), ("tasks", "assigned_at"),
            ("run", "coordinator_epoch"),
            ("usage", "idempotency_key"),
            ("agents", "token_hash"),
            ("tasks", "cost_unknown_reason")}
        return (set(miss_t) <= V4_TABLES and not bad_cols), \
            miss_t, miss_c
    if version == 4:
        # v4 genuina: solo faltan hash/prev_hash de la cadena
        # (424, v5); cualquier otro hueco es manipulacion.
        bad_cols = {(t, c) for t, cols in miss_c.items()
                    for c in cols} - {("events", "hash"),
                                      ("events", "prev_hash")}
        return (not miss_t and not bad_cols), miss_t, miss_c
    if version == SCHEMA_VERSION:
        # Columna/tabla aditiva posterior a uv actual
        # (idempotency_key, F0 family/assigned_at/epoch/outbox):
        # su ausencia migra; cualquier otro hueco sigue rechazado.
        bad_cols = {(t, c) for t, cols in miss_c.items() for c in cols} \
            - {("usage", "idempotency_key"),
               ("agents", "token_hash"),
               ("tasks", "cost_unknown_reason"),
               ("agents", "family"), ("tasks", "assigned_at"),
               ("run", "coordinator_epoch")}
        return (set(miss_t) <= {"dispatch_outbox"}
                and not bad_cols), miss_t, miss_c
    return (not miss_t and not miss_c), miss_t, miss_c


def _is_board_schema_uncached(db):
    """True si es pizarra (legada o actual) o db vacia; False si es
    una db ajena con tablas que no son de pizarra."""
    tables = _tables(db)
    if not tables:
        return True
    for table, cols in CORE_COLUMNS.items():
        if table not in tables:
            return False
        if not cols <= set(_cols(db, table)):
            return False
    return True


def _is_board_schema(db):
    return _schema_cached(
        db, "is_board", lambda: _is_board_schema_uncached(db))


_EXPECTED_SCHEMA = None


def _index_semantics(db, table, name, unique, partial):
    cols, shape = [], []
    for r in db.execute(f"PRAGMA index_xinfo({name})"):
        if r[5]:  # key=1 (excluye rowid auxiliar)
            cols.append(r[2])
            shape.append((r[3], (r[4] or "BINARY").upper()))
    return (table, bool(unique), tuple(cols), bool(partial), tuple(shape))


def _norm_dflt(value):
    """DEFAULT normalizado para la huella (436): parentesis y
    formato numerico no son semantica; 'verified' si lo es."""
    if value is None:
        return None
    v = str(value).strip()
    while len(v) >= 2 and v[0] == "(" and v[-1] == ")":
        depth = 0
        wraps = True
        for i, c in enumerate(v):
            depth += (c == "(") - (c == ")")
            if depth == 0 and i < len(v) - 1:
                wraps = False
                break
        if not wraps:
            break
        v = v[1:-1].strip()
    if re.fullmatch(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?", v):
        return repr(float(v))
    if v.upper() in ("NULL",):
        return None
    if v.upper() in ("TRUE", "FALSE"):
        return "1.0" if v.upper() == "TRUE" else "0.0"
    if re.fullmatch(r"[A-Za-z_]+", v):
        return v.upper()
    return v


def _sql_code(sql):
    """CREATE TABLE sin literales, comentarios ni identificadores
    citados: las palabras clave de la huella (AUTOINCREMENT,
    DEFERRABLE, COLLATE) solo cuentan como codigo, no dentro de
    un DEFAULT '...' o un nombre citado (761)."""
    text = sql or ""
    text = re.sub(r"--[^\n]*", " ", text)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"'(?:[^']|'')*'", "''", text)
    text = re.sub(r'"(?:[^"]|"")*"', '""', text)
    text = re.sub(r"`[^`]*`", "``", text)
    text = re.sub(r"\[[^\]]*\]", "[]", text)
    return text


def _check_exprs(sql):
    """Expresiones CHECK de un CREATE TABLE, normalizadas."""
    out = []
    text = sql or ""
    for m in re.finditer(r"\bCHECK\s*\(", text, re.IGNORECASE):
        i = m.end()
        depth, j = 1, i
        while j < len(text) and depth:
            depth += (text[j] == "(") - (text[j] == ")")
            j += 1
        expr = text[i:j - 1] if depth == 0 else text[i:]
        expr = re.sub(r"\s+", "", expr).casefold()
        expr = expr.replace('"', "").replace("`", "") \
            .replace("[", "").replace("]", "")
        out.append(expr)
    return out


def _migration_col_variants():
    """(notnull, default) legitimos de columnas anadidas por
    ALTER en pizarras legadas: difieren del CREATE actual en
    columnas NOT NULL sin default (usage.ts DEFAULT '' al
    migrar) y la huella no debe declararlas envenenadas."""
    variants = {}
    for table, col, ddl in MIGRATION_COLUMNS:
        m = re.search(r"\bDEFAULT\s+(.+)$", ddl, re.IGNORECASE)
        variants.setdefault((table, col), set()).add((
            1 if re.search(r"\bNOT\s+NULL\b", ddl,
                           re.IGNORECASE) else 0,
            _norm_dflt(m.group(1)) if m else None))
    return variants


def _index_where(sql):
    """WHERE de un indice parcial normalizado (667: WHERE 0 no es
    el parcial esperado aunque partial=1 coincida)."""
    m = re.search(r"\bWHERE\b(.+)$", sql or "", re.IGNORECASE
                  | re.DOTALL)
    if not m:
        return None
    expr = re.sub(r"\s+", "", m.group(1)).casefold()
    return expr.replace('"', "").replace("`", "") \
        .replace("[", "").replace("]", "").rstrip(";")


def _expected_schema():
    """Huella semantica esperada derivada de SCHEMA+INDEXES.

    No se compara el sql literal de las tablas: una pizarra migrada
    con ALTER ADD COLUMN tiene otro orden/texto que una recien
    creada y es igual de valida. Se comparan objetos, columnas
    (nombre/tipo/pk/oculta/NOT NULL/DEFAULT, con variantes de
    migracion legada), CHECK/COLLATE del CREATE, FK con sus
    acciones e indices (tabla/unique/columnas)."""
    global _EXPECTED_SCHEMA
    if _EXPECTED_SCHEMA is None:
        mem = sqlite3.connect(":memory:")
        try:
            mem.executescript(SCHEMA)
            for _name, ddl in INDEXES:
                mem.execute(ddl)
            tables = {}
            for t in SCHEMA_TABLES:
                cols = {r[1]: ((r[2] or "").upper(), r[5], r[6],
                               r[3], _norm_dflt(r[4]))
                        for r in mem.execute(f"PRAGMA table_xinfo({t})")}
                fks = {(r[3], r[2], r[4]): (r[5], r[6], r[7]) for r in
                       mem.execute(f"PRAGMA foreign_key_list({t})")}
                sql = mem.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table'"
                    " AND name=?", (t,)).fetchone()[0]
                wr = [r[4] for r in mem.execute("PRAGMA table_list")
                      if r[1] == t][0]
                tables[t] = {"cols": cols, "fks": fks, "wr": wr,
                             "checks": set(_check_exprs(sql)),
                             "autoinc": bool(re.search(
                                 r"\bAUTOINCREMENT\b", _sql_code(sql),
                                 re.IGNORECASE)),
                             "sql": sql}
            indexes = {}
            index_where = {}
            for t in SCHEMA_TABLES:
                for r in mem.execute(f"PRAGMA index_list({t})"):
                    if not r[1].startswith("sqlite_"):
                        indexes[r[1]] = _index_semantics(
                            mem, t, r[1], r[2], r[4])
                        isql = mem.execute(
                            "SELECT sql FROM sqlite_master"
                            " WHERE type='index' AND name=?",
                            (r[1],)).fetchone()[0]
                        index_where[r[1]] = _index_where(isql)
            _EXPECTED_SCHEMA = {"tables": tables, "indexes": indexes,
                                "index_where": index_where}
        finally:
            mem.close()
    return _EXPECTED_SCHEMA


def _schema_problems_uncached(db):
    """Huella completa (665-667): objetos/definiciones fuera de la
    huella son envenenamiento (extra/bad: trigger/vista/tabla/indice
    extra, indice con semantica distinta -unico exacto; no unico
    solo vale prefijo legado de columnas con misma forma y mismo
    WHERE parcial-, columna extra/oculta/tipo/NOT NULL/DEFAULT
    distintos, CHECK/COLLATE ajenos, UNIQUE de columna, FK ajena,
    con acciones distintas o DEFERRABLE).
    FK/CHECK esperados AUSENTES no envenenan: son hueco migrable
    declarado (missing_fks/missing_checks) que la migracion
    reconstruye a la definicion exacta sin perder datos.
    AUTOINCREMENT ausente si envenena (666, ver _schema_poisoned).
    Integrity da no-ok los tres (una pizarra sin FK o sin
    AUTOINCREMENT no es integra aunque migre) y los
    datos huerfanos/reutilizables los caza _data_problems. FK de
    columna anadida por ALTER legado no se lista: su ausencia es
    el estado normal de una pizarra migrada antigua (la
    reconstruccion la anade cuando otro hueco la dispara).
    missing_indexes: hueco migrable listado (se recrea al abrir)."""
    exp = _expected_schema()
    problems = {"extra_objects": [], "bad_objects": [],
                "missing_indexes": [], "extra_columns": {},
                "missing_fks": [], "missing_autoincrement": [],
                "missing_checks": []}
    present_indexes = set()
    tables = _tables(db)
    index_sql = {r[0]: r[1] for r in db.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='index'")}
    for typ, name, tbl in db.execute(
            "SELECT type,name,tbl_name FROM sqlite_master"):
        if name.startswith("sqlite_"):
            continue
        if typ == "table":
            if name not in SCHEMA_TABLES:
                problems["extra_objects"].append(f"table:{name}")
        elif typ == "index":
            present_indexes.add(name)
            if name not in exp["indexes"]:
                problems["extra_objects"].append(f"index:{name}")
                continue
            want = exp["indexes"][name]
            rows = [r for r in db.execute(f"PRAGMA index_list({tbl})")
                    if r[1] == name]
            if not rows:
                problems["bad_objects"].append(f"index:{name}")
                continue
            got = _index_semantics(db, tbl, name, rows[0][2], rows[0][4])
            if want[1]:  # unico: definicion exacta
                bad = got != want
            else:  # no unico: prefijo legado, forma y WHERE exactos
                bad = (got[0] != want[0] or got[1] != want[1]
                       or not got[2] or None in got[2]
                       or want[2][:len(got[2])] != got[2]
                       or want[4][:len(got[4])] != got[4]
                       or got[3] != want[3])
            if _index_where(index_sql.get(name)) != \
                    exp["index_where"].get(name):
                bad = True
            if bad:
                problems["bad_objects"].append(f"index:{name}")
        else:  # view/trigger: la pizarra no tiene ninguno
            problems["extra_objects"].append(f"{typ}:{name}")
    problems["missing_indexes"] = sorted(
        set(exp["indexes"]) - present_indexes)
    wr_map = {r[1]: r[4] for r in db.execute("PRAGMA table_list")}
    variants = _migration_col_variants()
    migration_cols = {(t, c) for t, c, _d in MIGRATION_COLUMNS}
    table_sql = {r[0]: r[1] for r in db.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='table'")}
    for t in sorted(SCHEMA_TABLES & tables):
        want = exp["tables"][t]
        extra = []
        for r in db.execute(f"PRAGMA table_xinfo({t})"):
            col, typ, pk, hidden = r[1], (r[2] or "").upper(), r[5], r[6]
            if col not in want["cols"]:
                extra.append(col)
                continue
            w = want["cols"][col]
            nd = (r[3], _norm_dflt(r[4]))
            if hidden or typ != w[0] or pk != w[1] or (
                    nd != (w[3], w[4])
                    and nd not in variants.get((t, col), set())):
                problems["bad_objects"].append(f"column:{t}.{col}")
        if extra:
            problems["extra_columns"][t] = sorted(extra)
        got_checks = set(_check_exprs(table_sql.get(t)))
        for expr in got_checks:
            if expr not in want["checks"]:
                problems["bad_objects"].append(
                    f"check:{t}:{expr[:80]}")
        for expr in want["checks"] - got_checks:
            problems["missing_checks"].append(f"check:{t}:{expr[:80]}")
        code = _sql_code(table_sql.get(t))
        if want["autoinc"] and not re.search(
                r"\bAUTOINCREMENT\b", code, re.IGNORECASE):
            problems["missing_autoincrement"].append(t)
        # 761: DEFERRABLE se juzga por FK, no por tabla: quitar
        # cada NOT DEFERRABLE y si queda un DEFERRABLE suelto esa
        # FK es diferida (foreign_key_list no lo muestra y el
        # huerfano solo fallaria en el COMMIT). La regex de tabla
        # entera lo enmascaraba si otra FK era NOT DEFERRABLE.
        if re.search(r"\bDEFERRABLE\b",
                     re.sub(r"\bNOT\s+DEFERRABLE\b", " ", code,
                            flags=re.IGNORECASE),
                     re.IGNORECASE):
            problems["bad_objects"].append(f"fk-deferrable:{t}")
        for m in re.finditer(
                r"\bCOLLATE\s+(\w+)", code, re.IGNORECASE):
            if m.group(1).upper() != "BINARY":
                problems["bad_objects"].append(
                    f"collate:{t}:{m.group(1).upper()}")
        for r in db.execute(f"PRAGMA index_list({t})"):
            if r[3] == "u":  # UNIQUE de columna/tabla: no hay ninguno
                problems["bad_objects"].append(f"unique:{t}:{r[1]}")
        if wr_map.get(t, 0) != want["wr"]:
            problems["bad_objects"].append(f"table:{t}")
        got_fks = {}
        for r in db.execute(f"PRAGMA foreign_key_list({t})"):
            to = r[4]
            if to is None and r[2] in exp["tables"]:
                pks = [c for c, v in exp["tables"][r[2]]["cols"].items()
                       if v[1] == 1]
                to = pks[0] if len(pks) == 1 else None
            key = (r[3], r[2], to)
            got_fks[key] = (r[5], r[6], r[7])
            if key not in want["fks"]:
                problems["bad_objects"].append(
                    f"fk:{t}.{r[3]}->{r[2]}.{to}")
            elif (r[5], r[6], r[7]) != want["fks"][key]:
                problems["bad_objects"].append(
                    f"fk:{t}.{r[3]}->{r[2]}.{to}:"
                    f"{r[5]}/{r[6]}/{r[7]}")
        for (col, ref_t, ref_c) in want["fks"]:
            if (col, ref_t, ref_c) not in got_fks \
                    and (t, col) not in migration_cols:
                problems["missing_fks"].append(
                    f"fk:{t}.{col}->{ref_t}.{ref_c}")
    problems["extra_objects"].sort()
    problems["bad_objects"].sort()
    problems["missing_fks"].sort()
    problems["missing_autoincrement"].sort()
    problems["missing_checks"].sort()
    return problems


def _schema_problems(db):
    # Copia superficial: el llamante no debe mutar la cache.
    hit = _schema_cached(
        db, "problems", lambda: _schema_problems_uncached(db))
    return {k: (list(v) if isinstance(v, list) else dict(v))
            for k, v in hit.items()}


def _definition_gaps(db):
    """Tablas cuya definicion no es la exacta (FK -incluidas las de
    columnas migradas- o CHECK ausentes): la migracion las
    reconstruye. Solo tablas presentes."""
    exp = _expected_schema()
    tables = _tables(db)
    table_sql = {r[0]: r[1] for r in db.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='table'")}
    gaps = []
    for t in sorted(SCHEMA_TABLES & tables):
        want = exp["tables"][t]
        sql = table_sql.get(t) or ""
        if want["checks"] - set(_check_exprs(sql)):
            gaps.append(t)
            continue
        got = set()
        for r in db.execute(f"PRAGMA foreign_key_list({t})"):
            to = r[4]
            if to is None and r[2] in exp["tables"]:
                pks = [c for c, v in exp["tables"][r[2]]["cols"].items()
                       if v[1] == 1]
                to = pks[0] if len(pks) == 1 else None
            got.add((r[3], r[2], to))
        if set(want["fks"]) - got:
            gaps.append(t)
    return gaps


def _schema_poisoned(problems):
    # missing_autoincrement envenena (666): reconstruir la tabla
    # sembraria sequence=max actual y el proximo id reutilizaria
    # uno borrado ya referenciado fuera; no hay migracion segura.
    return bool(problems["extra_objects"] or problems["bad_objects"]
                or problems["extra_columns"]
                or problems["missing_autoincrement"])


def norm_location(loc):
    """Ubicacion de finding normalizada para dedup: ruta NFC
    normalizada + linea como entero (010 == 10), o
    dependencia@version en minusculas sin espacios."""
    t = _visible_text(loc)
    m = re.match(r"^(.*?)\s*:\s*(\d+)(?:\s*[-:]\s*(\d+))?$", t)
    if m and m.group(1).strip() and "://" not in t \
            and len(m.group(2)) <= 8 \
            and (m.group(3) is None or len(m.group(3)) <= 8):
        line = int(m.group(2))
        end = f"-{int(m.group(3))}" if m.group(3) else ""
        return f"{norm_path(m.group(1))}:{line}{end}"
    return unicodedata.normalize(
        "NFC", re.sub(r"\s+", "", t)).casefold()


def valid_location(loc):
    """ruta:linea con nombre y linea 1..10^7, o dependencia@version
    con version que contiene digito (a@1, pkg@1.2; no a@b ni URL)."""
    t = _visible_text(loc)
    if not t or "://" in t:
        return False
    m = re.fullmatch(r"(.+?)\s*:\s*(\d+)(?:\s*[-:]\s*(\d+))?", t)
    if m:
        if len(m.group(2)) > 8 or (m.group(3) and len(m.group(3)) > 8):
            return False
        path = m.group(1)
        line = int(m.group(2))
        return (bool(re.search(r"[\w]", path, re.UNICODE))
                and not path.startswith(":")
                and 1 <= line <= 10 ** 7
                and (m.group(3) is None
                     or line <= int(m.group(3)) <= 10 ** 7))
    m = re.fullmatch(r"([\w.\-+]+)@([\w.\-+]+)", t, re.UNICODE)
    return bool(m and any(c.isdigit() for c in m.group(2)))


def _assign_legacy_run(db, run_id, created_at):
    """Filas legadas sin run_id: solo se atribuyen al run si su
    marca temporal es >= la creacion de ese run (477). En una
    pizarra multirun legada, el coste/eventos del run anterior
    (usage sin columna run_id en 791e8f0) quedaban atribuidos al
    vigente y lavaban su puerta de coste; ahora quedan NULL
    (historico desconocido, no cuenta para el vigente). Sin
    created_at fiable se asume run unico y se atribuye todo."""
    if not run_id:
        return
    if not created_at or not isinstance(created_at, str):
        for table in ("events", "tasks", "usage"):
            db.execute(f"UPDATE {table} SET run_id=?"
                       " WHERE run_id IS NULL", (run_id,))
        return
    db.execute("UPDATE events SET run_id=? WHERE run_id IS NULL"
               " AND ts>=?", (run_id, created_at))
    db.execute("UPDATE tasks SET run_id=? WHERE run_id IS NULL"
               " AND created_at>=?", (run_id, created_at))
    db.execute("UPDATE usage SET run_id=? WHERE run_id IS NULL"
               " AND ts>=?", (run_id, created_at))


def _rebuild_tables(db):
    """Reconstruye TODAS las tablas a la definicion exacta de
    SCHEMA cuando alguna carece de FK/CHECK (665): legado
    migrado por ALTER queda con la huella completa
    sin perder filas ni sqlite_sequence (el proximo id nunca
    reutiliza uno ya emitido). Corre dentro de la txn de
    migracion con foreign_keys=OFF (connect lo apaga antes del
    BEGIN y lo restaura tras el COMMIT); si los datos violan la
    definicion exacta (run id!=1, NULL en NOT NULL) la copia
    falla y la txn entera se revierte: nada queda a medias."""
    gaps = _definition_gaps(db)
    if not gaps:
        return
    exp = _expected_schema()
    seqs = {}
    if "sqlite_sequence" in _tables(db):
        seqs = {r[0]: r[1] for r in db.execute(
            "SELECT name,seq FROM sqlite_sequence")}
    for t in sorted(SCHEMA_TABLES):
        sql = exp["tables"][t]["sql"]
        new_sql = re.sub(
            rf"CREATE TABLE (?:IF NOT EXISTS )?{t}\b",
            f"CREATE TABLE __rebuild_{t}", sql,
            count=1, flags=re.IGNORECASE)
        db.execute(new_sql)
        common = [c for c in exp["tables"][t]["cols"]
                  if c in _cols(db, t)]
        collist = ",".join(common)
        db.execute(f"INSERT INTO __rebuild_{t}({collist})"
                   f" SELECT {collist} FROM {t}")
    for t in sorted(SCHEMA_TABLES):
        db.execute(f"DROP TABLE {t}")
    for t in sorted(SCHEMA_TABLES):
        db.execute(f"ALTER TABLE __rebuild_{t} RENAME TO {t}")
    # sqlite_sequence: la copia siembra max(pk); restaurar el
    # maximo historico si era mayor (ids borrados no se reutilizan).
    for t, old_seq in seqs.items():
        if t not in SCHEMA_TABLES or not isinstance(old_seq, int) \
                or old_seq <= 0:
            continue
        row = db.execute("SELECT seq FROM sqlite_sequence"
                         " WHERE name=?", (t,)).fetchone()
        if row is None:
            if old_seq:
                db.execute("INSERT INTO sqlite_sequence(name,seq)"
                           " VALUES(?,?)", (t, old_seq))
        elif not isinstance(row[0], int) or row[0] < old_seq:
            db.execute("UPDATE sqlite_sequence SET seq=?"
                       " WHERE name=?", (old_seq, t))


def _normalize_legacy_data(db):
    """765: vocabulario y referencias de pizarras pre-uv3 que la
    migracion de esquema dejaba con integrity no-ok permanente
    (backup/restore imposibles tras migrar). Solo corre en la
    migracion desde uv<SCHEMA_VERSION: una pizarra actual con
    estos valores es corrupcion y integrity la sigue marcando.
    - confidence confirmed->verified, supported->suspected.
    - type blocked->blocker, fix->delivery (meta.legacy_type
      conserva el tipo original).
    - finding/claim verified/rejected pre-verdicts: el veredicto
      vivia en meta (verdict/verifier/verdict_reason/...); se
      sintetiza la fila verdicts desde esa meta. Sin meta que lo
      sostenga no se inventa un veredicto: vuelve a proposed,
      re-verificable.
    - autores/referencias a agentes nunca registrados (la
      publicacion legada no exigia registro): agente legado
      'done' para que la FK deje de ser huerfana sin borrar
      eventos. Nombre invalido no se siembra: queda marcado.
    - token_hash '' -> NULL (sin token)."""
    db.execute("UPDATE events SET confidence='verified'"
               " WHERE confidence='confirmed'")
    db.execute("UPDATE events SET confidence='suspected'"
               " WHERE confidence='supported'")
    for old_type, new_type in (("blocked", "blocker"),
                               ("fix", "delivery")):
        for seq, meta_raw in db.execute(
                "SELECT seq,meta FROM events WHERE type=?",
                (old_type,)).fetchall():
            try:
                meta = json.loads(meta_raw) if meta_raw else {}
            except (ValueError, TypeError):
                meta = None
            if isinstance(meta, dict) and "legacy_type" not in meta:
                meta["legacy_type"] = old_type
                db.execute(
                    "UPDATE events SET type=?,meta=? WHERE seq=?",
                    (new_type, json.dumps(meta, allow_nan=False),
                     seq))
            else:
                db.execute("UPDATE events SET type=? WHERE seq=?",
                           (new_type, seq))
    if "token_hash" in _cols(db, "agents"):
        db.execute("UPDATE agents SET token_hash=NULL"
                   " WHERE token_hash=''")
    # Verdicts desde meta legada.
    for seq, status, ts, meta_raw in db.execute(
            "SELECT seq,status,ts,meta FROM events"
            " WHERE type IN ('finding','claim')"
            " AND status IN ('verified','rejected')").fetchall():
        want = "confirmed" if status == "verified" else "rejected"
        if db.execute(
                "SELECT 1 FROM verdicts WHERE event_seq=?"
                " AND status=?", (seq, want)).fetchone():
            continue
        try:
            meta = json.loads(meta_raw) if meta_raw else {}
        except (ValueError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        entry = None
        history = meta.get("verdict_history")
        if isinstance(history, list) and history and \
                isinstance(history[-1], dict):
            entry = history[-1]
        verdict = meta.get("verdict") or (entry or {}).get("status")
        verifier = meta.get("verifier") or (entry or {}).get("by")
        reason = meta.get("verdict_reason") or \
            (entry or {}).get("reason")
        if verdict == want and isinstance(verifier, str) \
                and verifier.strip() and isinstance(reason, str) \
                and reason.strip():
            final_sev = meta.get("final_severity") or \
                (entry or {}).get("final_severity")
            if final_sev not in FINAL_SEVERITIES:
                final_sev = None
            at = meta.get("verdict_at") or (entry or {}).get("at")
            if not isinstance(at, str) or not at:
                at = ts
            evidence = meta.get("verdict_evidence") or \
                (entry or {}).get("evidence") or ""
            db.execute(
                "INSERT INTO verdicts(event_seq,by_agent,status,"
                "final_severity,reason,evidence,ts)"
                " VALUES(?,?,?,?,?,?,?)",
                (seq, verifier, want, final_sev, reason,
                 evidence if isinstance(evidence, str) else "",
                 at))
        elif status == "verified" or not db.execute(
                "SELECT rejected_by FROM events WHERE seq=?",
                (seq,)).fetchone()[0]:
            # Sin veredicto que lo sostenga: no se inventa.
            db.execute("UPDATE events SET status='proposed'"
                       " WHERE seq=?", (seq,))
    # Agentes legados para referencias huerfanas a agents(name).
    run = db.execute(
        "SELECT created_at FROM run WHERE id=1").fetchone()
    created = run[0] if run and isinstance(run[0], str) \
        and run[0] else now()
    refs = [("events", "author"), ("deliveries", "recipient"),
            ("reservations", "owner"), ("tasks", "owner"),
            ("agent_topics", "agent"), ("agent_files", "agent"),
            ("agent_seen", "agent"), ("usage", "agent"),
            ("verdicts", "by_agent")]
    missing = set()
    for table, col in refs:
        if col not in _cols(db, table):
            continue
        for (name,) in db.execute(
                f"SELECT DISTINCT {col} FROM {table}"
                f" WHERE {col} IS NOT NULL AND {col} NOT IN"
                " (SELECT name FROM agents)"):
            missing.add(name)
    for name in sorted(missing, key=str):
        if not isinstance(name, str) or not name.strip() \
                or len(name) > MAX_AGENT_NAME_CHARS \
                or _has_controls(name):
            continue
        db.execute(
            "INSERT OR IGNORE INTO agents(name,role,topics,files,"
            "status,created_at) VALUES(?,'legado','[]','[]',"
            "'done',?)", (name, created))


def _migrate(db):
    """Migracion aditiva idempotente; dentro de BEGIN IMMEDIATE."""
    legacy = db.execute(
        "PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION
    for stmt in SCHEMA.split(";"):
        if stmt.strip():
            db.execute(stmt)
    status_added = False
    for table, col, ddl in MIGRATION_COLUMNS:
        if col not in _cols(db, table):
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            status_added = status_added or (table, col) == ("events", "status")
    if status_added:
        db.execute("UPDATE events SET status='verified'"
                   " WHERE confidence='verified' AND status='proposed'")
    _rebuild_tables(db)
    if legacy:
        _normalize_legacy_data(db)
    # Suscripciones: union JSON legado + normalizadas, conservando
    # since_seq de las que ya existian.
    _old_topics, _old_files = {}, {}
    for r in db.execute(
            "SELECT agent,topic,since_seq FROM agent_topics"):
        _old_topics.setdefault(r[0], {})[norm_topic(r[1])] = r[2]
    for r in db.execute(
            "SELECT agent,pattern,since_seq FROM agent_files"):
        _old_files.setdefault(r[0], {})[norm_path(r[1])] = r[2]
    for ag in db.execute("SELECT name,topics,files FROM agents").fetchall():
        old_t = _old_topics.get(ag["name"], {})
        old_f = _old_files.get(ag["name"], {})
        topics = (set(norm_topics(jlist(ag["topics"]))) | set(old_t)) - {""}
        files = (set(norm_files(jlist(ag["files"]))) | set(old_f)) - {""}
        canon = _subs_canonical(ag["topics"], ag["files"])
        if canon is not None and set(canon[0]) == topics \
                and set(canon[1]) == files \
                and set(old_t) == topics and set(old_f) == files:
            continue  # ya sincronizado: no reescribir 32x201 filas
        db.execute("UPDATE agents SET topics=?,files=? WHERE name=?",
                   (json.dumps(sorted(topics)), json.dumps(sorted(files)),
                    ag["name"]))
        db.execute("DELETE FROM agent_topics WHERE agent=?", (ag["name"],))
        db.execute("DELETE FROM agent_files WHERE agent=?", (ag["name"],))
        db.executemany(
            "INSERT OR IGNORE INTO agent_topics"
            "(agent,topic,since_seq) VALUES(?,?,?)",
            [(ag["name"], t, old_t.get(t, 0)) for t in sorted(topics)])
        db.executemany(
            "INSERT OR IGNORE INTO agent_files"
            "(agent,pattern,since_seq) VALUES(?,?,?)",
            [(ag["name"], f, old_f.get(f, 0)) for f in sorted(files)])
    for ag in db.execute(
            "SELECT name,last_seen_seq FROM agents"
            " WHERE last_seen_seq>0").fetchall():
        db.execute(
            "INSERT INTO agent_seen(agent,namespace,last_seen_seq)"
            " VALUES(?,'',?) ON CONFLICT(agent,namespace) DO UPDATE SET"
            " last_seen_seq=MAX(last_seen_seq,excluded.last_seen_seq)",
            (ag["name"], ag["last_seen_seq"]))
    db.execute("UPDATE reservations SET expires_at=? WHERE expires_at IS NULL",
               (_plus_minutes(RESERVATION_TTL_MINUTES),))
    for t in db.execute(
            "SELECT id FROM tasks WHERE status IN"
            " ('running','blocked','review') AND owner IS NOT NULL"
            " AND (lease_token IS NULL OR lease_token='')").fetchall():
        db.execute("UPDATE tasks SET lease_token=? WHERE id=?",
                   (new_token(), t["id"]))
    run = db.execute("SELECT * FROM run WHERE id=1").fetchone()
    if run and not run["run_id"]:
        rid = uuid.uuid4().hex[:12]
        db.execute("UPDATE run SET run_id=? WHERE id=1", (rid,))
        run = db.execute("SELECT * FROM run WHERE id=1").fetchone()
    if run and run["run_id"]:
        _assign_legacy_run(db, run["run_id"], run["created_at"])
        if not jlist(run["modes_visited"]):
            # Legado 791e8f0 sin modes_visited: reconstruir desde
            # los mode-change DEL RUN VIGENTE (525: filtrar run_id,
            # un run anterior no contamina), no solo el modo final.
            # Niveles: nodos from/to en cadena; 'to' sin nivel =
            # nivel sin cambio (igualdad entre nodos), niveles
            # explicitos y el final del run fijan su componente, y
            # un componente desconocido (from sin nivel + to con
            # nivel) es profundo conservador, nunca estandar
            # inventado perdiendo el tramo profundo (478/525).
            changes = []
            for e in db.execute(
                    "SELECT meta FROM events WHERE type='mode-change'"
                    " AND status<>'rejected' AND run_id=?"
                    " ORDER BY seq", (run["run_id"],)):
                mm = meta_of(e)
                try:
                    frm = _parse_mode_level(mm.get("from"), "from")
                    to = _parse_mode_level(mm.get("to"), "to")
                except SystemExit:
                    continue
                changes.append((frm, to))
            # Nodos: from del primero + to de cada cambio.
            nodes = []
            if changes:
                nodes.append([changes[0][0][0], changes[0][0][1]])
                nodes.extend([to[0], to[1]] for _frm, to in changes)
            parent = list(range(len(nodes)))

            def find(x):
                while parent[x] != x:
                    parent[x] = parent[parent[x]]; x = parent[x]
                return x
            for i, (_frm, to) in enumerate(changes):
                if to[1] is None:
                    parent[find(i)] = find(i + 1)
            for i, (frm, _to) in enumerate(changes):
                if frm[1] and nodes[i][1] is None:
                    nodes[i][1] = frm[1]
            if nodes and run["mode"] and nodes[-1][0] == run["mode"] \
                    and run["level"]:
                nodes[-1][1] = run["level"]
            comp_level = {}
            for i, (_mo, le) in enumerate(nodes):
                if le:
                    r = find(i)
                    if r not in comp_level or LEVEL_ORDER[le] > \
                            LEVEL_ORDER[comp_level[r]]:
                        comp_level[r] = le
            visited = []
            entries = [(mo, comp_level.get(find(i), "profundo"))
                       for i, (mo, _le) in enumerate(nodes)]
            if run["mode"]:
                entries.append((run["mode"], run["level"]))
            for mo, le in entries:
                entry = f"{mo}/{le or 'estandar'}"
                if entry not in visited:
                    visited.append(entry)
            if visited:
                db.execute("UPDATE run SET modes_visited=? WHERE id=1",
                           (json.dumps(visited),))
    for e in db.execute("SELECT seq,meta,location_norm FROM events"
                        " WHERE type='finding'").fetchall():
        want = norm_location(meta_of(e).get("location"))
        if e["location_norm"] != want:
            db.execute("UPDATE events SET location_norm=? WHERE seq=?",
                       (want, e["seq"]))
    # v4: backfill aditivo desde lo que ya habia, sin inventar.
    # task_deps desde tasks.depends_on (JSON sigue de espejo
    # compatible para copias viejas); task_attempts: un intento
    # legado por tarea viva con owner (el historial anterior no
    # existe y no se fabrica); artifacts nace vacia.
    _task_ids = {r[0] for r in db.execute("SELECT id FROM tasks")}
    for _tid, _deps in db.execute(
            "SELECT id,depends_on FROM tasks").fetchall():
        for _dep in jlist(_deps):
            if _dep in _task_ids and _dep != _tid:
                db.execute(
                    "INSERT OR IGNORE INTO task_deps"
                    "(task_id,depends_on) VALUES(?,?)",
                    (_tid, _dep))
    if run and run["run_id"]:
        for _t in db.execute(
                "SELECT id,owner,started_at,created_at,run_id"
                " FROM tasks WHERE owner IS NOT NULL AND status IN"
                " ('running','blocked','review')").fetchall():
            if not db.execute(
                    "SELECT 1 FROM task_attempts WHERE task_id=?"
                    " AND agent=? AND ended_at IS NULL",
                    (_t["id"], _t["owner"])).fetchone():
                db.execute(
                    "INSERT INTO task_attempts(run_id,task_id,"
                    "agent,ronda,kind,bytes_arranque,reserved_at,"
                    "claimed_at) VALUES(?,?,?,1,'legado',0,?,?)",
                    (_t["run_id"] or run["run_id"], _t["id"],
                     _t["owner"],
                     _t["started_at"] or _t["created_at"],
                     _t["started_at"] or _t["created_at"]))
        if _limites_row(db) is None:
            # Run que nacio sin limites contables: defecto
            # registrado pero INACTIVO (compatible con copias
            # viejas en curso); activarlo exige ampliacion con
            # approval, no una sorpresa al abrir la pizarra.
            _limites_guardar(
                db, run, limites_defecto(run["level"]),
                activo=not legacy, origen="defecto")
    for _name, ddl in INDEXES:
        try:
            db.execute(ddl)
        except sqlite3.IntegrityError as e:
            raise SystemExit(
                f"indice {_name} no recreable al migrar ({e}): hay"
                " filas duplicadas que el indice unico prohibe; no"
                " se deduplica perdiendo datos en silencio")
    _backfill_deliveries(db)
    max_seq = db.execute("SELECT COALESCE(MAX(seq),0) FROM events"
                         ).fetchone()[0]
    db.execute("UPDATE run SET reconciled_seq=? WHERE id=1", (max_seq,))
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


class BoardConn(sqlite3.Connection):
    recreated = False
    db_path = None


def _marker_path(path):
    return path + ".board-marker.json"


def _write_marker(path):
    """Marcador sin seguir symlinks: un marker symlink plantado no
    puede truncar el archivo apuntado (restore/init). Si es symlink
    se reemplaza el enlace; si es regular se reescribe con
    O_NOFOLLOW; otro tipo (fifo/dir) no se toca."""
    import stat as stat_mod
    marker = _marker_path(path)
    payload = json.dumps({"board": os.path.basename(path),
                          "created_at": now(),
                          "schema_version": SCHEMA_VERSION}).encode()
    for _ in range(2):
        try:
            st = os.lstat(marker)
        except OSError:
            st = None
        try:
            if st is None:
                fd = os.open(marker, os.O_WRONLY | os.O_CREAT
                             | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                             0o600)
            elif stat_mod.S_ISLNK(st.st_mode):
                os.unlink(marker)
                continue
            elif stat_mod.S_ISREG(st.st_mode):
                fd = os.open(marker, os.O_WRONLY | os.O_TRUNC
                             | getattr(os, "O_NOFOLLOW", 0))
            else:
                return
        except OSError:
            return
        try:
            os.write(fd, payload)
        except OSError:
            pass
        finally:
            os.close(fd)
        return


def _norun_with_data(db):
    """623: esquema de pizarra (uv>=2) sin fila run pero con datos:
    el run fue borrado; adoptarla huerfana eventos/entregas del
    run anterior. Sin datos (pizarra recien creada) no aplica.

    Excepcion legado migrable: uv<2 con nucleo reconocible y huecos
    reales frente al esquema actual (faltan tablas/columnas que la
    migracion aditiva crea) es una pizarra anterior a que init
    sembrara la fila run; init la adopta y migra (compatibilidad
    obligatoria). Un esquema actual completo sin run NO es legado
    aunque se rebaje user_version a 0 para disfrazarlo: sigue
    rechazado. uv>=2 sin run tampoco es legado: desde 791e8f0 init
    siempre crea la fila antes de cualquier dato."""
    tables = _tables(db)
    if "run" not in tables:
        return False
    if "id" in _cols(db, "run") and db.execute(
            "SELECT 1 FROM run WHERE id=1").fetchone():
        return False
    hay_datos = any(
        table in tables and db.execute(
            f"SELECT 1 FROM {table} LIMIT 1").fetchone()
        for table in sorted(SCHEMA_TABLES - {"run"}))
    if not hay_datos:
        return False
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version < 2:
        migrable, miss_t, miss_c = _legacy_migratable_gaps(db, version)
        if migrable and (miss_t or miss_c):
            return False
    return True


def _sequence_problems(db):
    """sqlite_sequence sana (666/763/797): cada fila de tabla
    AUTOINCREMENT con seq entero >=0 y >= maximo (por detras
    reutilizaria ids); seq NULL/texto/real/negativa, filas
    duplicadas o de tablas ajenas, columnas ajenas y sin fila
    con datos son corrupcion declarada, nunca un TypeError sin
    capturar al comparar. seq=0 con la tabla vacia es estado
    legado real (filas sembradas por reconstrucciones antiguas).

    Foto atomica (797): filas crudas y seq/MAX por tabla se leen
    en UNA sentencia. En autocommit cada SELECT suelto ve su
    propio snapshot y un commit ajeno entre leer sqlite_sequence
    y leer MAX dejaba seq<max aparente: la apertura abortaba
    como corrupta y la carga concurrente perdia publishes. Una
    sola sentencia ve un unico snapshot aunque otros procesos
    confirmen mientras corre; el caso real persistente (seq
    manipulada a mano) sigue detectado."""
    tables = _tables(db)
    if "sqlite_sequence" not in tables:
        return []
    if set(_cols(db, "sqlite_sequence")) != {"name", "seq"}:
        return ["sequence:sqlite_sequence:columnas ajenas"]
    autoinc = {"events": "seq", "deliveries": "id",
               "usage": "id", "verdicts": "id",
               "task_attempts": "id", "artifacts": "id"}
    table_sql = {r[0]: r[1] for r in db.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='table'")}
    # n=-1: fila cruda de sqlite_sequence; n>=0: resumen atomico
    # de una tabla (seq escalar, filas con ese nombre, maximo).
    parts = ["SELECT name AS t, seq AS seq, -1 AS n, -1 AS top"
             " FROM sqlite_sequence"]
    for t, pk in autoinc.items():
        if t not in tables or pk not in _cols(db, t):
            continue
        if not re.search(r"\bAUTOINCREMENT\b",
                         _sql_code(table_sql.get(t)),
                         re.IGNORECASE):
            continue
        parts.append(
            f"SELECT '{t}' AS t,"
            f" (SELECT seq FROM sqlite_sequence WHERE name='{t}')"
            f" AS seq,"
            f" (SELECT COUNT(*) FROM sqlite_sequence"
            f" WHERE name='{t}') AS n,"
            f" (SELECT COALESCE(MAX({pk}),0) FROM {t}) AS top")
    try:
        rows = db.execute(" UNION ALL ".join(parts)).fetchall()
    except sqlite3.Error as e:
        return [f"sequence:sqlite_sequence:ilegible:{e}"]
    out = []
    seqs = {}
    resumen = []
    for name, seq, n, top in rows:
        if n >= 0:
            resumen.append((name, seq, n, top))
            continue
        if not isinstance(name, str) or name not in autoinc:
            out.append(f"sequence:{name!r}:tabla ajena")
            continue
        if name in seqs:
            out.append(f"sequence:{name}:fila duplicada")
            continue
        seqs[name] = seq
        if not isinstance(seq, int) or isinstance(seq, bool) \
                or seq < 0:
            out.append(f"sequence:{name}:seq={seq!r} no entero >=0")
    for t, seq, n, top in resumen:
        if top and n == 0:
            out.append(f"sequence:{t}:sin fila con max={top}")
        elif top and isinstance(seq, int) \
                and not isinstance(seq, bool) and seq < top:
            out.append(f"sequence:{t}:seq={seq}<max={top}")
    return out


def _validate_board(db, path, strict):
    """Validacion sin mutar: version futura, db ajena y, en modo
    estricto (apertura RW), esquema actual incompleto y sin-run
    con datos. En read_only (integrity) lo incompleto/sin-run lo
    reporta _integrity como ok=False, no como excepcion."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise SystemExit(
            f"pizarra de version futura (user_version={version} >"
            f" {SCHEMA_VERSION}); downgrade rechazado, actualiza board.py")
    if not _is_board_schema(db):
        raise SystemExit(
            f"no es una pizarra: {path} (faltan tablas/columnas del"
            " esquema); no se migra ni se adopta una db ajena")
    if strict and _tables(db):
        problems = _schema_problems(db)
        if _schema_poisoned(problems):
            raise SystemExit(
                f"esquema de pizarra envenenado en {path}: objetos"
                f" extra {problems['extra_objects']} definiciones"
                f" distintas {problems['bad_objects']} columnas"
                f" extra {problems['extra_columns']}; no se abre ni"
                " se adopta (un trigger/indice degradado ejecutaria"
                " dano en operaciones normales): restaura un backup"
                " integro")
        seq_problems = _sequence_problems(db)
        if seq_problems:
            raise SystemExit(
                f"sqlite_sequence por detras del maximo en {path}:"
                f" {seq_problems}; abrirla reutilizaria ids ya"
                " emitidos: restaura un backup integro")
        if _norun_with_data(db):
            raise SystemExit(
                f"pizarra sin fila run pero con datos: {path}; el"
                " run fue borrado y no se adopta en ninguna via"
                " (init/snapshot/report la huerfanarian): restaura"
                " un backup integro o crea otra pizarra")
    if strict and _tables(db) and version >= 2:
        # uv actual incompleto = datos borrados: no recrear vacio.
        # uv=2 legado 791e8f0: solo faltan columnas post-791 y
        # migra aditivo; tabla/columna nucleo caida se rechaza.
        migrable, miss_t, miss_c = _legacy_migratable_gaps(
            db, version)
        if not migrable:
            raise SystemExit(
                f"pizarra actual incompleta: faltan tablas {miss_t}"
                f" columnas {miss_c}; no se recrea vacio en"
                " silencio: restaura un backup integro")


def _require_regular_file(path, what):
    """438: fifo/dispositivo/socket como db o backup cuelga la
    apertura sqlite sin timeout util; se rechaza por tipo antes
    de abrir. Symlink a regular vale; enlace colgante no existe
    todavia y lo trata el flujo de ausente."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not _stat.S_ISREG(st.st_mode):
        raise SystemExit(
            f"{what} no es un archivo regular: {path} "
            "(fifo/dispositivo/socket no es una pizarra)")
    return True


def _chmod_private(path):
    """0600 best-effort (603): la db guarda token_hash y
    lease_token en claro; grupo/otros no la leen. Symlink se
    sigue (es la propia pizarra); errores no tumban la apertura
    en sistemas sin permisos POSIX."""
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def connect(path, allow_create=False, read_only=False,
            allow_memory=False):
    """Abre la pizarra. Una db borrada/vaciada NO renace en silencio;
    una db ajena (tablas que no son de pizarra) se rechaza sin
    migrarla ni adoptarla; corrupta o de version futura: error claro.
    Validacion ANTES de journal_mode=WAL (624): una db ajena
    rechazada queda byte a byte intacta. read_only: sin migrar,
    sin marcador, sin WAL (integrity). Ruta vacia o :memory: se
    rechaza salvo uso interno explicito: init con --db "$DB" vacio
    parecia crear la pizarra y se evaporaba en silencio."""
    if not path or (path == ":memory:" and not allow_memory):
        raise SystemExit(
            "ruta de pizarra vacia o :memory: no aceptada; pasa un"
            " archivo real con --db <ruta>")
    recreated = False
    prevalidated = False
    exists = empty = marker = False
    if path != ":memory:":
        if os.path.isdir(path):
            raise SystemExit(f"la ruta de pizarra es un directorio: {path}")
        _require_regular_file(path, "la ruta de pizarra")
        exists = os.path.exists(path)
        empty = exists and os.path.getsize(path) == 0
        marker = os.path.exists(_marker_path(path))
        if (not exists or empty) and not allow_create:
            if marker or empty:
                raise SystemExit(
                    f"pizarra ausente o vaciada: {path} (hay marcador de que"
                    " existia); no se recrea en silencio: restaura un backup"
                    " (restore) o recreala explicitamente con init")
            raise SystemExit(
                f"pizarra no existe: {path}; crea una con init --mode <modo>")
        recreated = bool(allow_create and marker and (not exists or empty))
        if not read_only:
            parent = os.path.dirname(os.path.abspath(path))
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as e:
                raise SystemExit(f"no se puede crear el directorio de la"
                                 f" pizarra {parent}: {e}")
    try:
        # Pre-validacion readonly de un archivo existente: la db
        # ajena/incompleta/sin-run se rechaza sin abrirla RW ni
        # tocar su journal (624). Si readonly no puede por WAL
        # sin -shm, se valida en la conexion RW antes del WAL.
        if path != ":memory:" and exists and not empty:
            uri = "file:" + _pct_quote(
                os.path.abspath(path)) + "?mode=ro"
            try:
                vdb = sqlite3.connect(uri, uri=True, timeout=5,
                                      isolation_level=None)
                try:
                    vdb.row_factory = sqlite3.Row
                    _validate_board(vdb, path, strict=not read_only)
                    prevalidated = True
                finally:
                    vdb.close()
            except sqlite3.OperationalError as e:
                if "unable to open" not in str(e).lower() \
                        and "readonly" not in str(e).lower():
                    raise
        if read_only and path != ":memory:":
            uri = "file:" + _pct_quote(
                os.path.abspath(path)) + "?mode=ro"
            db = sqlite3.connect(uri, uri=True, timeout=5,
                                 isolation_level=None, factory=BoardConn)
        else:
            if allow_create and path != ":memory:" \
                    and not os.path.exists(path):
                # Nace 0600 (603), no 0644 segun umask: sqlite
                # crearia el fichero con el modo por defecto.
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT
                                 | os.O_EXCL, 0o600)
                    os.close(fd)
                except FileExistsError:
                    pass
            db = sqlite3.connect(path, timeout=5, isolation_level=None,
                                 factory=BoardConn)
        db.row_factory = sqlite3.Row
        db.db_path = path
        db.recreated = recreated
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        # Validar en esta conexion ANTES de WAL/migrar, salvo que la
        # pre-validacion readonly ya lo hiciera sobre el mismo fichero.
        if not prevalidated:
            try:
                _validate_board(db, path, strict=not read_only)
            except BaseException:
                db.close()
                raise
        if not read_only and path != ":memory:":
            # Tras validar (una db ajena rechazada queda intacta,
            # tambien en permisos): la pizarra y sus sidecars
            # WAL quedan 0600 aunque vinieran 0640/0644 (603).
            _chmod_private(path)
        if not read_only:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            if path != ":memory:":
                for suffix in ("-wal", "-shm", "-journal"):
                    if os.path.exists(path + suffix):
                        _chmod_private(path + suffix)
        if not read_only and _migration_needed(db):
            _uv = db.execute("PRAGMA user_version").fetchone()[0]
            if _uv < SCHEMA_VERSION and path != ":memory:" \
                    and _tables(db):
                # Migracion de version con backup previo
                # obligatorio: copia consistente (backup API)
                # 0600 junto a la pizarra ANTES de tocarla; si
                # no se puede respaldar, no se migra.
                _dest = (f"{path}.bak-v{_uv}-"
                         + datetime.now(timezone.utc).strftime(
                             "%Y%m%dT%H%M%S")
                         + "-" + secrets.token_hex(3))
                try:
                    _fd = os.open(_dest, os.O_WRONLY | os.O_CREAT
                                  | os.O_EXCL, 0o600)
                    os.close(_fd)
                    _bdb = sqlite3.connect(_dest)
                    try:
                        db.backup(_bdb)
                    finally:
                        _bdb.close()
                    os.chmod(_dest, 0o600)
                except (OSError, sqlite3.Error) as _e:
                    with contextlib.suppress(OSError):
                        os.unlink(_dest)
                    raise SystemExit(
                        f"migracion v{_uv}->v{SCHEMA_VERSION} "
                        f"abortada: backup previo imposible en "
                        f"{_dest} ({_e}); pizarra intacta")
            # La reconstruccion de tablas (665/666) exige FK OFF
            # fuera de la txn; se restaura tras el COMMIT.
            db.execute("PRAGMA foreign_keys=OFF")
            try:
                with write_txn(db):
                    if _migration_needed(db):
                        _migrate(db)
            finally:
                db.execute("PRAGMA foreign_keys=ON")
    except sqlite3.DatabaseError as e:
        raise SystemExit(
            f"pizarra ilegible/corrupta: {path}: {e}; restaura un backup"
            " con restore --yes <backup> o recreala con init en otra ruta")
    if not read_only and path != ":memory:" and (
            not os.path.exists(_marker_path(path))
            or os.path.islink(_marker_path(path))):
        _write_marker(path)
    return db


_OUT_TLS = threading.local()

# 739: credenciales de la peticion en curso (batch/serve/
# enjambre en proceso). Sin contexto manda el entorno del
# proceso (CLI de un solo comando: quien lo lanza presenta su
# credencial exportada); con contexto (dict, aunque sea vacio)
# SOLO valen las credenciales presentadas en esa peticion: el
# entorno del proceso servidor/batch no autentica a nadie.
_CRED_TLS = threading.local()
_CRED_KEYS = ("ENJAMBRE_AGENT_TOKEN", "ENJAMBRE_BY_TOKEN",
              "ENJAMBRE_LEASE_TOKEN")


def _cred_env_value(nombre):
    ctx = getattr(_CRED_TLS, "env", None)
    if ctx is not None:
        return ctx.get(nombre)
    return os.environ.get(nombre)


def _emit(text=""):
    stream = getattr(_OUT_TLS, "stream", None)
    if stream is not None:
        stream.write(text + "\n")
    else:
        print(text, flush=True)


def out(obj):
    _emit(json.dumps(obj, ensure_ascii=False, indent=1,
                     allow_nan=False))


def _check_clean(value, what):
    """Meta sana y acotada, iterativo: sin NaN/Infinity/surrogates,
    enteros dentro de SQLite, profundidad <=32 y nodos <=10000.
    Eso envenena o revienta la pizarra si entra."""
    stack = [(value, 0)]
    nodes = 0
    while stack:
        v, depth = stack.pop()
        nodes += 1
        if nodes > MAX_META_NODES or depth > MAX_META_DEPTH:
            raise SystemExit(
                f"{what}: meta demasiado grande/profunda"
                f" (max {MAX_META_NODES} nodos, profundidad"
                f" {MAX_META_DEPTH})")
        if isinstance(v, float) and not math.isfinite(v):
            raise SystemExit(f"{what}: numero no finito no permitido")
        if isinstance(v, int) and not isinstance(v, bool) \
                and abs(v) > MAX_SEQ:
            raise SystemExit(f"{what}: entero fuera de rango")
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                raise SystemExit(
                    f"{what}: texto con surrogates no permitido")
        elif isinstance(v, dict):
            for k, val in v.items():
                stack.append((k, depth + 1))
                stack.append((val, depth + 1))
        elif isinstance(v, (list, tuple)):
            stack.extend((x, depth + 1) for x in v)
    return value


def parse_meta(raw, what="--meta"):
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        meta = _check_clean(dict(raw), what)
        if len(json.dumps(meta, allow_nan=False)) > MAX_META_BYTES:
            raise SystemExit(f"{what}: meta demasiado grande"
                             f" (max {MAX_META_BYTES} bytes)")
        return meta
    if isinstance(raw, str) and len(raw) > MAX_META_BYTES:
        raise SystemExit(f"{what}: meta demasiado grande"
                         f" (max {MAX_META_BYTES} bytes)")
    def _reject_const(c):
        raise ValueError(f"constante no JSON: {c}")
    try:
        meta = json.loads(raw, parse_constant=_reject_const)
    except RecursionError:
        raise SystemExit(f"{what}: meta demasiado profunda"
                         f" (max {MAX_META_DEPTH})")
    except (ValueError, TypeError):
        raise SystemExit(f"{what} no es JSON valido: {raw!r}")
    if not isinstance(meta, dict):
        raise SystemExit(f"{what} debe ser un objeto JSON, no {type(meta).__name__}")
    return _check_clean(meta, what)


def strip_reserved(meta):
    return {k: v for k, v in meta.items() if k not in RESERVED_META}


@functools.lru_cache(maxsize=8192)
def _meta_parse(text):
    try:
        m = json.loads(text or "{}")
        return m if isinstance(m, dict) else {}
    except (ValueError, RecursionError):
        return {}


def meta_of(row):
    try:
        text = row["meta"] or "{}"
    except (TypeError, KeyError, IndexError):
        return {}
    if not isinstance(text, str):
        return {}
    if len(text) > 4096:
        try:
            m = json.loads(text)
            return m if isinstance(m, dict) else {}
        except (ValueError, RecursionError):
            return {}
    # Copia superficial: los llamantes pueden tocar claves de
    # primer nivel sin envenenar la cache compartida.
    return dict(_meta_parse(text))


# 675: cache de vistas por alcance de lectura. report recalculaba
# findings_view 11 veces (240k _event_view) y research/campaign/
# security varias; success_criteria otro tanto. El alcance lo abren
# solo comandos de lectura (report/next-actions/snapshot) y
# success_criteria; write_txn lo vacia al entrar/salir, asi una
# escritura nunca deja vistas viejas dentro del alcance.
@contextlib.contextmanager
def _cached_views(db):
    stack = getattr(db, "_view_cache_stack", None)
    if stack:
        yield
        return
    try:
        db._view_cache_stack = [{}]
    except (AttributeError, TypeError):
        yield
        return
    try:
        yield
    finally:
        db._view_cache_stack = []


def _view_cached(db, key, compute):
    stack = getattr(db, "_view_cache_stack", None)
    if not stack:
        return compute()
    cache = stack[0]
    if key not in cache:
        cache[key] = compute()
    hit = cache[key]
    if isinstance(hit, list):
        return list(hit)
    if isinstance(hit, dict):
        return {k: (list(v) if isinstance(v, list) else v)
                for k, v in hit.items()}
    return hit


def _clear_view_cache(db):
    stack = getattr(db, "_view_cache_stack", None)
    if stack:
        stack[0].clear()


def public_meta(row):
    return {k: v for k, v in meta_of(row).items() if k != "_board"}


def current_run(db):
    return db.execute("SELECT * FROM run WHERE id=1").fetchone()


def require_run(db):
    run = current_run(db)
    if not run:
        raise SystemExit("sin run: init --objective ... --mode <modo> primero")
    return run


def require_open_run(db, action="mutar"):
    """Tras close no se muta: la historia cerrada no se reescribe.
    Reabrir = init --force-new (run nuevo) o close --force."""
    run = require_run(db)
    if run["finished_at"]:
        raise SystemExit(
            f"run cerrado ({run['outcome']} en {run['finished_at']}):"
            f" no se puede {action}; abre un run nuevo con"
            " init --force-new o re-cierra con close --force --reason")
    return run


def find_agent(db, name):
    """Resolucion por identidad exacta normalizada (case/acentos/
    invisibles). Si un legado tuviera dos filas que colisionan en
    norm_agent, manda el raw exacto pedido."""
    target = norm_agent(name)
    if not target:
        return None
    raw = str(name or "").strip()
    # 676: exacto por PK primero (antes escaneo de agentes con
    # norm_agent por fila en cada comando); solo si no hay exacto
    # se busca colision normalizada, con el mismo orden de antes.
    row = db.execute("SELECT * FROM agents WHERE name=?",
                     (raw,)).fetchone()
    if row is not None:
        return row
    for row in db.execute("SELECT * FROM agents"):
        if norm_agent(row["name"]) == target:
            return row
    return None


def require_agent(db, name, what="agente"):
    if not name or not str(name).strip():
        raise SystemExit(f"{what} vacio")
    row = find_agent(db, name)
    if not row:
        raise SystemExit(f"{what} no registrado: {name} (registralo con agent)")
    return row


def canon_agent(db, name, what="agente"):
    return require_agent(db, name, what)["name"]


LEAD_NAMES = ("lider", "coordinador", "coordinadora")
_LEAD_NORMS = frozenset(norm_agent(n) for n in LEAD_NAMES)


def is_lead(row):
    """Lider por nombre exacto lider/coordinador(a) o rol exacto
    normalizado del conjunto cerrado. Anti-alias fail-closed: un
    nombre confundeable con lider/coordinador (Iider, ƚider,
    l1der, l3der) NO lidera aunque se registre con rol lead.
    Nada de substring: 'no-lider', 'sin liderazgo' o
    'principalmente verificador' no lideran."""
    if row is None:
        return False
    if norm_agent(row["name"]) in _LEAD_NORMS:
        return True
    if any(_alias_same(row["name"], n) for n in LEAD_NAMES):
        return False
    return _norm_word(row["role"] or "") in LEAD_ROLES


def require_active_agent(db, name, what="agente"):
    """Actuar exige status active: planned/done no publican, no
    verifican, no reservan ni registran coste como actor. Claim y
    agent-status/agent reactivan explicitamente."""
    row = require_agent(db, name, what)
    if row["status"] != "active":
        raise SystemExit(
            f"{what} {row['name']} esta {row['status']}: no puede"
            " actuar; reactivalo con agent-status active, agent o claim")
    return row


def _hash_agent_token(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def _check_agent_token(db, name, token=None,
                       env="ENJAMBRE_AGENT_TOKEN"):
    """Si el agente tiene token_hash exige el token (argumento o
    la variable de entorno indicada); legado sin hash no exige
    nada. env distingue al actor --by (ENJAMBRE_BY_TOKEN, 615:
    el token del lider viaja por entorno en los subprocesos
    MCP/enjambre, nunca en argv) del agente sobre el que se
    actua (ENJAMBRE_AGENT_TOKEN): sin esa distincion el entorno
    del agente se presentaba como credencial del lider."""
    row = find_agent(db, name) if name else None
    if not row or "token_hash" not in row.keys() or not row["token_hash"]:
        return row
    provided = token or _cred_env_value(env) or ""
    if not provided or not secrets.compare_digest(
            _hash_agent_token(provided), row["token_hash"]):
        flag = "--by-token" if env == "ENJAMBRE_BY_TOKEN" \
            else "--agent-token"
        raise SystemExit(
            f"token de agente ausente/invalido para {row['name']}:"
            f" exporta {env} desde tu brief (o pasa {flag});"
            " si lo perdiste, el lider rota con"
            f" agent {row['name']} --role <rol> --rotate-token"
            " --by <lider>")
    return row


def _check_by_token(db, name, token=None):
    """Credencial del actor --by: argumento --by-token o
    ENJAMBRE_BY_TOKEN (615)."""
    return _check_agent_token(db, name, token,
                              env="ENJAMBRE_BY_TOKEN")


def _board_has_tokens(db):
    """Hay algun agente con token_hash: la pizarra ya no es
    legada sin credenciales y las puertas de identidad exigen
    credencial del actor (606/607/608)."""
    try:
        return bool(db.execute(
            "SELECT 1 FROM agents WHERE token_hash IS NOT NULL"
            " AND token_hash<>'' LIMIT 1").fetchone())
    except sqlite3.Error:
        return False


def _agent_authenticated(db, name):
    """784: el agente tiene token_hash y el llamante ya paso
    _check_agent_token (token valido presentado): identidad
    probada, no solo el nombre. Sin hash no hay prueba."""
    row = find_agent(db, name) if name else None
    return bool(row and "token_hash" in row.keys()
                and row["token_hash"])


def _identity_proven(db, name):
    """784: identidad probada para renovar leases por piggyback:
    agente autenticado, o pizarra legada sin ningun token (ahi
    el nombre es la identidad de todo el flujo manual). Agente
    sin hash en pizarra CON tokens: nombre sin prueba, su
    publish/ack no prolonga un lease que quiza no puede usar."""
    return _agent_authenticated(db, name) or not _board_has_tokens(db)


def _require_authenticated_leader(db, by, by_token, what,
                                  exclude=None):
    """Exige --by lider autenticado (606): lider registrado
    distinto de `exclude` (nadie se promueve a si mismo) y, si
    tiene hash, su token (--by-token o ENJAMBRE_BY_TOKEN).
    Lider legado sin hash en pizarra sin tokens: manda el
    nombre, como hasta ahora (compatibilidad)."""
    if not by:
        raise SystemExit(
            f"{what} exige --by <lider> autenticado (no basta"
            " registrarse/pedirlo sin credencial de lider)")
    row = require_agent(db, by, "actor")
    if exclude and norm_agent(row["name"]) == norm_agent(exclude):
        raise SystemExit(
            f"{what}: el lider que autoriza debe ser otro agente"
            " (no auto-promocion)")
    if not is_lead(row):
        raise SystemExit(
            f"{what} exige --by lider/coordinador: {row['name']}"
            f" rol {row['role']!r} no lidera")
    if _board_has_tokens(db) and not (
            "token_hash" in row.keys() and row["token_hash"]):
        # Pizarra con tokens pero lider sin hash: nombrar al
        # lider no autentica a nadie. Primero el lider acuña su
        # token (migracion: agent <lider> --role <rol>
        # --mint-token --by <lider>) y despues autoriza con
        # --by-token/ENJAMBRE_BY_TOKEN.
        raise SystemExit(
            f"{what}: el lider {row['name']} no tiene token en"
            " una pizarra con tokens; nombrar al lider no es"
            " credencial: acuña primero su token con agent"
            f" {row['name']} --role {row['role']} --mint-token"
            f" --by {row['name']} y reintenta con su token")
    _check_by_token(db, row["name"], by_token)
    return row


def _roster_dicts(conn):
    """Agentes de una conexion cualquiera (destino/origen de
    restore, tambien legado sin columna token_hash) como dicts."""
    try:
        rows = conn.execute("SELECT * FROM agents").fetchall()
    except Exception:
        return []
    out_rows = []
    for r in rows:
        try:
            d = dict(r)
        except Exception:
            continue
        d.setdefault("token_hash", None)
        out_rows.append(d)
    return out_rows


def _require_leader_en_roster(agentes, by, by_token, what):
    """747: backup/restore en pizarra con tokens exige lider
    autenticado de ESE roster (el destino manda si tiene
    tokens; si no, el origen). Legado sin tokens: sin puerta,
    como el resto del modelo. Nombrar al lider no basta."""
    if not any(r.get("token_hash") for r in agentes):
        return None
    if not by:
        raise SystemExit(
            f"{what} en pizarra con tokens exige --by <lider> "
            "autenticado (su token en ENJAMBRE_BY_TOKEN o "
            "--by-token): sin credencial no se copia ni se "
            "reemplaza la pizarra (la rotacion/revocacion de "
            "tokens quedaria anulable restaurando un backup)")
    row = next((r for r in agentes
                if norm_agent(r.get("name")) == norm_agent(by)),
               None)
    if row is None or not is_lead(row) \
            or row.get("status") == "planned":
        raise SystemExit(
            f"{what} solo lo firma lider/coordinador "
            f"autenticado: {by!r} no lidera en esta pizarra")
    if not row.get("token_hash"):
        raise SystemExit(
            f"{what}: el lider {row['name']} no tiene token en "
            "una pizarra con tokens; acuña primero su token "
            f"(agent {row['name']} --role {row.get('role')} "
            "--mint-token --by el mismo) y reintenta")
    provided = by_token or _cred_env_value("ENJAMBRE_BY_TOKEN") \
        or _cred_env_value("ENJAMBRE_AGENT_TOKEN") or ""
    if not provided or not secrets.compare_digest(
            _hash_agent_token(provided), row["token_hash"]):
        raise SystemExit(
            f"token de agente ausente/invalido para "
            f"{row['name']}: exporta ENJAMBRE_BY_TOKEN desde "
            "tu brief (o pasa --by-token)")
    return row


def _is_leader_name(db, name):
    row = find_agent(db, name) if name else None
    return bool(row and is_lead(row))


def require_task(db, task_id):
    tid = _visible_text(task_id)
    row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
    if not row and tid != task_id:
        row = db.execute("SELECT * FROM tasks WHERE id=?",
                         (task_id,)).fetchone()
    if not row:
        raise SystemExit(f"tarea no existe: {task_id}")
    return row


def require_task_run(db, task_id, run=None):
    """Tarea del run vigente: referencias a tareas de otro run
    (parent/reserve/context/...) se bloquean igual que depends."""
    task = require_task(db, task_id)
    run = run or current_run(db)
    if run and task["run_id"] and task["run_id"] != run["run_id"]:
        raise SystemExit(f"tarea {task['id']} es de otro run")
    return task


def _valid_seq(value, what="seq"):
    if isinstance(value, bool) or not isinstance(value, int) \
            or not (1 <= value <= MAX_SEQ):
        raise SystemExit(f"{what} debe ser un seq entero >=1")
    return value


def require_event(db, seq, what="evento"):
    row = db.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
    if not row:
        raise SystemExit(f"{what} no existe: #{seq}")
    return row


def board_version(db):
    """Version CAS monotona: avanza con eventos y con mutaciones sin
    evento (state_version)."""
    seq = db.execute("SELECT COALESCE(MAX(seq),0) v FROM events"
                     ).fetchone()["v"]
    run = current_run(db)
    state = (run["state_version"] or 0) if run else 0
    return seq + state


def _req_str(meta, type_, *keys, clean=0,
             numeric_placeholder=False):
    """clean>0: texto real _clean_text(clean), no placeholder (557:
    phase0 scope/decision TODO/x no publican)."""
    for k in keys:
        if not isinstance(meta.get(k), str) or not meta[k].strip() \
                or (clean and not _clean_text(
                    meta[k], clean,
                    numeric_placeholder=numeric_placeholder)):
            raise SystemExit(
                f"evento {type_}: meta.{k} obligatorio (texto real"
                " no vacio ni placeholder)")


def _req_list(meta, type_, key, minimum=1, clean=0,
              numeric_placeholder=False):
    """clean>0: cada elemento texto real _clean_text(clean) (557:
    options/reuse de phase0 y queries/inclusion/exclusion de
    protocol con TODO/a/b no publican)."""
    v = meta.get(key)
    if not isinstance(v, list) or len(v) < minimum or not all(
            isinstance(x, str) and _visible_text(x)
            and (not clean or _clean_text(
                        x, clean,
                        numeric_placeholder=numeric_placeholder))
                for x in v):
        raise SystemExit(
            f"evento {type_}: meta.{key} lista de >={minimum} textos"
            " reales obligatoria (todos los elementos texto no"
            " vacio ni placeholder)")


def _valid_sha(meta, type_, key="sha"):
    v = meta.get(key)
    if not isinstance(v, str) or not SHA_RE.match(v.strip()):
        raise SystemExit(
            f"evento {type_}: meta.{key} hash hex de 7-64 obligatorio")


def _expiry_dt(value):
    """Fecha/datetime ISO -> datetime UTC, o None si no parsea. Una fecha
    sola (YYYY-MM-DD) caduca al final de ese dia UTC, no al empezarlo."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            return (datetime.fromisoformat(v).replace(tzinfo=timezone.utc)
                    + timedelta(hours=23, minutes=59, seconds=59))
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _expiry_within_horizon(value):
    """Expires ISO y dentro del horizonte de approval (152)."""
    exp = _expiry_dt(value)
    return exp is not None and exp <= datetime.now(
        timezone.utc) + timedelta(days=MAX_APPROVAL_HORIZON_DAYS)


_STRUCTURED_SCOPES = ("deploy:", "retest_exception:",
                      "parity_exempt:", "zone_change:",
                      "independence:", "limites:")


def _independence_scope(a, b):
    """Scope canonico de la excepcion anti-alias (500):
    independence:<norm_a>:<norm_b> con cada identidad exacta
    percent-codificada y la pareja ordenada, para que el scope
    no dependa de quien verifica a quien ni se rompa con
    espacios/unicode en el nombre."""
    pair = sorted((norm_agent(a), norm_agent(b)))
    return "independence:" + ":".join(
        _pct_quote(p, safe="") for p in pair)


def _parse_independence_scope(scope):
    """(norm_a, norm_b) si el scope es independence: valido."""
    if not isinstance(scope, str):
        return None
    scope = _canonical_approval_scope(scope)
    if not scope.startswith("independence:"):
        return None
    parts = scope.split(":", 1)[1].split(":")
    if len(parts) != 2 or not all(parts):
        return None
    try:
        pair = tuple(_pct_unquote(p) for p in parts)
    except ValueError:
        return None
    if pair[0] == pair[1] or list(pair) != sorted(pair) or any(
            norm_agent(p) != p or not p for p in pair):
        return None
    return pair


def _canonical_approval_scope(scope):
    """Scope canonico (474): sin espacios de borde y prefijo
    estructurado en minusculas; el resto (artefacto/tarea)
    conserva su caso. ' deploy:app' y 'Deploy:app' son
    deploy:app con su puerta de objeto, no un token generico
    que salda la request sin delivery."""
    if not isinstance(scope, str):
        return scope
    scope = scope.strip()
    low = scope.casefold()
    for prefix in _STRUCTURED_SCOPES:
        if low.startswith(prefix):
            rest = scope[len(prefix):].strip()
            if prefix == "retest_exception:" and rest.isdigit():
                # F8: digitos arabigos/fullwidth canonicalizan a
                # ASCII (sin quitar ceros: 01 sigue sin casar 1).
                rest = "".join(str(unicodedata.digit(c))
                               for c in rest)
            return prefix + rest
    return scope


def _opt_wave(meta, type_):
    """meta.wave opcional (ola de campana): entero >=1 si viene."""
    if "wave" in meta:
        w = meta["wave"]
        if isinstance(w, bool) or not isinstance(w, int) or w < 1:
            raise SystemExit(
                f"evento {type_}: meta.wave entero >=1 obligatorio si viene")


def _parse_mode_level(value, what):
    parts = str(value or "").split("/")
    mode = _norm_word(parts[0]) if parts else ""
    level = _norm_word(parts[1]) if len(parts) > 1 and parts[1].strip() \
        else None
    if mode not in MODES:
        raise SystemExit(f"{what}: modo invalido: {value}"
                         f" (validos: {sorted(MODES)})")
    if level is not None and level not in LEVELS:
        raise SystemExit(f"{what}: nivel invalido: {value}"
                         f" (validos: {sorted(LEVELS)})")
    if len(parts) > 2:
        raise SystemExit(f"{what}: formato modo/nivel: {value}")
    return mode, level


def _valid_approval_scope(scope):
    """Scope estructurado, nunca prosa: deploy:<artefacto>,
    retest_exception:<seq>, parity_exempt:<tarea>,
    zone_change:<tarea>:<origen>-><destino|->,
    independence:<norm_a>:<norm_b> (excepcion anti-alias 500,
    pareja ordenada percent-codificada), o token generico
    sin espacios (solo salda una approval-request del mismo
    token; no satisface ninguna puerta de modo)."""
    if not isinstance(scope, str):
        return False
    scope = _canonical_approval_scope(scope)
    if not scope or any(c.isspace() for c in scope) \
            or not _clean_text(scope, 2):
        return False
    if scope.startswith("deploy:"):
        artifact = scope.split(":", 1)[1]
        return bool(re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._/-]*", artifact)) \
            and _clean_text(artifact, 2)
    if scope.startswith("retest_exception:"):
        return scope.split(":", 1)[1].isdigit()
    if scope.startswith("parity_exempt:"):
        # F8: tarea ASCII sin ZW/homografos; si no, la approval
        # valida nunca casa con la consulta canonica.
        return bool(re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._/-]*",
            scope.split(":", 1)[1]))
    if scope.startswith("zone_change:"):
        rest = scope.split(":", 1)[1]
        if "->" not in rest:
            return False
        left, dest = rest.rsplit("->", 1)
        if ":" not in left or not dest:
            return False
        task_id, origin = left.rsplit(":", 1)
        part = r"[A-Za-z0-9][A-Za-z0-9._/-]*"
        return bool(re.fullmatch(part, task_id)
                    and re.fullmatch(part, origin)
                    and (dest == "-" or re.fullmatch(part, dest))
                    and dest != origin)
    if scope.startswith("independence:"):
        return _parse_independence_scope(scope) is not None
    if scope.startswith("limites:"):
        parts = scope.split(":")
        return (len(parts) == 3 and parts[1] in LIMITES_CAMPOS
                and parts[2].isdigit() and int(parts[2]) > 0)
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", scope))


def validate_event(type_, meta, reply_to):
    """Validacion por tipo, falla cerrado. Normaliza en meta lo que
    tiene forma canonica (bucket, grupo, URL, cve, location)."""
    if type_ == "finding":
        _req_str(meta, type_, "location")
        _req_str(meta, type_, "scenario", "evidence", "fix",
                 "check", clean=2)
        loc = meta["location"].strip()
        if not valid_location(loc):
            raise SystemExit(
                "evento finding: meta.location debe ser ruta:linea"
                " (linea >=1) o dependencia@version con digito")
        if "bucket" in meta and meta["bucket"] is not None:
            bucket = _norm_word(str(meta["bucket"])).replace(" ", "-")
            if bucket not in BUCKETS:
                raise SystemExit(
                    f"evento finding: meta.bucket invalido:"
                    f" {meta['bucket']} (validos: {sorted(BUCKETS)})")
            meta["bucket"] = bucket
        for key in ("impact", "risk", "exposure", "effort"):
            if key in meta and meta[key] is not None:
                v = meta[key]
                if not _finite_number(v) or not (0 <= v <= 10):
                    raise SystemExit(
                        f"evento finding: meta.{key} numerico 0-10"
                        " obligatorio si viene")
    elif type_ == "source":
        _req_str(meta, type_, "url", "date", "independence_group")
        if not valid_http_url(meta["url"]):
            raise SystemExit("evento source: meta.url debe ser URL"
                             " http(s) completa con host valido")
        meta["url"] = norm_url(meta["url"])
        if _expiry_dt(meta["date"]) is None:
            raise SystemExit("evento source: meta.date fecha ISO valida"
                             " obligatoria")
        meta["independence_group"] = _norm_group(
            meta["independence_group"])
        if not meta["independence_group"]:
            raise SystemExit("evento source: meta.independence_group"
                             " no vacio")
        if not isinstance(meta.get("primary"), bool):
            raise SystemExit("evento source: meta.primary obligatorio (true/false)")
        if not reply_to:
            raise SystemExit("evento source: --reply-to al claim obligatorio")
    elif type_ == "claim":
        if not reply_to:
            raise SystemExit("evento claim: --reply-to a la subpregunta obligatorio")
    elif type_ == "hypothesis":
        _req_str(meta, type_, "prediction", "experiment", clean=2)
    elif type_ == "experiment":
        if not reply_to:
            raise SystemExit("evento experiment: --reply-to a la hypothesis obligatorio")
    elif type_ == "reproduction":
        _req_str(meta, type_, "command", "rate", clean=2)
    elif type_ == "measurement":
        _req_str(meta, type_, "metric", "unit")
        if not _finite_number(meta.get("value")):
            raise SystemExit("evento measurement: meta.value numerico"
                             " finito obligatorio")
        if meta.get("phase") not in {"baseline", "aa", "after"}:
            raise SystemExit("evento measurement: meta.phase debe ser "
                             "baseline|aa|after")
        if meta.get("direction") not in {"lower", "higher"}:
            raise SystemExit("evento measurement: meta.direction"
                             " lower|higher obligatoria (sin direccion"
                             " no hay mejora comprobable)")
        if "dispersion" in meta and not (
                _finite_number(meta["dispersion"])
                and meta["dispersion"] >= 0):
            raise SystemExit("evento measurement: meta.dispersion"
                             " numerica finita >=0 si viene")
    elif type_ == "attempt":
        _req_str(meta, type_, "change", clean=2)
        if meta.get("verdict") not in {"keep", "revert"}:
            raise SystemExit("evento attempt: meta.verdict debe ser keep|revert")
    elif type_ == "parity-result":
        _req_str(meta, type_, "zone")
        if not isinstance(meta.get("green"), bool):
            raise SystemExit("evento parity-result: meta.green obligatorio (true/false)")
        old = meta.get("old_remaining")
        if isinstance(old, bool) or not isinstance(old, int) or old < 0:
            raise SystemExit("evento parity-result: meta.old_remaining "
                             "entero >=0 obligatorio")
        if meta.get("green") and old == 0:
            _req_str(meta, type_, "command")
    elif type_ == "test-result":
        _req_str(meta, type_, "command")
        code = meta.get("exit_code")
        if isinstance(code, bool) or not isinstance(code, int):
            raise SystemExit("evento test-result: meta.exit_code entero obligatorio")
        _valid_sha(meta, type_)
        if "retest_of" in meta and not (
                isinstance(meta["retest_of"], int)
                and not isinstance(meta["retest_of"], bool)
                and meta["retest_of"] > 0):
            raise SystemExit("evento test-result: meta.retest_of seq"
                             " entero >0 si viene")
    elif type_ == "final-report":
        for key in ("resultado", "evidencia", "pendiente"):
            if not _clean_text(meta.get(key), 2) and not (
                    key == "pendiente"
                    and str(meta.get(key, "")).strip().casefold()
                    in ("ninguno", "ninguna", "nada")):
                raise SystemExit(
                    f"evento final-report: meta.{key} texto real"
                    " obligatorio (no placeholder)")
        if "coverage" in meta and not _clean_text(meta["coverage"], 10):
            raise SystemExit("evento final-report: meta.coverage texto"
                             " de cobertura real si viene")
    elif type_ == "phase0":
        _req_str(meta, type_, "scope", "decision", clean=3,
                 numeric_placeholder=True)
        _req_list(meta, type_, "options", minimum=2, clean=3,
                  numeric_placeholder=True)
        if len({_skeleton(x) for x in meta["options"]}) < 2:
            raise SystemExit("evento phase0: meta.options exige >=2"
                             " opciones distintas de verdad")
        if meta.get("kind") not in {"existente", "desde-cero", "hibrido"}:
            raise SystemExit("evento phase0: meta.kind debe ser "
                             "existente|desde-cero|hibrido")
        if "reuse" in meta:
            _req_list(meta, type_, "reuse", minimum=0, clean=3,
                      numeric_placeholder=True)
    elif type_ == "contract":
        _req_str(meta, type_, "interface", clean=2)
        _req_str(meta, type_, "version")
        _req_list(meta, type_, "parties", minimum=1)
        if not isinstance(meta.get("breaking"), bool):
            raise SystemExit("evento contract: meta.breaking obligatorio (true/false)")
    elif type_ == "integration":
        _req_str(meta, type_, "branch")
        _valid_sha(meta, type_)
        if meta.get("state") not in {"pending", "merged", "conflict", "failed"}:
            raise SystemExit("evento integration: meta.state debe ser "
                             "pending|merged|conflict|failed")
        if meta.get("state") == "merged":
            _valid_sha(meta, type_, "merged_sha")
    elif type_ == "delivery":
        _req_str(meta, type_, "artifact")
        if not (isinstance(meta.get("sha"), str)
                and SHA_RE.match(meta["sha"].strip())) and \
                not (isinstance(meta.get("hash"), str)
                     and len(meta["hash"].strip()) >= 16):
            raise SystemExit("evento delivery: meta.sha hex 7-64 o"
                             " meta.hash >=16 obligatorio")
    elif type_ == "interface-change":
        _req_str(meta, type_, "interface")
        if not isinstance(meta.get("breaking"), bool):
            raise SystemExit("evento interface-change: meta.breaking "
                             "obligatorio (true/false)")
    elif type_ == "approval":
        _req_str(meta, type_, "scope", "hash", "expires")
        meta["scope"] = _canonical_approval_scope(meta["scope"])
        if not _valid_approval_scope(meta["scope"]):
            raise SystemExit(
                "evento approval: meta.scope estructurado obligatorio"
                " (deploy:<artefacto>, retest_exception:<seq>,"
                " parity_exempt:<tarea>, zone_change:<tarea>:"
                "<origen>-><destino>, independence:<norm_a>:<norm_b>"
                " o token sin espacios); la prosa libre no autoriza")
        h = meta["hash"].strip()
        # Hash declarado no trivial en TODO scope (74): tambien
        # en objeto, donde la huella real va en el sello _board
        # y el declarado se conserva tal cual, sin reescribirlo
        # en silencio al contenido que haya al publicar.
        if not SHA_RE.match(h) or len(set(h.casefold())) < 4:
            raise SystemExit("evento approval: meta.hash debe ser hash"
                             " hex de 7-64 no trivial (no aaaaaaa ni"
                             " 0000000)")
        if not _expiry_within_horizon(meta["expires"]):
            raise SystemExit(
                "evento approval: meta.expires fecha ISO valida"
                f" obligatoria, maximo {MAX_APPROVAL_HORIZON_DAYS}"
                " dias desde hoy (una aprobacion no es eterna)")
    elif type_ == "approval-request":
        _req_str(meta, type_, "scope", clean=2)
        meta["scope"] = _canonical_approval_scope(meta["scope"])
        if not _valid_approval_scope(meta["scope"]):
            raise SystemExit(
                "evento approval-request: meta.scope estructurado"
                " obligatorio (deploy:<artefacto> o token sin"
                " espacios, no placeholder)")
        if "expires" in meta and not _expiry_within_horizon(
                meta["expires"]):
            raise SystemExit(
                "evento approval-request: meta.expires fecha ISO"
                f" valida si viene, maximo"
                f" {MAX_APPROVAL_HORIZON_DAYS} dias desde hoy")
    elif type_ == "dispatch-intent":
        # Solo lo escribe dispatch-intent (outbox); publish directo
        # se rechaza en publish(). Meta completa o no vale.
        _req_str(meta, type_, "idempotency_key", "agent",
                 "brief_hash", "deliverable", "deadline_at")
        if not re.fullmatch(r"[0-9a-f]{64}",
                            str(meta["brief_hash"]).strip()):
            raise SystemExit(
                "evento dispatch-intent: meta.brief_hash sha256"
                " hex de 64 obligatorio")
    elif type_ == "incident":
        if meta.get("state") not in {"open", "mitigated", "resolved"}:
            raise SystemExit("evento incident: meta.state debe ser "
                             "open|mitigated|resolved")
    elif type_ == "mode-change":
        _req_str(meta, type_, "from", "to", "reason")
        if not _clean_text(meta["reason"], 3):
            raise SystemExit("evento mode-change: meta.reason real"
                             " obligatorio")
        from_mode, from_level = _parse_mode_level(
            meta["from"], "evento mode-change meta.from")
        to_mode, to_level = _parse_mode_level(
            meta["to"], "evento mode-change meta.to")
        # Nivel suelto en meta (464): level/to_level/from_level
        # no se ignoran en silencio; o coinciden con el de
        # from/to o son el nivel efectivo de destino.
        for key, parsed in (("level", to_level),
                            ("to_level", to_level),
                            ("from_level", from_level)):
            if key in meta and meta[key] is not None:
                suelto = _norm_word(str(meta[key]))
                if suelto not in LEVELS:
                    raise SystemExit(
                        f"evento mode-change: meta.{key} nivel"
                        f" invalido: {meta[key]}")
                if parsed is not None and suelto != parsed:
                    raise SystemExit(
                        f"evento mode-change: meta.{key}={suelto}"
                        " contradice el nivel de from/to")
                if key != "from_level" and to_level is None:
                    to_level = suelto
                if key == "from_level" and from_level is None:
                    from_level = suelto
        if to_mode == "seguridad" and to_level == "expres":
            raise SystemExit("seguridad nunca es expres: usa profundo")
        if to_level:
            meta["to"] = f"{to_mode}/{to_level}"
        if from_level:
            meta["from"] = f"{from_mode}/{from_level}"
    elif type_ == "placement":
        _req_str(meta, type_, "url", "channel", "disclosure")
        if not valid_http_url(meta["url"]):
            raise SystemExit("evento placement: meta.url debe ser una URL"
                             " http(s) completa con host valido, sin"
                             " espacios")
        meta["url"] = norm_url(meta["url"], strict=True)
        if not _clean_text(meta["disclosure"], 10):
            raise SystemExit("evento placement: meta.disclosure texto"
                             " real del aviso publicado (>=10, no"
                             " placeholder)")
        if meta.get("status") not in PLACEMENT_STATUSES:
            raise SystemExit("evento placement: meta.status debe ser "
                             + "|".join(sorted(PLACEMENT_STATUSES)))
        if "expires" in meta and _expiry_dt(meta["expires"]) is None:
            raise SystemExit("evento placement: meta.expires debe ser fecha"
                             " o datetime ISO valido si viene")
        _opt_wave(meta, type_)
        if "tier" in meta and not (
                (isinstance(meta["tier"], str) and meta["tier"].strip())
                or (isinstance(meta["tier"], int)
                    and not isinstance(meta["tier"], bool)
                    and meta["tier"] >= 1)):
            raise SystemExit("evento placement: meta.tier texto no vacio o"
                             " entero >=1 si viene")
        if "asset" in meta:
            _req_str(meta, type_, "asset")
    elif type_ == "redemption":
        has_count, has_delta = "count" in meta, "delta" in meta
        if has_count == has_delta:
            raise SystemExit("evento redemption: meta.count o meta.delta,"
                             " exactamente uno de los dos")
        key = "count" if has_count else "delta"
        v = meta[key]
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise SystemExit(f"evento redemption: meta.{key} entero >=0"
                             " obligatorio")
        _opt_wave(meta, type_)
    elif type_ == "security-scope":
        for key in ("target", "version", "authorization", "lab",
                    "out_of_scope", "disclosure_contact", "stop_rules"):
            if not _clean_text(meta.get(key), 3):
                raise SystemExit(
                    f"evento security-scope: meta.{key} texto real"
                    " obligatorio (no placeholder)")
    elif type_ == "poc":
        if not reply_to:
            raise SystemExit("evento poc: --reply-to al finding obligatorio")
        _req_str(meta, type_, "command", "environment", "impact",
                 clean=2)
        if meta.get("result") not in {"reproduced", "not-reproduced"}:
            raise SystemExit("evento poc: meta.result debe ser "
                             "reproduced|not-reproduced")
        if meta.get("safe_poc") is not True:
            raise SystemExit("evento poc: meta.safe_poc debe ser true "
                             "(prueba acotada, sin dano ni exfiltracion)")
    elif type_ == "disclosure":
        _req_str(meta, type_, "channel")
        if meta.get("status") not in DISCLOSURE_STATUSES:
            raise SystemExit("evento disclosure: meta.status debe ser "
                             + "|".join(sorted(DISCLOSURE_STATUSES)))
        if "cve" in meta:
            cve = str(meta["cve"]).strip().upper()
            m = re.fullmatch(r"CVE-(\d{4})-(\d{4,10})", cve)
            year = int(m.group(1)) if m else 0
            if not m or not (1999 <= year <=
                             datetime.now(timezone.utc).year + 1) \
                    or int(m.group(2)) == 0:
                raise SystemExit("evento disclosure: meta.cve debe ser"
                                 " CVE-AAAA-NNNN plausible si viene")
            meta["cve"] = cve
        if meta.get("status") == "cve-assigned" and "cve" not in meta:
            raise SystemExit("evento disclosure: cve-assigned exige meta.cve")
        if "embargo_until" in meta:
            embargo = _expiry_dt(meta["embargo_until"])
            if embargo is None:
                raise SystemExit("evento disclosure: meta.embargo_until debe "
                                 "ser fecha ISO valida si viene")
            if meta.get("status") == "published" and \
                    embargo > datetime.now(timezone.utc):
                raise SystemExit("evento disclosure: published con"
                                 " embargo futuro es contradictorio")
        if "coverage" in meta and not _clean_text(meta["coverage"], 10):
            raise SystemExit("evento disclosure: meta.coverage texto de"
                             " cobertura real si viene")
        if "findings" in meta and not (
                isinstance(meta["findings"], list)
                and meta["findings"]
                and all(isinstance(x, int) and not isinstance(x, bool)
                        and x > 0 for x in meta["findings"])):
            raise SystemExit("evento disclosure: meta.findings lista de"
                             " seqs de findings si viene")
    elif type_ == "protocol":
        # Completo o no es protocolo: pregunta, umbral, regla de
        # decision, queries, inclusion, exclusion, corte y parada.
        for key in ("question", "decision", "cutoff", "stop_rule"):
            if not _clean_text(meta.get(key), 3,
                               numeric_placeholder=True):
                raise SystemExit(
                    f"evento protocol: meta.{key} texto real obligatorio"
                    " (protocolo completo)")
        if _expiry_dt(meta["cutoff"]) is None:
            raise SystemExit("evento protocol: meta.cutoff fecha ISO"
                             " valida obligatoria")
        th = meta.get("threshold")
        if not (_clean_text(th, 2, numeric_placeholder=True)
                or _finite_number(th)):
            raise SystemExit("evento protocol: meta.threshold obligatorio"
                             " (texto no vacio o numero finito)")
        for key in ("queries", "inclusion", "exclusion"):
            _req_list(meta, type_, key, minimum=1, clean=3,
                      numeric_placeholder=True)


def _norm_summary(text):
    t = unicodedata.normalize("NFKD", _strip_format(text))
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    t = re.sub(r"\d+", "#", t)
    t = re.sub(r"[^a-z# ]+", " ", t)
    return " ".join(t.split())


REPLY_TYPES = {
    "claim": {"question"},
    "source": {"claim"},
    "experiment": {"hypothesis"},
    "poc": {"finding"},
}


def _meta_key(meta, type_=None, exact=False):
    """Meta sustantiva comparable (538/544): exclusiones SOLO en el
    nivel superior (reservadas de la pizarra y amendment_reason/
    date); anidadas, esas claves son sustantivas ('limits.status'
    no se lava). Excepcion: 'status' en placement/disclosure y
    'verdict' en attempt son del usuario, no de la pizarra, y
    cuentan aunque sean reservadas en otros tipos. Strings por
    esqueleto, numeros como float, bool distinto de int (True != 1)
    y tipos etiquetados para que 1 != '1' != True."""
    keep = set()
    if type_ in ("placement", "disclosure"):
        keep.add("status")
    if type_ == "attempt":
        keep.add("verdict")

    def norm(v):
        if isinstance(v, dict):
            return ("dict", tuple(sorted(
                (str(k), norm(x)) for k, x in v.items())))
        if isinstance(v, list):
            return ("list", tuple(norm(x) for x in v))
        if isinstance(v, bool):
            return ("bool", v)
        if v is None:
            return ("none",)
        if isinstance(v, (int, float)):
            return ("num", float(v))
        return ("str", _exact_text(str(v)) if exact
                else _skeleton(str(v)))

    top = {k: v for k, v in (meta or {}).items()
           if k in keep or (k not in RESERVED_META
                            and k not in ("amendment_reason",
                                          "amendment_date"))}
    return norm(top)


def _exact_text(s):
    """Texto exacto salvo invisibles/espacios/NFC: 'si' != 'sí',
    'nino.py' != 'niño.py', cirilica != latina (z36 F2). Para la
    comparacion de tercero en supersedes el esqueleto confundeable
    es demasiado laxo: cambiar un acento cambia el significado."""
    t = unicodedata.normalize("NFC", _strip_format(s))
    return " ".join(t.split())


def _supersede_key(type_, meta, summary, reply_to, detail="",
                   evidence="", task_id=None, severity="info",
                   confidence="suspected", topics=(), files=()):
    """Comparacion total (544, default-deny): un tercero (ni autor
    original ni lider) solo puede superseder si el contenido
    sustantivo es IDENTICO para TODO tipo de evento: summary/
    detail/evidence y meta por texto exacto (solo invisibles/
    espacios/NFC se normalizan), reply_to, tarea, severidad,
    confianza, topics y files. Autor original o lider si cambian."""
    return (_exact_text(summary or ""), _exact_text(detail or ""),
            _exact_text(evidence or ""),
            _meta_key(meta, type_, exact=True),
            reply_to, task_id, severity, confidence,
            tuple(topics or ()), tuple(files or ()))


def _validate_supersedes(db, run, author, author_row, type_, summary,
                         severity, confidence, detail, evidence,
                         topics, files, task_id, reply_to, namespace,
                         meta, supersedes):
    """Puerta completa de supersedes; se llama antes (fail-fast) y
    OTRA VEZ dentro de write_txn (TOCTOU z09 F6/z36 F1: entre el
    pre-check y el INSERT el original puede ser rechazado/
    verificado o el autor degradado). Superseder un RECHAZADO no
    resucita: para eso esta el re-verdict sobre el mismo seq
    (evidencia + otro verificador) o publicar nuevo sin supersedes."""
    old = require_event(db, supersedes, "supersedes")
    if reply_to and supersedes == reply_to:
        raise SystemExit(
            "supersedes y reply-to no pueden ser el mismo evento")
    if old["run_id"] and old["run_id"] != run["run_id"]:
        raise SystemExit("supersedes es de otro run")
    if old["status"] == "duplicate":
        raise SystemExit(
            f"supersedes #{supersedes} duplicado de"
            f" #{meta_of(old).get('duplicate_of')}: supersede el"
            " canonico o undedup primero")
    if old["status"] == "rejected":
        raise SystemExit(
            f"supersedes #{supersedes} rechazado: no resucita por"
            " supersedes (salta el re-verdict con evidencia y otro"
            " verificador); re-verdict sobre ese seq o publica"
            " nuevo sin --supersedes")
    if old["type"] != type_:
        raise SystemExit(
            f"supersedes exige mismo tipo: {type_} no puede"
            f" superseder {old['type']} #{supersedes}")
    if norm_topic(old["namespace"] or "") != (namespace or ""):
        raise SystemExit("supersedes exige mismo namespace")
    original_author = _event_chain(db, old)[0]["author"]
    es_original = norm_agent(author) == norm_agent(original_author)
    if not es_original and not is_lead(author_row) and (
            type_ in GOVERNANCE_TYPES
            or (type_ in VERDICT_TYPES
                and old["status"] == "verified")):
        raise SystemExit(
            f"supersedes de {type_} #{supersedes} ajeno: solo su"
            f" autor original ({original_author}) o"
            " lider/coordinador")
    if not es_original and not is_lead(author_row):
        eff_conf = confidence
        if type_ in ("finding", "claim") or (
                type_ == "test-result"
                and meta.get("exit_code") != 0):
            eff_conf = "suspected"
        new_key = _supersede_key(
            type_, meta, summary, reply_to, detail or "",
            evidence or "", task_id, severity, eff_conf,
            topics, files)
        old_key = _supersede_key(
            type_, meta_of(old), old["summary"], old["reply_to"],
            old["detail"] or "", old["evidence"] or "",
            old["task_id"], old["severity"], old["confidence"],
            jlist(old["topics"]), jlist(old["files"]))
        if new_key != old_key:
            raise SystemExit(
                f"supersedes de {type_} #{supersedes} ajeno"
                " cambiando lo sustantivo: solo su autor original"
                f" ({original_author}) o lider/coordinador;"
                " un tercero solo puede duplicarlo identico")
    if SEVERITY_ORDER[severity] < SEVERITY_ORDER[old["severity"]]:
        raise SystemExit(
            "supersedes no puede bajar la severidad del original"
            f" ({old['severity']} -> {severity}): el reemplazo debe"
            " llegar al menos igual de fuerte")
    if type_ == "placement" and norm_url(
            meta_of(old).get("url"), strict=True) != meta["url"]:
        raise SystemExit("supersedes de placement solo desde la"
                         " misma URL normalizada")
    if type_ == "protocol" and not (
            _clean_text(meta.get("amendment_reason"), 3)
            and _expiry_dt(meta.get("amendment_date"))):
        raise SystemExit(
            "enmienda de protocolo exige meta.amendment_reason y"
            " meta.amendment_date ISO")
    branch = db.execute(
        "SELECT seq FROM events WHERE supersedes=?"
        " AND status<>'rejected'", (supersedes,)).fetchone()
    if branch:
        raise SystemExit(
            f"#{supersedes} ya esta superado por #{branch['seq']};"
            " supersede ese, no ramifiques")
    return old


def _validate_mode_change(db, run, author, meta):
    """Lider + from vigente; tambien dentro de write_txn."""
    if not is_lead(find_agent(db, author)):
        raise SystemExit(
            "mode-change solo lo registra lider/coordinador")
    from_mode, from_level = _parse_mode_level(meta["from"], "from")
    to_mode, to_level = _parse_mode_level(meta["to"], "to")
    for key in ("level", "to_level"):
        if meta.get(key) is not None:
            suelto = _norm_word(str(meta[key]))
            if suelto not in LEVELS or (
                    to_level is not None and suelto != to_level):
                raise SystemExit(
                    f"mode-change meta.{key} contradice meta.to")
            to_level = to_level or suelto
    to_level = to_level or (
        "profundo" if to_mode == "seguridad"
        else run["level"] or "estandar")
    # El nivel efectivo queda registrado en meta.to (464): lo
    # publicado no contradice el nivel que entra en el run.
    meta["to"] = f"{to_mode}/{to_level}"
    meta["from"] = f"{from_mode}/{from_level or run['level']}"
    if from_mode != run["mode"] or (
            from_level and from_level != run["level"]):
        raise SystemExit(
            f"mode-change from no coincide con el vigente"
            f" ({run['mode']}/{run['level']}): from={meta['from']}")
    if to_mode == "seguridad" and to_level == "expres":
        raise SystemExit("seguridad nunca es expres")
    if (to_mode, to_level) == (run["mode"], run["level"]):
        raise SystemExit("mode-change sin cambio de modo/nivel")


# severity/confidence/status/meta mutan legitimo (dedup/verdict/
# normalizacion): fuera de la cadena, declarado.
_CHAIN_FIELDS = ("seq", "ts", "author", "type",
                 "summary", "detail", "evidence",
                 "topics", "files", "supersedes",
                 "reply_to", "namespace", "run_id")


def _event_chain_hash(row, prev_hash):
    """424: hash de los campos inmutables del evento encadenado
    al anterior. status/meta mutan legitimo (verdict/dedup) y
    quedan fuera, declarado: reescribir summary/detail/autor o
    borrar/reordenar eventos sellados rompe la cadena."""
    payload = json.dumps(
        [prev_hash] + [row[f] if isinstance(
            row[f], (str, int, float, type(None)))
            else repr(row[f]) for f in _CHAIN_FIELDS],
        ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _seal_event(db, seq):
    if "hash" not in _cols(db, "events"):
        return
    row = db.execute("SELECT * FROM events WHERE seq=?",
                     (seq,)).fetchone()
    prev = db.execute(
        "SELECT hash FROM events WHERE seq<? AND hash IS NOT NULL"
        " ORDER BY seq DESC LIMIT 1", (seq,)).fetchone()
    prev_hash = prev[0] if prev else "genesis"
    db.execute("UPDATE events SET prev_hash=?,hash=? WHERE seq=?",
               (prev_hash, _event_chain_hash(row, prev_hash), seq))


def _chain_problems(db):
    if "events" not in _tables(db) or \
            "hash" not in _cols(db, "events"):
        return [], None
    problems, legacy, prev_hash, sealed = [], 0, "genesis", 0
    for row in db.execute("SELECT * FROM events ORDER BY seq"):
        if not row["hash"]:
            legacy += 1
            continue
        sealed += 1
        if row["prev_hash"] != prev_hash:
            problems.append(
                f"cadena-hash:seq {row['seq']} prev_hash no casa")
        if _event_chain_hash(row, row["prev_hash"] or "") \
                != row["hash"]:
            problems.append(
                f"cadena-hash:seq {row['seq']} contenido "
                "reescrito tras sellar")
        prev_hash = row["hash"]
    return problems, {"sealed": sealed,
                      "legacy_without_hash": legacy,
                      "ok": not problems}


def _fanout(db, author, severity, topics, files, recipients):
    """Destinatarios de un publish. Se calcula DENTRO de write_txn
    (z03 F3): fuera del lock, un agente que pasa a done recibia y
    bloqueaba, y un suscriptor nuevo registrado entre el snapshot
    y el INSERT perdia el aviso con el watermark ya avanzado."""
    subs = _subscriptions(db)
    warnings = []
    if recipients:
        routing = "explicit"
        delivered = []
        for r in recipients:
            if r == author:
                continue
            if r not in subs or subs[r]["status"] != "active":
                estado = subs[r]["status"] if r in subs else "ausente"
                warnings.append(
                    f"destinatario {r} esta {estado}: no se"
                    " le entrega ni bloquea el cierre")
                continue
            delivered.append(r)
    elif severity == "info":
        routing = "info-sin-destinatarios"
        delivered = []
    elif not topics and not files:
        routing = "broadcast"
        delivered = sorted(n for n, s in subs.items()
                           if s["status"] == "active" and n != author)
    else:
        routing = "subscription"
        delivered = []
        for name, s in subs.items():
            if name == author or s["status"] != "active":
                continue
            if match_any(s["topics"], topics, "topic") or \
                    any(patterns_overlap(p, f) if _has_glob(f)
                        else pattern_match(p, f)
                        for p in s["files"] for f in files):
                delivered.append(name)
        delivered.sort()
    if severity in ("important", "critical") and not delivered:
        leaders = [n for n, s in subs.items()
                   if s["status"] == "active" and n != author
                   and is_lead(find_agent(db, n))]
        if leaders:
            delivered = sorted(leaders)[:1]
            routing = routing + "+lider"
            warnings.append(
                "sin suscriptores: entregado al lider para que no se"
                " pierda el aviso")
    return delivered, routing, warnings


def _piggyback_heartbeat(db, agent, run_id):
    """572: liveness sin comando extra: publish/ack/claim del
    dueno renuevan heartbeat y el lease (no caducado) de sus
    tareas vivas + reservas de esas tareas, en la misma
    transaccion. Identidad ya comprobada por el llamante (token
    si hay hash). Lease caducado no resucita: claim/reclaim.
    784: sin identidad probada (agente sin hash en pizarra con
    tokens) solo se marca heartbeat: no se prolonga un lease
    inutilizable ni ajeno por nombre."""
    db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?"
               " AND status='active'", (now(), agent))
    if not _identity_proven(db, agent):
        return []
    live = [r[0] for r in db.execute(
        "SELECT id FROM tasks WHERE owner=? AND run_id=?"
        " AND status IN ('running','blocked','review')"
        " AND (lease_expires_at IS NULL OR lease_expires_at>=?)",
        (agent, run_id, now()))
        if not _deadline_intento_vencido(db, r[0], agent)]
    if live:
        ph = ",".join("?" * len(live))
        db.execute(
            f"UPDATE tasks SET lease_expires_at=? WHERE id IN ({ph})",
            (lease_until(), *live))
        db.execute(
            "UPDATE reservations SET expires_at=MAX(expires_at,?)"
            f" WHERE owner=? AND task_id IN ({ph})"
            " AND expires_at>=?",
            (_plus_minutes(RESERVATION_TTL_MINUTES), agent,
             *live, now()))
    return live


_ESCANER_PUBLISH = None
_MEMORIA_MOD = None


def _memoria():
    """scripts/memoria.py (F3): memoria destilada JSONL + FTS5."""
    global _MEMORIA_MOD
    if _MEMORIA_MOD is None:
        try:
            import memoria as _mod
        except ImportError:
            import importlib.util as _ilu
            _spec = _ilu.spec_from_file_location(
                "memoria",
                os.path.join(os.path.dirname(
                    os.path.abspath(__file__)), "memoria.py"))
            _mod = _ilu.module_from_spec(_spec)
            sys.modules.setdefault("memoria", _mod)
            _spec.loader.exec_module(_mod)
        _MEMORIA_MOD = _mod
    return _MEMORIA_MOD
_DEDUP = None
_DEDUP_TRIED = False


def _dedup():
    """scripts/dedup.py hermano (F3); None si no viaja con board
    (publish cae al aviso exacto legado, dedup-candidates/dedup
    lo dicen). Nunca rompe publish por ausencia del modulo."""
    global _DEDUP, _DEDUP_TRIED
    if not _DEDUP_TRIED:
        _DEDUP_TRIED = True
        try:
            import dedup as _mod
        except ImportError:
            try:
                import importlib.util as _ilu
                _spec = _ilu.spec_from_file_location(
                    "dedup",
                    os.path.join(os.path.dirname(
                        os.path.abspath(__file__)), "dedup.py"))
                _mod = _ilu.module_from_spec(_spec)
                sys.modules.setdefault("dedup", _mod)
                _spec.loader.exec_module(_mod)
            except Exception:
                _mod = None
        _DEDUP = _mod
    return _DEDUP


def _escaner():
    global _ESCANER_PUBLISH
    if _ESCANER_PUBLISH is None:
        try:
            import _escaner as _mod
        except ImportError:  # board cargado por ruta sin scripts/
            import importlib.util as _ilu
            _spec = _ilu.spec_from_file_location(
                "_escaner",
                os.path.join(os.path.dirname(
                    os.path.abspath(__file__)), "_escaner.py"))
            _mod = _ilu.module_from_spec(_spec)
            sys.modules.setdefault("_escaner", _mod)
            _spec.loader.exec_module(_mod)
        _ESCANER_PUBLISH = _mod
    return _ESCANER_PUBLISH



def _flujo_hex(texto):
    """Solo digitos hex en minuscula: el token pegado a letras
    (x<token>y), partido por espacios/guiones/comillas o
    repartido entre campos queda contiguo en el flujo (748)."""
    return re.sub(r"[^0-9a-f]", "", str(texto or "").lower())


def _contiene_credencial(hashes, leases, texto):
    flujo = _flujo_hex(texto)
    if leases and any(lease in flujo for lease in leases):
        return "lease-token"
    if hashes and len(flujo) >= 64:
        for i in range(len(flujo) - 63):
            if hashlib.sha256(
                    flujo[i:i + 64].encode()).hexdigest() in hashes:
                return "token-agente"
    return None


def _check_sin_secretos(db, campos, accion="publish"):
    """Puerta unica de escritura (614/748/788/790/795): todo texto
    que se persiste (evento, tarea, veredicto, agente, memoria,
    run, coste, reserva, backup) pasa por el escaner completo de
    scripts/_escaner.py sobre el conjunto de campos genericos, en
    dos representaciones de la misma puerta: pares clave=valor
    por linea (meta anidada incluida: {"password": <valor>},
    lista partida y numeros cuentan) y hojas unidas con " ; "
    (etiqueta en un campo + valor en otro). Serializar meta como
    JSON fabricaba asignaciones falsas (meta.authorization de
    security-scope es prosa descriptiva, location=src/auth.py
    seguido de otra clave, evidence con "auth" y un exit_code en
    meta): la clave authorization viaja como valor suelto en los
    pares y su valor sigue escaneado en las hojas (un token ahi
    cae) y como cabecera si trae esquema Bearer/Basic/Digest.
    campos: (campo, valor) generico o (campo, valor, False)
    solo-credencial (rutas/ids/nombres: sin escaneo generico,
    pero el token/lease propio se busca igual). El token de un
    agente y el lease vigente se buscan en el flujo hex de TODAS
    las hojas (pegado a letras, partido por separadores o entre
    campos/valores de meta), con y sin claves de meta en el
    flujo: una clave hex entre las dos mitades no lo rompe y la
    clave igual al token tambien cae. Media token (32+ hex) en
    campo identificador (topics/namespace/recipients) se rechaza
    por contexto: el sha va en meta.sha, no en el topic. El
    rechazo nunca imprime el valor."""
    # 795: meta se valida por tamano/nodos antes de recoger
    # hojas o escanear, venga de publish o de un llamante
    # directo con dict (9000 entradas: ~2,4 s de escaneo para
    # un rechazo por tamano).
    for _item in campos:
        if _item[0] == "meta" and isinstance(
                _item[1], (dict, str)) and _item[1]:
            parse_meta(_item[1])
    hojas = []  # (campo, texto, generico, es_clave)
    lineas = []

    def recoger(campo, obj, generico, ruta=None):
        if obj is None or isinstance(obj, bool):
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                hojas.append((campo, str(k), generico, True))
                ruta_k = str(k) if ruta is None else f"{ruta}.{k}"
                if generico and str(k).lower() == "authorization" \
                        and campo == "meta" \
                        and isinstance(v, str):
                    # Prosa descriptiva del esquema (security-
                    # scope), no una cabecera: valor suelto en
                    # pares, cabecera solo si trae esquema.
                    lineas.append(v)
                    if re.match(r"(?i)(bearer|basic|digest|"
                                r"negotiate|ntlm)\s+\S", v):
                        lineas.append(f"authorization: {v}")
                    elif re.fullmatch(r"\S{12,}", v) and \
                            any(c.isdigit() for c in v) and \
                            any(c.isalpha() for c in v):
                        # Token pelado, no prosa de una palabra.
                        lineas.append(f"authorization={v}")
                    hojas.append((campo, v, generico, False))
                else:
                    recoger(campo, v, generico, ruta_k)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                recoger(campo, v, generico, ruta or campo)
        else:
            hojas.append((campo, str(obj), generico, False))
            if generico:
                lineas.append(f"{ruta}={obj}" if ruta
                              else str(obj))

    for item in campos:
        campo, valor = item[0], item[1]
        generico = item[2] if len(item) > 2 else True
        if valor is None or valor == "" or valor == [] \
                or valor == {}:
            continue
        recoger(campo, valor, generico)
    if not hojas:
        return
    hallazgos = []
    genericas = [h for h in hojas if h[2]]
    if genericas:
        hallazgos = _escaner().scan_secrets("\n".join(lineas))
        if not hallazgos and \
                sum(len(h[1]) for h in genericas) <= 20000:
            # Hojas unidas: etiqueta+valor entre campos se caza
            # (password ; <token>) sin fabricar una frase
            # artificial con las hojas seguidas. Con meta enorme
            # los pares ya llevan clave/valor; duplicar hojas
            # quemaba CPU (795).
            hallazgos = _escaner().scan_secrets(
                " ; ".join(h[1] for h in genericas))
    if not hallazgos:
        # Credenciales propias: hashes de agentes + leases vivos.
        try:
            hashes = {fila[0] for fila in db.execute(
                "SELECT token_hash FROM agents "
                "WHERE token_hash IS NOT NULL AND token_hash<>''")}
        except Exception:  # pizarra aun sin tabla agents (init)
            hashes = set()
        try:
            leases = {str(fila[0]).lower() for fila in db.execute(
                "SELECT lease_token FROM tasks "
                "WHERE lease_token IS NOT NULL AND lease_token<>''")}
        except Exception:
            leases = set()
        if hashes or leases:
            hay_claves = any(h[3] for h in hojas)
            for excluir_claves in (True, False):
                tipo = _contiene_credencial(
                    hashes, leases, "".join(
                        h[1] for h in hojas
                        if not (excluir_claves and h[3])))
                if tipo:
                    hallazgos = [{"tipo": tipo, "linea": 1}]
                    break
                if not hay_claves:
                    break
    if not hallazgos:
        for campo, hoja, _g, _c in hojas:
            if campo in ("topics", "namespace", "recipients",
                         "to") and re.search(r"[0-9a-fA-F]{32,}",
                                              hoja):
                hallazgos = [{"tipo": "token-agente-parcial",
                              "linea": 1}]
                break
    if hallazgos:
        detalle = ", ".join(
            f"{h['tipo']} (linea {h['linea']})"
            for h in hallazgos[:5])
        campos_txt = "/".join(dict.fromkeys(c for c, _v, _g, _k
                                           in hojas))
        raise SystemExit(
            f"{accion} rechazado: posible secreto/PII en "
            f"{campos_txt}: {detalle}. Redacta el valor "
            f"(sustituyelo por REDACTED) y reintenta; "
            f"el valor no se ha guardado ni se imprime")


def publish(db, author, type_, summary, severity="info",
            confidence="suspected", detail="", evidence="", topics=None,
            files=None, task_id=None, recipients=None, supersedes=None,
            namespace=None, expect_version=None, reply_to=None, meta=None,
            _internal=False, agent_token=None):
    """Publica con identidad canonica, referencias por tipo,
    supersedes del mismo tipo sin branching, y escritura en una
    transaccion que revalida run abierto/CAS/supersedes dentro del
    lock. _internal: solo close (final-report dentro de su txn no
    pasa por aqui; ver cmd_close)."""
    run = require_open_run(db, "publicar")
    author_row = require_active_agent(db, author, "autor")
    author = author_row["name"]
    if not _internal:
        _check_agent_token(db, author, agent_token)
    if type_ not in EVENT_TYPES:
        raise SystemExit(f"tipo invalido: {type_} (validos: {sorted(EVENT_TYPES)})")
    if type_ == "dispatch-intent" and not _internal:
        raise SystemExit(
            "dispatch-intent no se publica a mano: usa el comando"
            " dispatch-intent (escribe outbox + evento en una txn)")
    if severity not in SEVERITIES:
        raise SystemExit(f"severidad invalida: {severity}")
    if confidence not in CONFIDENCES:
        raise SystemExit(f"confianza invalida: {confidence}")
    # 681: cota de longitud antes que cualquier escaneo del texto.
    for _what, _val, _max in (("summary", summary, MAX_SUMMARY_CHARS),
                              ("detail", detail or "", MAX_TEXT_CHARS),
                              ("evidence", evidence or "",
                               MAX_TEXT_CHARS)):
        if len(_val or "") > _max:
            raise SystemExit(
                f"{_what} demasiado largo: {len(_val)} caracteres"
                f" (max {_max})")
    if not _visible_text(summary):
        raise SystemExit("summary vacio (sin caracteres visibles)")
    if _has_controls(summary):
        raise SystemExit(
            "summary con controles Cc/Cf/ANSI o salto de linea:"
            " una linea sin secuencias de terminal ni bidi")
    if _has_controls(detail or "", allow_newline=True) or \
            _has_controls(evidence or "", allow_newline=True):
        raise SystemExit(
            "detail/evidence con controles Cc/Cf/ANSI (solo se"
            " permiten salto de linea y tabulador)")
    _check_clean(summary, "summary")
    _check_clean(detail or "", "detail")
    _check_clean(evidence or "", "evidence")
    # 795: tamano/nodos/profundidad de meta ANTES de escanear:
    # una meta de 9000 entradas quemaba ~2,4 s CPU de escaneo
    # para rechazarse despues por tamano. Se escanea raw_meta
    # (con reservadas: su valor tampoco entra en claro).
    raw_meta = parse_meta(meta)
    meta = strip_reserved(raw_meta)
    if type_ == "attempt" and "verdict" in raw_meta:
        meta["verdict"] = raw_meta["verdict"]
    if type_ in ("placement", "disclosure") and "status" in raw_meta:
        meta["status"] = raw_meta["status"]
    # 748+788: todos los campos que acaban en la pizarra/
    # snapshot en UNA puerta: topics, files, namespace,
    # destinatarios y meta (claves y valores) tambien; task/
    # author/recipients solo-credencial.
    _check_sin_secretos(
        db, [("summary", summary), ("detail", detail or ""),
             ("evidence", evidence or ""),
             ("namespace", namespace or ""),
             ("task", task_id or "", False),
             ("author", author, False)]
        + [("topics", t) for t in (topics or [])]
        + [("files", f) for f in (files or [])]
        + [("recipients", r, False) for r in (recipients or [])]
        + [("meta", raw_meta)], "publish")
    if len(topics or []) > MAX_TOPICS_FILES or \
            len(files or []) > MAX_TOPICS_FILES:
        raise SystemExit(
            f"topics/files por evento max {MAX_TOPICS_FILES}")
    if len(recipients or []) > MAX_RECIPIENTS:
        raise SystemExit(f"destinatarios por evento max {MAX_RECIPIENTS}")
    topics = norm_topics(topics or [])
    files = norm_files(files or [])
    validate_patterns(topics, "topic")
    validate_patterns(files, "file")
    if supersedes is not None:
        _valid_seq(supersedes, "--supersedes")
    if reply_to is not None:
        _valid_seq(reply_to, "--reply-to")
    if expect_version is not None and (
            isinstance(expect_version, bool)
            or not isinstance(expect_version, int)
            or not (0 <= expect_version <= MAX_SEQ)):
        raise SystemExit("--expect-version fuera de rango")
    namespace = norm_topic(namespace) if namespace else None
    recipients = sorted({canon_agent(db, r, "destinatario")
                         for r in (recipients or []) if str(r).strip()})
    # 563: retest llega al autor del finding y a su verificador,
    # no cae en info-sin-destinatarios.
    if type_ == "test-result" and isinstance(
            meta.get("retest_of"), int):
        _orig = db.execute(
            "SELECT author,meta FROM events WHERE seq=?",
            (meta["retest_of"],)).fetchone()
        if _orig:
            _extra = {_orig["author"],
                      meta_of(_orig).get("verifier")}
            recipients = sorted(set(recipients) | {
                canon_agent(db, r, "destinatario")
                for r in _extra if r and str(r).strip()
                and find_agent(db, r)})
    if task_id:
        task_id = require_task_run(db, task_id, run)["id"]
    # 573: herencia task/files desde la unica tarea viva del
    # autor si no se pasa --task (73-100% eventos sin task).
    # Con varias vivas no se adivina: aviso en el resultado.
    inherited_task = False
    ambiguous_live = []
    expired_live = []
    sin_tarea_viva = False
    if not task_id:
        rows = db.execute(
            "SELECT id,files,lease_expires_at FROM tasks"
            " WHERE owner=? AND run_id=?"
            " AND status IN ('running','blocked','review')"
            " ORDER BY id", (author, run["run_id"])).fetchall()
        # 786: heredar solo de tarea con lease VIVO; una caducada
        # ya no es del autor a efectos de fencing (otro puede
        # reclamarla) y atribuirle el evento falsea la traza.
        live = [r for r in rows if not r["lease_expires_at"]
                or r["lease_expires_at"] >= now()]
        expired_live = [r["id"] for r in rows
                        if r["lease_expires_at"]
                        and r["lease_expires_at"] < now()]
        if len(live) == 1:
            task_id = live[0]["id"]
            inherited_task = True
            if not files:
                files = norm_files(jlist(live[0]["files"]))
                validate_patterns(files, "file")
        elif len(live) > 1:
            ambiguous_live = [r["id"] for r in live]
        elif not live and not is_lead(find_agent(db, author)):
            # 573 residual: sin tarea viva el evento queda sin
            # traza de tarea; se avisa, no se inventa una.
            sin_tarea_viva = True
    if severity == "important" and supersedes is not None \
            and not recipients and not topics and not files:
        # Reemplazo sin zona propia: hereda la audiencia del
        # original (topics/files o destinatarios entregados), no
        # degrada ni rebroadcast: llega a quien ya lo recibio.
        old_ev = db.execute(
            "SELECT topics,files FROM events WHERE seq=? AND run_id=?",
            (supersedes, run["run_id"])).fetchone()
        if old_ev:
            topics = norm_topics(jlist(old_ev["topics"]))
            files = norm_files(jlist(old_ev["files"]))
            if not topics and not files:
                recipients = sorted({r[0] for r in db.execute(
                    "SELECT recipient FROM deliveries"
                    " WHERE event_seq=?", (supersedes,))})
    degraded_from = None
    if severity == "important" and not recipients \
            and not topics and not files:
        # F0 (a08): important sin destinatario ni zona era
        # broadcast a todo activo y deuda de ack para todos
        # (97,2% de entregas). Se degrada a info con aviso;
        # dirigido (recipients/topics/files, incl. files
        # heredados de la tarea) conserva important y critical
        # sin zona sigue broadcast intacto.
        degraded_from = "important"
        severity = "info"
    reply_event = None
    if reply_to is not None:
        reply_event = require_event(db, reply_to, "reply-to")
        if reply_event["run_id"] and reply_event["run_id"] != run["run_id"]:
            raise SystemExit("reply-to es de otro run")
        allowed = REPLY_TYPES.get(type_)
        if allowed and reply_event["type"] not in allowed:
            raise SystemExit(
                f"evento {type_}: --reply-to debe ser"
                f" {'/'.join(sorted(allowed))}, no"
                f" {reply_event['type']} #{reply_to}")
        if reply_event["status"] in ("rejected", "duplicate") \
                or reply_event["seq"] in _superseded_seqs(db):
            raise SystemExit(
                f"reply-to #{reply_to} rechazado/superado: no esta"
                " vigente, responde al evento vigente")
    validate_event(type_, meta, reply_to)
    if type_ in ("finding", "hypothesis") and not _clean_text(
            summary, 2):
        raise SystemExit(
            f"evento {type_}: summary texto real obligatorio"
            " (no placeholder)")
    approval_stamp = None
    if type_ == "approval":
        obj = _approval_object(meta.get("scope"))
        if obj is not None:
            kind, ident, extra = obj
            if kind == "finding":
                target_ev = db.execute(
                    "SELECT * FROM events WHERE seq=?",
                    (ident,)).fetchone()
                if not target_ev or target_ev["type"] != "finding" \
                        or (target_ev["run_id"]
                            and target_ev["run_id"] != run["run_id"]):
                    raise SystemExit(
                        "approval retest_exception: el finding"
                        f" #{ident} no existe todavia; no se aprueba"
                        " un objeto futuro")
            elif kind == "deploy":
                delivery = None
                for e in _vigente_events(db, "delivery"):
                    if meta_of(e).get("artifact") == ident:
                        delivery = e
                if delivery is None:
                    raise SystemExit(
                        f"approval deploy:{ident}: no hay delivery"
                        " vigente de ese artefacto; publica primero"
                        " delivery con meta.artifact y meta.sha, no"
                        " se aprueba un artefacto futuro")
                dm = meta_of(delivery)
                real = str(dm.get("sha") or dm.get("hash")
                           or "").strip()
                declared = str(meta.get("hash") or "").strip()
                if not real or not (
                        real.casefold().startswith(
                            declared.casefold())
                        and len(declared) >= 7):
                    raise SystemExit(
                        f"approval deploy:{ident}: meta.hash"
                        f" {declared!r} no casa con el sha/hash de"
                        " la delivery vigente; el hash ata la"
                        " aprobacion al artefacto exacto")
                meta["hash"] = real
            elif kind == "independence":
                # 500: excepcion anti-alias solo con aprobacion
                # de lider autenticado (publish ya exigio su
                # token si tiene hash) y ajeno a la pareja: nadie
                # se declara independiente de su alias. La pareja
                # debe existir y colisionar de verdad; si no
                # colisiona no hace falta excepcion.
                pair = _parse_independence_scope(meta.get("scope"))
                if pair is None:
                    raise SystemExit(
                        "approval independence: scope invalido"
                        " (independence:<norm_a>:<norm_b> pareja"
                        " ordenada percent-codificada)")
                if not is_lead(author_row):
                    raise SystemExit(
                        "approval independence: solo lider/"
                        "coordinador autenticado declara la"
                        " excepcion anti-alias")
                if _board_has_tokens(db) and not (
                        "token_hash" in author_row.keys()
                        and author_row["token_hash"]):
                    raise SystemExit(
                        "approval independence: el lider no tiene"
                        " token en una pizarra con tokens; nombrar"
                        " al lider no es credencial: acuña primero"
                        " su token y publica con el")
                if any(_independence_same(author, p) for p in pair):
                    raise SystemExit(
                        "approval independence: el lider que"
                        " aprueba no puede ser de la pareja"
                        f" {pair} ni alias suyo")
                rows = [find_agent(db, p) for p in pair]
                if not all(rows):
                    raise SystemExit(
                        "approval independence: ambos agentes"
                        f" deben estar registrados: {pair}")
                if not _independence_same(pair[0], pair[1]):
                    raise SystemExit(
                        "approval independence: la pareja no"
                        " colisiona en el esqueleto anti-alias;"
                        " no necesita excepcion")
                # Scope canonico desde las identidades exactas.
                meta["scope"] = _independence_scope(
                    rows[0]["name"], rows[1]["name"])
                ident = meta["scope"].split(":", 1)[1]
            elif kind == "limites":
                fila = _limites_row(db)
                if fila is None or fila["run_id"] != run["run_id"]:
                    raise SystemExit(
                        "approval limites: sin limites "
                        "registrados en este run")
                if not is_lead(author_row):
                    raise SystemExit(
                        "approval limites: solo lider/coordinador "
                        "aprueba ampliar topes")
                if int(extra) <= fila[ident]:
                    raise SystemExit(
                        f"approval limites:{ident}:{extra}: no "
                        f"amplia el tope actual {fila[ident]}; "
                        "no se aprueba un valor que no amplia")
            else:
                task_row = db.execute(
                    "SELECT * FROM tasks WHERE id=?",
                    (ident,)).fetchone()
                if not task_row or (task_row["run_id"]
                                    and task_row["run_id"]
                                    != run["run_id"]):
                    raise SystemExit(
                        f"approval {meta.get('scope')}: la tarea"
                        f" {ident!r} no existe todavia; no se aprueba"
                        " un objeto futuro")
                if kind == "zone" and _object_fingerprint(
                        db, kind, ident, extra) is None:
                    raise SystemExit(
                        "approval zone_change: la zona origen"
                        f" {extra!r} no esta declarada en la tarea"
                        f" {ident!r}; no se aprueba un objeto futuro")
            approval_stamp = {
                "kind": kind, "id": ident, "extra": extra,
                "sha256": _object_fingerprint(db, kind, ident, extra)}
            # 74: meta.hash conserva el declarado (no trivial,
            # validado); la huella del objeto al publicar va en
            # el sello _board.approval_object y es la que casa
            # _approval_for. Reescribir el declarado ataba en
            # silencio la decision a otro contenido.

    if supersedes is not None:
        _validate_supersedes(
            db, run, author, author_row, type_, summary, severity,
            confidence, detail, evidence, topics, files, task_id,
            reply_to, namespace, meta, supersedes)
    # Reglas de orden por modo/tipo (antes de tocar nada).
    if type_ == "protocol" and not supersedes:
        _sup = _superseded_seqs(db)
        existing = [e for e in _current_events(
            db, "type='protocol' AND status<>'rejected'")
            if e["seq"] not in _sup]
        if existing:
            raise SystemExit(
                "ya hay un protocolo vigente"
                f" (#{existing[-1]['seq']}): enmiendalo con"
                " --supersedes + amendment_reason/date, no coexistan"
                " protocolos contradictorios")
    if type_ in ("claim", "source", "question") \
            and run["mode"] == "investigar" \
            and run["level"] == "profundo":
        _sup = _superseded_seqs(db)
        protocols = [e for e in _current_events(
            db, "type='protocol' AND status<>'rejected'")
            if e["seq"] not in _sup]
        if not protocols:
            raise SystemExit(
                "investigar profundo: protocolo completo pre-registrado"
                " antes de la primera question/claim/source")
    if type_ == "finding" and run["mode"] == "seguridad":
        _sup = _superseded_seqs(db)
        scopes = [e for e in _current_events(
            db, "type='security-scope' AND status<>'rejected'")
            if e["seq"] not in _sup]
        if not scopes:
            raise SystemExit(
                "seguridad: security-scope autorizado antes del primer"
                " finding (alcance antes de tocar nada)")
        target = meta.get("target")
        if target and _norm_word(str(target)) not in (
                _norm_word(str(meta_of(sc).get("target", "")))
                for sc in scopes):
            raise SystemExit(
                f"finding target {target!r} fuera del alcance"
                " autorizado registrado")
    if type_ == "poc":
        scopes = _current_events(
            db, "type='security-scope' AND status<>'rejected'")
        if run["mode"] == "seguridad" and not scopes:
            raise SystemExit("seguridad: poc sin security-scope previo")
    if type_ == "disclosure" and meta.get("findings"):
        for seq in meta["findings"]:
            f = require_event(db, seq, "disclosure finding")
            if f["type"] != "finding":
                raise SystemExit("meta.findings solo seqs de findings")
    if type_ == "mode-change":
        _validate_mode_change(db, run, author, meta)
    if type_ == "placement":
        prev = None
        for e in _vigente_events(db, "placement"):
            if norm_url(meta_of(e).get("url"),
                        strict=True) == meta["url"]:
                prev = e
        if prev and meta_of(prev).get("status") == "warning" \
                and meta.get("status") in ("published", "pending",
                                           "planned") \
                and not _clean_text(meta.get("correction"), 10):
            raise SystemExit(
                "placement en warning no vuelve a published/pending"
                " sin meta.correction real (que se corrigio segun la"
                " regla infringida) o retirada removed/expired")
    if type_ in {"finding", "claim"}:
        confidence = "suspected"
    if type_ == "test-result" and meta.get("exit_code") != 0:
        confidence = "suspected"
    duplicates = []
    dedup_candidates = []
    dedup_huella = None
    location_norm = None
    if type_ == "finding":
        location_norm = norm_location(meta.get("location"))
        mod = _dedup()
        if mod is not None:
            # F3: aviso puntuado (sugerir J>=0.30 / cola), nunca
            # puerta ni fusion automatica. Escaneo acotado a los
            # 5000 findings vigentes mas recientes del run: a
            # escala real (657) es todo el run; el lote completo
            # es dedup-candidates.
            existing = [{
                "seq": e["seq"], "author": e["author"],
                "summary": e["summary"], "meta": meta_of(e),
                "status": e["status"],
            } for e in db.execute(
                "SELECT seq,author,summary,meta,status FROM events"
                " WHERE type='finding'"
                " AND status NOT IN ('rejected','duplicate')"
                " AND (run_id IS NULL OR run_id=?)"
                " ORDER BY seq DESC LIMIT 5000",
                (run["run_id"],))]
            dedup_candidates, dedup_huella = mod.candidates_for(
                {"seq": 0, "author": author, "summary": summary,
                 "meta": meta}, existing)
            duplicates = [c["seq"] for c in dedup_candidates
                          if c["band"] == "sugerir"]
        else:
            huella = _norm_summary(summary)
            for e in db.execute(
                    "SELECT seq,summary,meta,location_norm"
                    " FROM events"
                    " WHERE type='finding' AND status<>'rejected'"
                    " AND (run_id IS NULL OR run_id=?)"
                    " AND (location_norm=? OR location_norm IS NULL)",
                    (run["run_id"], location_norm)):
                if e["location_norm"] is None and norm_location(
                        meta_of(e).get("location")) != location_norm:
                    continue
                if _norm_summary(e["summary"]) == huella:
                    duplicates.append(e["seq"])
    warnings = []
    status = "verified" if confidence == "verified" else "proposed"
    with write_txn(db):
        run_now = require_open_run(db, "publicar")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante la publicacion")
        if expect_version is not None:
            version = board_version(db)
            if version != expect_version:
                raise SystemExit(
                    f"compare-and-set: version actual {version} != "
                    f"esperada {expect_version}; no se publica")
        # TOCTOU (z09 F6): autor activo/lider, supersedes y
        # mode-change se revalidan con filas frescas bajo el lock;
        # el sello author_lead sale de la fila revalidada.
        author_row = require_active_agent(db, author, "autor")
        author = author_row["name"]
        if supersedes is not None:
            _validate_supersedes(
                db, run_now, author, author_row, type_, summary,
                severity, confidence, detail, evidence, topics,
                files, task_id, reply_to, namespace, meta,
                supersedes)
        if type_ == "mode-change":
            _validate_mode_change(db, run_now, author, meta)
        if reply_to is not None:
            reply_now = require_event(db, reply_to, "reply-to")
            if reply_now["status"] in ("rejected", "duplicate") or \
                    reply_now["seq"] in _superseded_seqs(db):
                raise SystemExit(
                    f"reply-to #{reply_to} rechazado/superado:"
                    " no esta vigente")
        if approval_stamp is not None:
            fp = _object_fingerprint(
                db, approval_stamp["kind"], approval_stamp["id"],
                approval_stamp["extra"])
            if fp is None:
                raise SystemExit(
                    "approval: el objeto aprobado ya no existe")
            approval_stamp = {**approval_stamp, "sha256": fp}
        delivered, routing, warnings = _fanout(
            db, author, severity, topics, files, recipients)
        _piggyback_heartbeat(db, author, run["run_id"])
        stored_meta = dict(meta)
        stored_meta["_board"] = {
            "routing": routing, "recipients": recipients or None,
            "delivered_to": delivered,
            "author_lead": bool(is_lead(author_row)),
            **({"inherited_task": True} if inherited_task else {}),
            **({"dedup": dedup_huella} if dedup_huella else {}),
            **({"degraded_from": degraded_from}
               if degraded_from else {})}
        if approval_stamp is not None:
            stored_meta["_board"]["approval_object"] = approval_stamp
        cur = db.execute(
            "INSERT INTO events(ts,author,type,severity,confidence,summary,"
            "detail,evidence,topics,files,task_id,supersedes,status,"
            "reply_to,namespace,meta,run_id,location_norm)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), author, type_, severity, confidence, summary.strip(),
             detail, evidence, json.dumps(topics), json.dumps(files),
             task_id, supersedes, status, reply_to, namespace,
             json.dumps(stored_meta, allow_nan=False), run["run_id"],
             location_norm))
        seq = cur.lastrowid
        _seal_event(db, seq)
        if type_ == "mode-change":
            to_mode, to_level = _parse_mode_level(meta["to"], "to")
            to_level = to_level or (
                "profundo" if to_mode == "seguridad"
                else run_now["level"] or "estandar")
            visited = jlist(run_now["modes_visited"]) or [
                f"{run_now['mode']}/{run_now['level'] or 'estandar'}"]
            entry = f"{to_mode}/{to_level}"
            if entry not in visited:
                visited.append(entry)
            db.execute("UPDATE run SET mode=?,level=?,modes_visited=?"
                       " WHERE id=1", (to_mode, to_level,
                                       json.dumps(visited)))
        if supersedes:
            # Auto-ack solo si el reemplazo llega a los mismos
            # destinatarios pendientes con severidad >= (ya validada).
            pending = [r[0] for r in db.execute(
                "SELECT recipient FROM deliveries WHERE event_seq=?"
                " AND (ack_at IS NULL OR ack_impact='bloqueado')",
                (supersedes,))]
            covered = [r for r in pending if r in delivered]
            if covered:
                db.executemany(
                    "UPDATE deliveries SET ack_at=?,"
                    "ack_impact='superado' WHERE event_seq=?"
                    " AND recipient=? AND (ack_at IS NULL"
                    " OR ack_impact='bloqueado')",
                    [(now(), supersedes, r) for r in covered])
        db.executemany(
            "INSERT OR IGNORE INTO deliveries(event_seq,recipient,"
            "created_at) VALUES(?,?,?)",
            [(seq, name, now()) for name in delivered])
        db.execute("UPDATE run SET reconciled_seq=? WHERE id=1", (seq,))
    result = {"seq": seq, "delivered_to": delivered, "severity": severity,
              "status": status, "meta": meta, "routing": routing,
              "task_id": task_id, "inherited_task": inherited_task,
              "run_id": run["run_id"],
              **({"degraded_from": degraded_from}
                 if degraded_from else {})}
    if degraded_from:
        warnings.append(
            "important sin destinatario ni zona (topics/files):"
            " degradado a info, sin entregas ni deuda de ack;"
            " para exigir ack pasa --to, --topics o --files"
            " (critical no se degrada)")
    if ambiguous_live:
        warnings.append(
            f"publish sin --task con {len(ambiguous_live)} tareas"
            f" vivas {ambiguous_live}: evento sin tarea (pasa"
            " --task para trazabilidad)")
    if sin_tarea_viva and not task_id:
        warnings.append(
            "publish sin --task y sin tarea viva: evento sin "
            "trazabilidad de tarea (reclama una tarea o pasa "
            "--task explicito)")
    if expired_live and not task_id:
        warnings.append(
            f"publish sin --task: tarea(s) {expired_live} con"
            " lease caducado no heredada(s); reclama de nuevo"
            " (claim) o pasa --task explicito")
    if severity in ("important", "critical") and not delivered:
        warnings.append(
            "evento important/critical sin destinatarios: nadie activo"
            " suscrito ni lider; bloquea el cierre success")
    if dedup_candidates:
        result["dedup_candidates"] = dedup_candidates[:10]
    if duplicates:
        result["possible_duplicates"] = duplicates
        warnings.append(
            f"posible hallazgo duplicado de {duplicates}"
            " (banda sugerir J>=0.30, ver dedup_candidates);"
            " no bloquea ni fusiona: decide el coordinador")
    if warnings:
        result["warning"] = "; ".join(warnings)
    return result


def _archive_task_ids(db, old_run_id):
    """Libera los IDs de tarea de un run saliente renombrandolas
    ~<run>~<id> y actualizando referencias (eventos, reservas,
    usage, padre y depends_on del mismo run): re-correr el mismo
    plan (z01..z50) en la misma pizarra deja de chocar con la PK
    global. Dentro de write_txn del llamante."""
    if not old_run_id:
        return 0
    rows = list(db.execute(
        "SELECT id,depends_on FROM tasks WHERE run_id=?",
        (old_run_id,)))
    if not rows:
        return 0
    db.execute("PRAGMA defer_foreign_keys=ON")
    mapping = {}
    for row in rows:
        new_id = f"~{old_run_id}~{row['id']}"
        if db.execute("SELECT 1 FROM tasks WHERE id=?",
                      (new_id,)).fetchone():
            continue
        mapping[row["id"]] = new_id
    for old_id, new_id in mapping.items():
        db.execute("UPDATE events SET task_id=? WHERE task_id=?",
                   (new_id, old_id))
        db.execute("UPDATE reservations SET task_id=?"
                   " WHERE task_id=?", (new_id, old_id))
        db.execute("UPDATE usage SET task_id=? WHERE task_id=?",
                   (new_id, old_id))
        if "dispatch_outbox" in _tables(db):
            db.execute(
                "UPDATE dispatch_outbox SET task_id=?"
                " WHERE task_id=?", (new_id, old_id))
        if "task_deps" in _tables(db):
            db.execute(
                "UPDATE task_deps SET task_id=? WHERE task_id=?",
                (new_id, old_id))
            db.execute(
                "UPDATE task_deps SET depends_on=?"
                " WHERE depends_on=?", (new_id, old_id))
        if "task_attempts" in _tables(db):
            db.execute(
                "UPDATE task_attempts SET task_id=?"
                " WHERE task_id=?", (new_id, old_id))
        if "artifacts" in _tables(db):
            db.execute(
                "UPDATE artifacts SET task_id=? WHERE task_id=?",
                (new_id, old_id))
        db.execute("UPDATE tasks SET parent_id=? WHERE parent_id=?",
                   (new_id, old_id))
        db.execute("UPDATE tasks SET id=? WHERE id=?",
                   (new_id, old_id))
    for row in rows:
        deps = jlist(row["depends_on"])
        if any(d in mapping for d in deps):
            db.execute(
                "UPDATE tasks SET depends_on=? WHERE id=?",
                (json.dumps([mapping.get(d, d) for d in deps]),
                 mapping.get(row["id"], row["id"])))
    return len(mapping)


def cmd_init(db, a):
    """init no pisa un run activo ni cerrado: mismo objetivo/modo/
    nivel = idempotente; distinto exige --force-new explicito, que
    archiva el run anterior en close_history y aisla el nuevo."""
    mode = _norm_word(a.mode)
    # Seguridad nace profundo por defecto (expres rechazado);
    # estandar solo si se pide explicito.
    level = _norm_word(a.level) or (
        "profundo" if mode == "seguridad" else "estandar")
    if not mode:
        raise SystemExit(f"init exige --mode (validos: {sorted(MODES)})")
    if mode not in MODES:
        raise SystemExit(f"modo invalido: {a.mode} (validos: {sorted(MODES)})")
    if level not in LEVELS:
        raise SystemExit(f"nivel invalido: {a.level} (validos: {sorted(LEVELS)})")
    if mode == "seguridad" and level == "expres":
        raise SystemExit("seguridad nunca es expres: usa profundo "
                         "(alcance autorizado y verificacion independiente)")
    # 146/719: objetivo placeholder no abre run, tampoco como
    # frase ('por definir', 'sin objetivo definido', 'TBD
    # luego', 'pending content here'): antes solo el token
    # exacto bloqueaba. Una etiqueta corta ('x', 'ok', 'fix',
    # 'arreglar') sigue valiendo por compatibilidad y un
    # objetivo real con 'todo' de cuantificador ('todo el
    # sistema de puertas') no es placeholder.
    _obj_words = [w for w in re.split(
        r"[^0-9a-zñ]+", _skeleton(a.objective or "")) if w]
    _obj_fuertes = {"todo", "tbd", "placeholder", "lorem",
                    "ipsum", "pending", "pendiente", "pendientes",
                    "unknown", "desconocido", "desconocida", "wip",
                    "empty", "blank", "definir", "definido",
                    "definida", "concretar", "redactar"}
    _obj_relleno = {"por", "sin", "de", "el", "la", "un", "una",
                    "luego", "despues", "todavia", "aun", "yet",
                    "for", "now", "here", "content", "contenido",
                    "objetivo", "objective", "goal", "to", "do",
                    "hacer", "details", "follow", "queda",
                    "coming", "soon", "en", "construccion",
                    "under", "construction"}
    _obj_placeholder = bool(_obj_words) and (
        all(w in _obj_fuertes | _obj_relleno for w in _obj_words)
        and any(w in _obj_fuertes for w in _obj_words))
    if not a.objective or not a.objective.strip() or \
            _obj_placeholder or (
                len(_obj_words) >= 2
                and not _clean_text(a.objective.strip(), 2)):
        raise SystemExit(
            "init exige --objective real (no vacio ni placeholder"
            " tipo TODO)")
    # 748: objetivo/aceptacion/repo/memoria salen en snapshot;
    # repo/memoria/agent solo-credencial (rutas/nombre).
    limites_plan = None
    if getattr(a, "limites", None):
        raw_lim = a.limites
        if isinstance(raw_lim, str):
            try:
                raw_lim = json.loads(raw_lim)
            except ValueError:
                raise SystemExit("--limites debe ser JSON de topes")
        limites_plan = _limites_resolver(level, raw_lim)
    _check_sin_secretos(
        db, [("objective", a.objective),
             ("acceptance", a.acceptance or ""),
             ("repo", a.repo or "", False),
             ("memory", a.memory or "", False),
             ("reason", getattr(a, "reason", "") or ""),
             ("agent", getattr(a, "agent", None) or "", False)],
        "init")
    with write_txn(db):
        existing = current_run(db)
        if existing and not a.force_new:
            # repo/acceptance/memory: si vienen y difieren de lo
            # registrado, no es idempotente (no se ignoran en
            # silencio); omitirlos conserva lo registrado.
            same = (not existing["finished_at"]
                    and existing["objective"] == a.objective.strip()
                    and existing["mode"] == mode
                    and existing["level"] == level
                    and existing["run_id"]
                    and (not (a.repo or "").strip()
                         or (existing["repo"] or "") == a.repo.strip())
                    and (not (a.acceptance or "").strip()
                         or (existing["acceptance"] or "")
                         == a.acceptance.strip())
                    and (not (a.memory or "").strip()
                         or (existing["memory_path"] or "")
                         == a.memory.strip()))
            if limites_plan is not None:
                fila = _limites_row(db)
                actual = ({c: fila[c] for c in LIMITES_CAMPOS}
                          if fila else None)
                if actual != limites_plan:
                    raise SystemExit(
                        "init idempotente con --limites distintos "
                        "de los registrados no los cambia en "
                        "silencio: ampliar exige approval "
                        "limites:<campo>:<valor> + limites-ampliar")
                same = same and fila is not None
            if not same:
                state = (f"cerrado ({existing['outcome']})"
                         if existing["finished_at"] else "activo")
                raise SystemExit(
                    f"ya hay un run {state}: {existing['objective']!r}"
                    f" ({existing['mode']}/{existing['level']},"
                    f" run {existing['run_id']}); init no lo pisa:"
                    " cierra con close o abre otro con --force-new")
            out({"ok": True, "objective": existing["objective"],
                 "memory": existing["memory_path"], "mode": mode,
                 "level": level, "run_id": existing["run_id"],
                 "limites": _limites_dict(db, existing),
                 "recreated": bool(getattr(db, "recreated", False)),
                 "idempotent": True})
            return
        history = []
        state_version = 0
        force_agent = None
        if existing:
            # 608+743: force-new sobre run activo O cerrado no
            # es escape anonimo: reactivar el roster y secuestrar
            # el objetivo tras un close firmado exigia la misma
            # firma que abandonar un run vivo. Lider (activo o
            # done) + reason real; sin lider registrado firma un
            # agente registrado (no se bloquea la recuperacion
            # de una pizarra sin lider). Sin agentes aun no hay
            # a quien exigir.
            agentes = db.execute("SELECT * FROM agents").fetchall()
            if agentes:
                estado = ("cerrado" if existing["finished_at"]
                          else "activo")
                agent_name = getattr(a, "agent", None)
                reason = (getattr(a, "reason", "") or "").strip()
                if not agent_name or not _clean_text(reason, 3):
                    raise SystemExit(
                        f"init --force-new sobre run {estado} exige"
                        " --agent <lider> y --reason real (no se"
                        " reemplaza un run anonimamente)")
                row = require_agent(db, agent_name, "agente")
                hay_lider = any(is_lead(r) for r in agentes)
                if row["status"] == "planned" or (
                        hay_lider and not is_lead(row)):
                    raise SystemExit(
                        f"init --force-new sobre run {estado} solo"
                        " lo firma lider/coordinador: "
                        f"{row['name']} rol {row['role']!r} estado"
                        f" {row['status']}")
                # 608: nombrar al lider no basta en pizarra con
                # tokens; exige su credencial (--agent-token o
                # ENJAMBRE_AGENT_TOKEN; en legado sin tokens
                # manda el nombre, como hasta ahora).
                if _board_has_tokens(db):
                    if not ("token_hash" in row.keys()
                            and row["token_hash"]):
                        raise SystemExit(
                            f"init --force-new sobre run {estado}"
                            f" con tokens: {row['name']} no tiene"
                            " token; acuña primero su token"
                            " (agent --mint-token --by el mismo)"
                            " y reintenta con su credencial")
                    _check_agent_token(
                        db, row["name"],
                        getattr(a, "agent_token", None))
                force_agent = row["name"]
        if existing:
            try:
                history = json.loads(existing["close_history"] or "[]")
                if not isinstance(history, list):
                    history = []
            except ValueError:
                history = []
            history.append({
                "run_id": existing["run_id"],
                "objective": existing["objective"],
                "mode": existing["mode"], "level": existing["level"],
                "outcome": existing["outcome"] or "abandoned",
                "outcome_reason": existing["outcome_reason"]
                or "reemplazado con init --force-new sin cierre",
                "finished_at": existing["finished_at"] or now(),
                "archived_at": now(),
                "force_new_agent": force_agent,
                "force_new_reason": (
                    (getattr(a, "reason", "") or "").strip()
                    or None)})
            state_version = existing["state_version"] or 0
            # Lo legado sin run_id pertenece al run saliente solo
            # si es de su epoca (477): lo anterior queda historico.
            _assign_legacy_run(db, existing["run_id"],
                               existing["created_at"])
            _archive_task_ids(db, existing["run_id"])
            db.execute("DELETE FROM reservations")
        run_id = uuid.uuid4().hex[:12]
        max_seq = db.execute("SELECT COALESCE(MAX(seq),0) FROM events"
                             ).fetchone()[0]
        db.execute(
            "INSERT OR REPLACE INTO run(id,objective,repo,acceptance,"
            "created_at,memory_path,mode,level,outcome,outcome_reason,"
            "finished_at,errors_before,errors_after,run_id,"
            "cost_unknown_reason,state_version,modes_visited,"
            "close_history,reconciled_seq)"
            " VALUES(1,?,?,?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,?,NULL,?,?,?,?)",
            (a.objective.strip(), a.repo, a.acceptance, now(),
             a.memory or None, mode, level, run_id, state_version,
             json.dumps([f"{mode}/{level}"]), json.dumps(history),
             max_seq))
        reactivados = []
        if existing:
            # Integracion R3 (575): al cerrar, la reconciliacion
            # deja done a quien no tiene tareas vivas; el roster
            # persiste entre runs, asi que el run nuevo reactiva
            # a los done (planned sigue planned) con backfill
            # desde ahora: sin esto el lider reconciliado no
            # podia ni publicar la primera approval del run nuevo.
            reactivados = [r[0] for r in db.execute(
                "SELECT name FROM agents WHERE status='done'"
                " ORDER BY name")]
            if reactivados:
                db.execute(
                    "UPDATE agents SET status='active',"
                    "heartbeat_at=?,backfill_from_seq=?"
                    " WHERE status='done'", (now(), max_seq))
        _limites_guardar(
            db, {"run_id": run_id},
            limites_plan or limites_defecto(level), activo=True,
            origen="plan" if limites_plan else "defecto")
        if not existing:
            # Primera pizarra legada: eventos/tareas sin run son de este.
            db.execute("UPDATE events SET run_id=? WHERE run_id IS NULL",
                       (run_id,))
            db.execute("UPDATE tasks SET run_id=? WHERE run_id IS NULL",
                       (run_id,))
            db.execute("UPDATE usage SET run_id=? WHERE run_id IS NULL",
                       (run_id,))
    out({"ok": True, "objective": a.objective.strip(),
         "memory": a.memory or None, "mode": mode, "level": level,
         "run_id": run_id,
         "limites": _limites_dict(db, current_run(db)),
         "agents_reactivated": reactivados,
         "recreated": bool(getattr(db, "recreated", False))})


# Vistas internas (report/success/next-actions) no necesitan
# detail/evidence de decenas de miles de eventos (675).
_EVENT_LIGHT_COLS = ("seq,ts,author,type,severity,confidence,summary,"
                     "topics,files,task_id,supersedes,status,reply_to,"
                     "meta,run_id")


def _current_events(db, where="", params=(), light=False):
    return _view_cached(
        db, ("current", where, tuple(params), light),
        lambda: _current_events_uncached(db, where, params, light))


def _current_events_uncached(db, where="", params=(), light=False):
    run = current_run(db)
    rid = run["run_id"] if run else None
    cols = _EVENT_LIGHT_COLS if light else "*"
    if rid:
        sql = f"SELECT {cols} FROM events WHERE run_id=?"
        base = (rid,)
    else:
        sql = f"SELECT {cols} FROM events WHERE run_id IS NULL"
        base = ()
    if where:
        sql += " AND " + where
    return db.execute(sql + " ORDER BY seq",
                      (*base, *params)).fetchall()


def _vigente_events(db, type_=None, superseded=None, light=False):
    if superseded is None:
        return _view_cached(
            db, ("vigente", type_, light),
            lambda: _vigente_events_uncached(db, type_, None, light))
    return _vigente_events_uncached(db, type_, superseded, light)


def _vigente_events_uncached(db, type_=None, superseded=None,
                             light=False):
    """Eventos del run vigente, no rechazados ni superados.
    Sin superseded explicito: anti-join SQL por tipo (indice
    run/type/seq), sin escanear el run ni cargar superados
    en cada llamada (513/514: next-actions lo llamaba 14 veces)."""
    if superseded is None:
        run = current_run(db)
        rid = run["run_id"] if run else None
        where, params = _vigente_where(rid)
        if type_:
            where += " AND e.type=?"
            params = (*params, type_)
        cols = (",".join("e." + c for c in _EVENT_LIGHT_COLS.split(","))
                if light else "e.*")
        return db.execute(
            f"SELECT {cols} FROM events e WHERE {where} ORDER BY e.seq",
            params).fetchall()
    where = "status<>'rejected'"
    params = ()
    if type_:
        where += " AND type=?"
        params = (type_,)
    return [e for e in _current_events(db, where, params, light=light)
            if e["seq"] not in superseded]


def _event_chain(db, event):
    """Cadena supersedes completa [original ... vigente]. La
    independencia se mide contra TODOS sus autores: superseder el
    finding/question ajeno no lava la autoria original."""
    chain, seen, cur = [], set(), event
    while cur is not None and cur["seq"] not in seen:
        seen.add(cur["seq"])
        chain.append(cur)
        sup = cur["supersedes"] if "supersedes" in cur.keys() else None
        if not sup:
            break
        cur = db.execute("SELECT * FROM events WHERE seq=?",
                         (sup,)).fetchone()
    chain.reverse()
    return chain


def _chain_authors(db, event):
    """Nombres de autor de la cadena supersedes (original incluido).
    La independencia se mide con _in_chain/_authors_overlap
    (esqueleto anti-alias + tallo numerado), no por identidad."""
    if not event["supersedes"]:
        return [event["author"]]
    return _view_cached(
        db, ("chain_authors", event["seq"]),
        lambda: [e["author"] for e in _event_chain(db, event)])


def _object_fingerprint(db, kind, ident, extra=None):
    """Huella del objeto aprobado (finding/tarea) sin campos
    mutables de verdict/lease: si el contenido cambia tras la
    approval, la huella deja de casar y la approval no vale.
    zone_change (469): la huella es (tarea, zona origen declarada),
    estable cuando la tarea se redefine a la zona nueva; si la
    zona origen nunca se declaro, no hay huella y la approval
    pre-registrada no vale."""
    if kind == "deploy":
        # Huella de la delivery vigente del artefacto: si la
        # delivery se supersede con otro sha, la approval deja
        # de casar. Sin delivery vigente no hay huella.
        latest = None
        for e in _vigente_events(db, "delivery"):
            if meta_of(e).get("artifact") == ident:
                latest = e
        if latest is None:
            return None
        m = meta_of(latest)
        payload = [latest["seq"], "deploy", ident,
                   str(m.get("sha") or m.get("hash") or "").casefold()]
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, ensure_ascii=False,
            default=str).encode()).hexdigest()
    if kind == "zone":
        t = db.execute("SELECT * FROM tasks WHERE id=?",
                       (ident,)).fetchone()
        if not t:
            return None
        tm = meta_of(t)
        declared = list(tm.get("_zones_declared") or [])
        if tm.get("zone") and tm["zone"] not in declared:
            declared.append(tm["zone"])
        if extra not in declared:
            return None
        payload = [t["id"], "zone_change", extra]
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, ensure_ascii=False,
            default=str).encode()).hexdigest()
    if kind == "independence":
        # Huella de la pareja exacta (500): ambos agentes deben
        # seguir registrados con esa identidad; si uno desaparece
        # o la pareja deja de colisionar, la excepcion caduca.
        pair = _parse_independence_scope(f"independence:{ident}")
        if pair is None:
            return None
        rows = [find_agent(db, p) for p in pair]
        if not all(rows) or not _independence_same(pair[0], pair[1]):
            return None
        payload = ["independence", list(pair),
                   [r["name"] for r in rows]]
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, ensure_ascii=False,
            default=str).encode()).hexdigest()
    if kind == "limites":
        # Huella de los limites vigentes + campo/valor
        # aprobados: tras ampliar cambia el valor actual y la
        # approval deja de casar (no reutilizable); si otro
        # tope cambio entre approval y ampliacion, tampoco.
        fila = _limites_row(db)
        if fila is None or ident not in LIMITES_CAMPOS:
            return None
        payload = ["limites", fila["run_id"], ident, extra,
                   {c: fila[c] for c in LIMITES_CAMPOS},
                   fila["activo"]]
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, ensure_ascii=False,
            default=str).encode()).hexdigest()
    if kind == "finding":
        e = db.execute("SELECT * FROM events WHERE seq=?",
                       (ident,)).fetchone()
        if not e:
            return None
        m = {k: v for k, v in meta_of(e).items()
             if k not in RESERVED_META and k != "_board"}
        payload = [e["seq"], e["author"], e["type"], e["summary"],
                   e["detail"], e["evidence"], m]
    else:
        t = db.execute("SELECT * FROM tasks WHERE id=?",
                       (ident,)).fetchone()
        if not t:
            return None
        payload = [t["id"], t["title"], t["detail"],
                   jlist(t["depends_on"]), jlist(t["files"]),
                   meta_of(t)]
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, ensure_ascii=False,
        default=str).encode()).hexdigest()


def _approval_object(scope):
    """(kind, ident, extra) si el scope referencia un objeto
    concreto (retest_exception:<seq> / parity_exempt:<task> /
    zone_change:<task>:<origen>-><nueva>), si no None."""
    if not isinstance(scope, str):
        return None
    scope = _canonical_approval_scope(scope)
    if scope.startswith("retest_exception:"):
        ident = scope.split(":", 1)[1]
        if ident.isdigit() and len(ident) <= 18:
            return ("finding", int(ident), None)
        return ("finding", -1, None)
    if scope.startswith("parity_exempt:"):
        return ("task", scope.split(":", 1)[1], None)
    if scope.startswith("deploy:"):
        return ("deploy", scope.split(":", 1)[1], None)
    if scope.startswith("zone_change:"):
        rest = scope.split(":", 1)[1]
        if "->" not in rest or ":" not in rest.rsplit("->", 1)[0]:
            return ("zone", rest, None)
        left = rest.rsplit("->", 1)[0]
        task_id, origin = left.rsplit(":", 1)
        return ("zone", task_id, origin)
    if scope.startswith("limites:"):
        parts = scope.split(":")
        if len(parts) == 3 and parts[1] in LIMITES_CAMPOS \
                and parts[2].isdigit():
            return ("limites", parts[1], parts[2])
        return ("limites", scope, None)
    if scope.startswith("independence:"):
        if _parse_independence_scope(scope) is None:
            return ("independence", scope, None)
        # ident = pareja percent-codificada (un nombre puede
        # llevar ':' y partiria la forma sin codificar)
        return ("independence", scope.split(":", 1)[1], None)
    return None


def _visited_modes(run):
    """[(mode, max_level)] visitados, incluido el vigente."""
    seen = {}
    entries = jlist(run["modes_visited"]) if run else []
    if run and run["mode"]:
        entries.append(f"{run['mode']}/{run['level'] or 'estandar'}")
    for entry in entries:
        try:
            mode, level = _parse_mode_level(entry, "modes_visited")
        except SystemExit:
            continue
        level = level or "estandar"
        if mode not in seen or LEVEL_ORDER[level] > LEVEL_ORDER[seen[mode]]:
            seen[mode] = level
    return seen


def _approval_for(db, scope, exclude_author=None, lead_or=None):
    """Approval vigente (scope exacto, sin caducar). Default-deny
    (540): TODA approval exige lider (sello author_lead al publicar;
    legado sin sello, rol actual), salvo la excepcion disenada de
    retest_exception por el verificador independiente, que pasa
    lead_or={verifier}. lead_or=None/vacio = solo lider; ningun
    caller puede olvidar el filtro y abrirla a terceros.
    Si el scope referencia un objeto (retest_exception/parity_exempt)
    la approval debe ser POSTERIOR al objeto, llevar la huella del
    objeto registrada por la pizarra al publicarse y casar con el
    contenido actual: una approval pre-registrada con seq/tarea
    futura y hash arbitrario no satisface la puerta."""
    scope = _canonical_approval_scope(scope)
    obj = _approval_object(scope)
    for e in _vigente_events(db, "approval"):
        m = meta_of(e)
        if _canonical_approval_scope(m.get("scope")) != scope:
            continue
        exp = _expiry_dt(m.get("expires"))
        if exp is None or exp <= datetime.now(timezone.utc) or \
                not _expiry_within_horizon(m.get("expires")):
            continue
        if exclude_author and _in_chain(exclude_author,
                                        _chain_authors(db, e)):
            continue
        lead_stamp = (m.get("_board") or {}).get("author_lead")
        es_lider = lead_stamp is True or (
            lead_stamp is None
            and is_lead(find_agent(db, e["author"])))
        if not es_lider and norm_agent(e["author"]) not in {
                norm_agent(x) for x in (lead_or or ()) if x}:
            continue
        if obj is not None:
            kind, ident, extra = obj
            stamp = (meta_of(e).get("_board") or {}).get(
                "approval_object") or {}
            if stamp.get("kind") != kind \
                    or str(stamp.get("id")) != str(ident) \
                    or stamp.get("extra") != extra:
                continue
            if kind == "finding" and e["seq"] <= ident:
                continue
            current = _object_fingerprint(db, kind, ident, extra)
            if current is None or stamp.get("sha256") != current:
                continue
            if kind == "zone":
                # Destino real: ->nueva solo si la tarea ya esta
                # en nueva, ->- solo si salio de la origen, y
                # origen->origen nunca lava la paridad.
                dest = scope.rsplit("->", 1)[1]
                if dest == extra:
                    continue
                t = db.execute("SELECT * FROM tasks WHERE id=?",
                               (ident,)).fetchone()
                zone_now = meta_of(t).get("zone") if t else None
                if dest == "-" and zone_now == extra:
                    continue
                if dest != "-" and zone_now != dest:
                    continue
            if kind == "deploy":
                delivery = None
                for de in _vigente_events(db, "delivery"):
                    if meta_of(de).get("artifact") == ident:
                        delivery = de
                dm = meta_of(delivery) if delivery else {}
                real = str(dm.get("sha") or dm.get("hash")
                           or "").strip()
                declared = str(m.get("hash") or "").strip()
                if not real or not real.casefold().startswith(
                        declared.casefold()):
                    continue
        return e
    return None


def _alias_blocked(db, a, b):
    """Anti-alias con via de excepcion (500): misma identidad
    exacta nunca se exime; nombres distintos que colisionan en
    el esqueleto (dara/clara, ana1/ana) solo cuentan como
    independientes si un lider autenticado y ajeno a la pareja
    publico approval independence:<norm_a>:<norm_b> vigente
    (huella de la pareja en el sello, ver publish)."""
    if norm_agent(a) == norm_agent(b):
        return True
    if not _independence_same(a, b):
        return False
    return _approval_for(
        db, _independence_scope(a, b), exclude_author=a) is None


def _in_chain_blocked(db, name, chain_names):
    return any(_alias_blocked(db, name, other)
               for other in chain_names)


def _mode_criteria(db, run, mode, level, errors_after, errors_before,
                   hard_only=False, hard_until=None):
    """Criterios de un modo. hard_only: solo puertas con pendientes
    reales (para modos visitados y abandonados por mode-change).
    hard_until=(seq,ts) del mode-change que abandono el modo: la
    puerta dura solo dispara por artefactos/tareas existentes al
    salir; el trabajo creado despues, ya en el modo nuevo, no
    resucita la puerta del abandonado (reclasificar limpio no
    bloquea). Resolver despues de salir si cuenta: la evaluacion
    es sobre el estado vigente."""
    checks = {}
    # 675: tipos vigentes en SQL ligero, no SELECT * del run entero.
    _where, _params = _vigente_where(run["run_id"])
    vigente_types = {r[0] for r in db.execute(
        f"SELECT DISTINCT e.type FROM events e WHERE {_where}",
        _params)}
    bound_seq = hard_until[0] if hard_until else None
    bound_ts = hard_until[1] if hard_until else None

    def _has(*types):
        if bound_seq is None:
            return bool(vigente_types & set(types))
        marks = ",".join("?" * len(types))
        return db.execute(
            f"SELECT 1 FROM events WHERE run_id=? AND seq<=?"
            f" AND type IN ({marks}) LIMIT 1",
            (run["run_id"], bound_seq, *types)).fetchone() is not None

    def _seq_antes(seq):
        return bound_seq is None or (seq is not None
                                     and seq <= bound_seq)

    def _tarea_antes():
        if bound_ts is None:
            return db.execute(
                "SELECT 1 FROM tasks WHERE run_id=? LIMIT 1",
                (run["run_id"],)).fetchone() is not None
        return db.execute(
            "SELECT 1 FROM tasks WHERE run_id=? AND created_at<=?"
            " LIMIT 1", (run["run_id"], bound_ts)).fetchone() \
            is not None

    if mode == "crear":
        has = bool(_vigente_events(db, "phase0"))
        if not hard_only or _tarea_antes() or _has(
                    "contract", "phase0", "delivery",
                    "interface-change", "integration"):
            checks["phase0"] = has
    elif mode == "auditar":
        fv = _findings_aggregate(db)
        if not hard_only or (fv["total"]
                             and _seq_antes(fv["min_seq"])):
            checks["findings_con_verdict"] = \
                not fv["counts"]["pending"] \
                and not fv["counts"]["uncertain"]
            # Confirmado exige retest verde de OTRO agente (no el
            # autor) posterior al verdict, o excepcion aprobada por
            # lider/verificador (approval scope
            # retest_exception:<seq>); autodeclarada no basta.
            retest_events = [e for e in _vigente_events(db, "test-result")
                             if meta_of(e).get("exit_code") == 0]
            missing = []
            for d in fv["confirmed"]:
                m = d["meta"]
                finding_row = db.execute(
                    "SELECT * FROM events WHERE seq=?",
                    (d["seq"],)).fetchone()
                chain_authors = _chain_authors(db, finding_row) \
                    if finding_row else [d["author"]]
                def _retest_ok(e, d=d, m=m, chain_authors=chain_authors):
                    if meta_of(e).get("retest_of") != d["seq"]:
                        return False
                    if _authors_overlap(_chain_authors(db, e),
                                        chain_authors):
                        return False
                    after = m.get("verdict_after_seq")
                    if isinstance(after, int):
                        return e["seq"] > after
                    return bool(m.get("verdict_at")
                                and e["ts"] > m["verdict_at"])
                exc = m.get("retest_exception")
                exc_ok = _clean_text(exc, 10) and \
                    _expiry_within_horizon(
                        m.get("retest_exception_expires")) and \
                    _expiry_dt(m["retest_exception_expires"]) > \
                    datetime.now(timezone.utc) and _approval_for(
                        db, f"retest_exception:{d['seq']}",
                        exclude_author=d["author"],
                        lead_or={m.get("verifier")}) is not None
                if not any(_retest_ok(e) for e in retest_events) \
                        and not exc_ok:
                    missing.append(d["seq"])
            checks["confirmados_con_retest"] = not missing
            if not hard_only:
                # Auditar no cierra vacuo: >=1 finding decidido o
                # busqueda negativa con cobertura declarada
                # (final-report/disclosure no-finding con
                # meta.coverage real), como seguridad.
                cobertura = _final_report_coverage(db) is not None \
                    or any(
                    meta_of(e).get("status") == "no-finding"
                    and _clean_text(meta_of(e).get("coverage"), 10)
                    for e in _vigente_events(db, "disclosure"))
                checks["cobertura_o_findings"] = bool(
                    fv["confirmed"] or fv["counts"]["rejected"]
                    or cobertura)
    elif mode == "refactorizar":
        zv = zones_view(db, light=True)
        all_tasks = [t for t in db.execute(
            "SELECT * FROM tasks WHERE run_id=?", (run["run_id"],))
            if not hard_only or bound_ts is None
            or t["created_at"] <= bound_ts]
        exempt_tasks = [t for t in all_tasks if _parity_exempt_reason(t)]
        exempt = [t for t in exempt_tasks if _approval_for(
            db, f"parity_exempt:{t['id']}",
            exclude_author=t["owner"], lead_or=set()) is not None]
        # Zonas declaradas alguna vez (historial en meta reservada):
        # redefinir meta.zone a otra zona o borrarla no lava la
        # paridad de la original. Solo la retira una approval de
        # lider scope zone_change:<task>:<zona>-><nueva|->.
        migrated = {z["zone"] for z in zv["zones"] if z["migrated"]}
        declared_missing = []
        no_zone = []
        for t in all_tasks:
            tm = meta_of(t)
            declared = list(tm.get("_zones_declared") or [])
            if tm.get("zone") and tm["zone"] not in declared:
                declared.append(tm["zone"])
            if not declared and t not in exempt_tasks:
                no_zone.append(t["id"])
            for zone in declared:
                if zone in migrated:
                    continue
                if t in exempt and zone == tm.get("zone"):
                    continue
                dropped = any(
                    _approval_for(
                        db, f"zone_change:{t['id']}:{zone}->{nueva}",
                        exclude_author=t["owner"],
                        lead_or=set()) is not None
                    for nueva in (tm.get("zone") or "-", "-"))
                if not dropped:
                    declared_missing.append((t["id"], zone))
        if not hard_only or exempt_tasks or all_tasks \
                or _has("parity-result", "interface-change",
                        "contract"):
            checks["paridad_completa"] = \
                (zv["total"] + len(exempt)) >= 1 and \
                zv["migrated"] == zv["total"] and \
                len(exempt) == len(exempt_tasks) and \
                not declared_missing and not no_zone
    elif mode == "optimizar":
        pair = _measurement_pair(db, None)
        if not hard_only or _has("measurement", "attempt"):
            checks["baseline_y_after"] = pair is not None
    elif mode == "arreglar":
        ok_test = any(meta_of(e).get("exit_code") == 0
                      for e in _vigente_events(db, "test-result"))
        eb = errors_before if errors_before is not None else \
            (run["errors_before"] if run else None)
        ea = errors_after if errors_after is not None else \
            (run["errors_after"] if run else None)
        errors_ok = eb is not None and ea is not None and ea < eb
        if not hard_only or _has("test-result", "finding",
                                 "reproduction") or _tarea_antes():
            checks["evidencia_test_o_errores"] = bool(
                ok_test or errors_ok)
    elif mode == "investigar":
        rv = research_view(db, light=True)
        # Artefactos pendientes de un modo visitado bloquean (556):
        # pregunta abierta en estandar tambien, no solo claims o
        # profundo. En hard_only cada puerta solo si su artefacto
        # existe; sin preguntas ni claims reclasificar sigue libre.
        if not hard_only or any(_seq_antes(c["seq"])
                                for c in rv["claims"]) or _has(
                "hypothesis", "experiment"):
            confirmed = [c for c in rv["claims"]
                         if c["state"] == "confirmed"]
            checks["claims_con_2_fuentes"] = bool(confirmed) and all(
                c["independent_sources"] >= 2 and c["primary_sources"] >= 1
                for c in confirmed) and all(
                c["state"] in ("confirmed", "rejected")
                for c in rv["claims"])
        if not hard_only or any(_seq_antes(q["seq"])
                                for q in rv["questions"]) or _has(
                "hypothesis", "experiment"):
            checks["preguntas_respondidas"] = \
                rv["questions_total"] > 0 and \
                rv["questions_answered"] == rv["questions_total"]
        if level == "profundo" and (not hard_only or any(
                _seq_antes(c["seq"]) for c in rv["claims"]) or any(
                _seq_antes(q["seq"]) for q in rv["questions"]) or any(
                _seq_antes(pr["seq"]) for pr in rv["protocols"])
                or _has("hypothesis", "experiment")):
            checks["protocol"] = bool(rv["protocols"]) and \
                rv["protocol_pre_registered"]
    elif mode == "campana":
        cv = campaign_view(db, light=True)
        if not hard_only or any(_seq_antes(pl["seq"])
                                for pl in cv["placements"]) or any(
                _seq_antes(rd["seq"]) for rd in cv["redemptions"]):
            checks["placements_con_disclosure"] = \
                bool(cv["placements"]) and not cv["without_disclosure"]
            checks["placements_publicados"] = cv["published_ever"]
            checks["sin_warning_sin_resolver"] = not cv["warnings"]
            checks["sin_caducados_sin_resolver"] = not cv["expired"]
            checks["sin_regresion_canjes"] = not cv["count_regressions"]
    elif mode == "seguridad":
        sv = security_view(db, light=True)
        if not hard_only or _has(
                    "poc", "disclosure", "security-scope", "finding"):
            checks["alcance_autorizado"] = sv["scope"]
            checks["alcance_previo"] = sv["scope_before_findings"]
            checks["findings_con_verdict"] = \
                not sv["pending"] and not sv["uncertain"]
            checks["poc_independiente"] = not sv["poc_missing"] and bool(
                sv["confirmed"] or sv["disclosure_status"] == "no-finding")
            checks["divulgacion"] = sv["disclosure_done"] and not (
                sv["confirmed"]
                and sv["disclosure_status"] == "no-finding")
            if not sv["confirmed"]:
                checks["cobertura_no_finding"] = sv["coverage_declared"]
    elif mode == "desplegar":
        incidents = {}
        for e in _vigente_events(db, "incident"):
            m = meta_of(e)
            incidents[m.get("incident_id") or m.get("id")
                      or e["summary"]] = m.get("state")
        # Approval de despliegue estructurada: scope
        # deploy:<artefacto> de lider, sin caducar, con hash que
        # casa la delivery vigente y huella de esa delivery
        # (ver _approval_for). La prosa libre ('prod', 'deploy
        # not allowed', 'release notes') no autoriza: sin NLP de
        # negaciones que lavar.
        approvals = []
        for e in _vigente_events(db, "approval"):
            scope = _canonical_approval_scope(meta_of(e).get("scope"))
            if isinstance(scope, str) and scope.startswith(
                    "deploy:") and _approval_for(db, scope) is not None:
                approvals.append(e)
                break
        # Approval-request pendiente: solo la salda una approval
        # valida del mismo scope (lider, sin caducar, objeto/
        # artefacto atado); una caducada o de no-lider no lava.
        # Request con expires caducada ya no bloquea.
        pending_requests = []
        for e in _vigente_events(db, "approval-request"):
            m = meta_of(e)
            exp = _expiry_dt(m.get("expires")) if m.get(
                "expires") else None
            if exp is not None and exp <= datetime.now(timezone.utc):
                continue
            if _approval_for(db, m.get("scope")) is None:
                pending_requests.append(e)
        if not hard_only or _has(
                    "delivery", "approval", "approval-request",
                    "incident", "integration"):
            checks["sin_incidentes_abiertos"] = all(
                s != "open" for s in incidents.values())
            checks["aprobacion_vigente"] = bool(approvals)
            checks["sin_solicitudes_pendientes"] = \
                not pending_requests
    elif mode == "datos":
        pair = _measurement_pair(db, None)
        _w, _p = _vigente_where(run["run_id"])
        _split_rows = db.execute(
            f"SELECT e.seq,e.meta FROM events e WHERE {_w}"
            " AND e.meta LIKE '%\"split\"%'", _p).fetchall()
        split = any(_clean_text(meta_of(e).get("split"), 5)
                    for e in _split_rows)
        split_antes = any(
            _clean_text(meta_of(e).get("split"), 5)
            and _seq_antes(e["seq"])
            for e in _split_rows)
        if not hard_only or _has("measurement") or split_antes:
            checks["baseline_y_after"] = pair is not None
            checks["split_declarado"] = split
    # Integracion profunda: dos done con solape de archivos (glob
    # incluido: src/*.py vs src/x.py) exigen integration merged
    # cuyo merged_sha casa un test-result verde Y cuyo autor no es
    # ninguno de los duenos solapados (revision independiente).
    if level == "profundo" and mode in ("arreglar", "crear",
                                        "refactorizar"):
        done = [dict(t) for t in db.execute(
            "SELECT * FROM tasks WHERE run_id=? AND status='done'",
            (run["run_id"],))]
        overlap_owners = set()
        for i, t1 in enumerate(done):
            for t2 in done[i + 1:]:
                if any(_overlap(f1, f2)
                       for f1 in jlist(t1["files"])
                       for f2 in jlist(t2["files"])):
                    overlap_owners.update(
                        t["owner"] for t in (t1, t2) if t["owner"])
        if overlap_owners:
            test_shas = {str(meta_of(e).get("sha", "")).casefold()
                         for e in _vigente_events(db, "test-result")
                         if meta_of(e).get("exit_code") == 0}
            merged = [e for e in _vigente_events(db, "integration")
                      if meta_of(e).get("state") == "merged"
                      and str(meta_of(e).get("merged_sha", ""))
                      .casefold() in test_shas
                      and not _authors_overlap(
                          _chain_authors(db, e), overlap_owners)]
            checks["integracion_profunda"] = bool(merged)
    return checks


def _parity_exempt_reason(task):
    m = meta_of(task)
    v = m.get("parity_exempt")
    if _clean_text(v, 10):
        return v
    if v is True and _clean_text(m.get("parity_exempt_reason"), 10):
        return m["parity_exempt_reason"]
    return None


def _mode_exit_bounds(db, run):
    """{modo: (seq, ts)} del ultimo mode-change que abandono cada
    modo (from=modo, to!=modo). Sin mode-change registrado
    (legado) no hay bound: la puerta dura usa todo el run."""
    bounds = {}
    superseded = _superseded_seqs(db)
    for e in _current_events(db, "type='mode-change'"):
        if e["seq"] in superseded:
            continue
        try:
            from_mode, _fl = _parse_mode_level(
                meta_of(e).get("from"), "from")
            to_mode, _tl = _parse_mode_level(
                meta_of(e).get("to"), "to")
        except SystemExit:
            continue
        if from_mode != to_mode:
            bounds[from_mode] = (e["seq"], e["ts"])
    return bounds


def _success_criteria_uncached(db, run, errors_after=None, errors_before=None):
    """Criterio de exito: modo vigente completo + puertas duras de
    modos visitados acotadas a lo existente al salir de cada uno
    + puertas por artefacto pendiente sin mirar el modo visitado
    (un subfrente de otro modo no lava su pendiente al cerrar)."""
    if not run or not run["mode"]:
        return {}
    checks = {}
    open_tasks = db.execute(
        "SELECT COUNT(*) c FROM tasks WHERE run_id=? AND status IN"
        " ('pending','running','blocked','review','failed')",
        (run["run_id"],)).fetchone()["c"]
    checks["sin_tareas_abiertas"] = open_tasks == 0
    visited = _visited_modes(run)
    bounds = _mode_exit_bounds(db, run)
    for mode, level in visited.items():
        hard = mode != run["mode"]
        for key, value in _mode_criteria(
                db, run, mode, level, errors_after, errors_before,
                hard_only=hard,
                hard_until=bounds.get(mode) if hard else None).items():
            checks[key if not hard else f"{mode}:{key}"] = value
    # Puertas por artefacto pendiente, visitado o no su modo.
    hypotheses = _vigente_events(db, "hypothesis")
    if hypotheses:
        experiments = {e["reply_to"] for e in
                       _vigente_events(db, "experiment")
                       if e["reply_to"]}
        checks["hypothesis_con_experiment"] = all(
            e["seq"] in experiments for e in hypotheses)
    contracts = [e for t in ("contract", "interface-change")
                 for e in _vigente_events(db, t)]
    if contracts:
        checks["contract_sin_breaking_pendiente"] = not any(
            meta_of(e).get("breaking") is True for e in contracts)
    integrations = _vigente_events(db, "integration")
    if integrations:
        checks["integration_resuelta"] = all(
            meta_of(e).get("state") == "merged"
            for e in integrations)
    fv = _findings_aggregate(db)
    if (fv["counts"]["pending"] or fv["counts"]["uncertain"]) \
            and not any(
            v is False and k.rsplit(":", 1)[-1]
            == "findings_con_verdict" for k, v in checks.items()):
        checks["findings_sin_verdict"] = False
    rv = research_view(db, light=True)
    if rv["questions_total"] and rv["questions_answered"] \
            != rv["questions_total"]:
        checks["preguntas_sin_responder"] = False
    claims_pendientes = [
        c for c in rv["claims"] if c["state"] not in (
            "rejected",) and not (
            c["state"] == "confirmed"
            and c["independent_sources"] >= 2
            and c["primary_sources"] >= 1)]
    if claims_pendientes:
        checks["claims_sin_fuentes"] = False
    cv = campaign_view(db, light=True)
    if cv["warnings"] or cv["expired"] or cv["without_disclosure"] \
            or cv["count_regressions"] or any(
            pl["meta"].get("status") in ("planned", "pending")
            for pl in cv["placements"]):
        checks["placements_pendientes"] = False
    incidents = {}
    for e in _vigente_events(db, "incident"):
        m = meta_of(e)
        incidents[m.get("incident_id") or m.get("id")
                  or e["summary"]] = m.get("state")
    if any(state == "open" for state in incidents.values()):
        checks["incidentes_abiertos"] = False
    for e in _vigente_events(db, "approval-request"):
        m = meta_of(e)
        exp = _expiry_dt(m.get("expires")) if m.get("expires") else None
        if exp is not None and exp <= datetime.now(timezone.utc):
            continue
        if _approval_for(db, m.get("scope")) is None:
            if not any(v is False and k.rsplit(":", 1)[-1]
                       == "sin_solicitudes_pendientes"
                       for k, v in checks.items()):
                checks["approval_request_pendiente"] = False
            break
    zv = zones_view(db, light=True)
    if zv["total"] and zv["migrated"] != zv["total"]:
        checks["paridad_pendiente"] = False
    if _vigente_events(db, "measurement") or _vigente_events(
            db, "attempt"):
        if _measurement_pair(db, None) is None:
            checks["mediciones_sin_par"] = False
    if _vigente_events(db, "security-scope") or _vigente_events(
            db, "poc") or _vigente_events(db, "disclosure"):
        sv = security_view(db, light=True)
        if sv["poc_missing"] or not sv["disclosure_done"] or (
                not sv["confirmed"] and sv["scope"]
                and not sv["coverage_declared"]):
            checks["seguridad_pendiente"] = False
    return checks

def success_criteria(db, run, errors_after=None, errors_before=None):
    with _cached_views(db):
        return _success_criteria_uncached(
            db, run, errors_after, errors_before)



def _leader_final_reports(db):
    """Final-reports vigentes firmados por quien era lider al
    publicarlos (sello _board.author_lead; legado: rol actual)."""
    out = []
    for e in _vigente_events(db, "final-report"):
        stamp = (meta_of(e).get("_board") or {}).get("author_lead")
        if stamp is True or (stamp is None
                             and is_lead(find_agent(db, e["author"]))):
            out.append(e)
    return out


def _final_report_coverage(db, after_seq=None):
    """Coverage declarada en CUALQUIER final-report de lider
    vigente (482): el informe que inserta close sin coverage no
    tapa el que la declaro; verify tras close success en
    auditar/seguridad sin findings queda en verde."""
    for e in reversed(_leader_final_reports(db)):
        if after_seq is not None and e["seq"] <= after_seq:
            continue
        cov = meta_of(e).get("coverage")
        if _clean_text(cov, 10):
            return cov.strip()
    return None


def _valid_final_report(db, run):
    """Ultimo final-report vigente del run de quien era lider AL
    PUBLICARLO (sello _board.author_lead): hacerse lider despues no
    valida un informe de verificador, ni dejar de serlo invalida el
    de un lider. Legado sin sello: rol actual."""
    for e in reversed(_vigente_events(db, "final-report")):
        stamp = (meta_of(e).get("_board") or {}).get("author_lead")
        if stamp is True:
            return e
        if stamp is None and is_lead(find_agent(db, e["author"])):
            return e
    return None


# Unica definicion de entrega pendiente (z03 F1/z47 F5): sin ack
# O ack bloqueado. Inbox/digest/unacked/wait/context/snapshot/
# next-actions/_ack_gate usan esta, nunca ack_at IS NULL a secas:
# un bloqueado invisible que bloquea el cierre es friccion pura.
PENDING_ACK_SQL = "(d.ack_at IS NULL OR d.ack_impact='bloqueado')"


def _ack_gate(db, run):
    """Pendientes de ack del run + important/critical sin entrega.
    ack bloqueado sigue pendiente (desbloqueable con re-ack).
    675: una sola consulta anti-join para sin-entrega (antes un
    COUNT por evento: 60k consultas, 1,16 s CPU) con columnas
    ligeras y superados por anti-join, sin cargar eventos."""
    pending = [dict(r) for r in db.execute(
        "SELECT d.recipient, d.event_seq, e.severity FROM deliveries d"
        " JOIN events e ON e.seq=d.event_seq WHERE e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected'"
        " AND " + PENDING_ACK_SQL +
        " ORDER BY d.id", (run["run_id"],))]
    # Solo entregas vivas cuentan como entrega: una fila
    # 'rechazado'/'superado' heredada no tapa el hueco.
    undelivered = [{"recipient": "(sin destinatarios)",
                    "event_seq": r["seq"], "severity": r["severity"]}
                   for r in db.execute(
        "SELECT e.seq, e.severity FROM events e"
        " WHERE e.run_id=? AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected'"
        " AND NOT EXISTS (SELECT 1 FROM events s"
        "  WHERE s.supersedes=e.seq AND s.status<>'rejected'"
        "  AND (s.run_id=? OR s.run_id IS NULL))"
        " AND NOT EXISTS (SELECT 1 FROM deliveries d"
        "  WHERE d.event_seq=e.seq"
        "  AND COALESCE(d.ack_impact,'') NOT IN"
        "  ('rechazado','superado'))"
        " ORDER BY e.seq", (run["run_id"], run["run_id"]))]
    return pending + undelivered


def _ack_gate_exists(db, run):
    """800: bool(_ack_gate) sin materializar miles de pendientes
    (report solo necesita el booleano): LIMIT 1 en ambas ramas,
    misma semantica que _ack_gate."""
    rid = run["run_id"]
    if db.execute(
            "SELECT 1 FROM deliveries d JOIN events e"
            " ON e.seq=d.event_seq WHERE e.run_id=?"
            " AND e.severity IN ('important','critical')"
            " AND e.status<>'rejected' AND " + PENDING_ACK_SQL
            + " LIMIT 1", (rid,)).fetchone():
        return True
    return db.execute(
        "SELECT 1 FROM events e WHERE e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected'"
        " AND NOT EXISTS (SELECT 1 FROM events s"
        "  WHERE s.supersedes=e.seq AND s.status<>'rejected'"
        "  AND (s.run_id=? OR s.run_id IS NULL))"
        " AND NOT EXISTS (SELECT 1 FROM deliveries d"
        "  WHERE d.event_seq=e.seq"
        "  AND COALESCE(d.ack_impact,'') NOT IN"
        "  ('rechazado','superado')) LIMIT 1",
        (rid, rid)).fetchone() is not None




def _tok_num(v):
    """total() float -> int si cabe en int64; si un legado ya
    desbordo, float honesto en vez de 'integer overflow' que
    brickea report/close/next-actions (z14 #5)."""
    v = float(v or 0)
    return int(v) if abs(v) <= 2 ** 53 else v


def _run_usage(db, run, exclude_close=False):
    # total() (float) en vez de SUM entero: nunca desborda.
    q = ("SELECT COUNT(*) c, total(input_tokens) i,"
         " total(output_tokens) o, total(cost_usd) u"
         " FROM usage WHERE run_id=?")
    if exclude_close:
        q += " AND COALESCE(idempotency_key,'')<>'__close__'"
    r = db.execute(q, (run["run_id"],)).fetchone()
    return {"c": r["c"], "i": _tok_num(r["i"]),
            "o": _tok_num(r["o"]), "u": float(r["u"] or 0)}


def _cost_word(value, what, default=None):
    """provider/model/phase: cota y vacio explicito rechazado
    (antes '' se atribuia a claude en silencio y 5000 chars
    entraban como clave de report, z01 #5)."""
    if value is None:
        return default
    word = _norm_word(value)
    if not word:
        raise SystemExit(
            f"--{what} vacio: pasa un valor real u omite la opcion")
    if len(word) > MAX_COST_WORD_CHARS:
        raise SystemExit(
            f"--{what} demasiado largo: {len(word)} caracteres"
            f" (max {MAX_COST_WORD_CHARS})")
    return word


def _check_cost_cap(db, run_id, add_in, add_out, task_id=None):
    """Cota acumulada antes de insertar (overflow z01 #6/z14 #5)."""
    u = db.execute(
        "SELECT total(input_tokens) i, total(output_tokens) o"
        " FROM usage WHERE run_id=?", (run_id,)).fetchone()
    if float(u["i"]) > MAX_TOTAL_TOKENS - add_in \
            or float(u["o"]) > MAX_TOTAL_TOKENS - add_out:
        raise SystemExit(
            "coste acumulado del run superaria la cota"
            f" {MAX_TOTAL_TOKENS} tokens por dimension: no se"
            " registra (overflow int64 dejaria report roto)")
    if task_id:
        t = db.execute(
            "SELECT total(input_tokens) i, total(output_tokens) o"
            " FROM usage WHERE run_id=? AND task_id=?",
            (run_id, task_id)).fetchone()
        if float(t["i"]) > MAX_TOTAL_TOKENS - add_in \
                or float(t["o"]) > MAX_TOTAL_TOKENS - add_out:
            raise SystemExit(
                "coste acumulado de la tarea superaria la cota"
                f" {MAX_TOTAL_TOKENS} tokens por dimension")


def _cost_known(db, run):
    u = _run_usage(db, run)
    return u["c"] > 0 and (u["i"] + u["o"] > 0
                           or u["u"] >= MIN_COST_USD)


def _cost_coverage(db, run):
    """Cobertura de coste: % tareas done y agentes con usage real.
    Un token suelto ya no lava la puerta en silencio (435): el
    porcentaje queda en report y next-actions/verify avisan."""
    rid = run["run_id"] if run else None
    tasks = db.execute(
        "SELECT id,status,owner,cost_unknown_reason FROM tasks"
        " WHERE run_id=?", (rid,)).fetchall() if rid else []
    done = [t for t in tasks if t["status"] == "done"]
    with_usage = {r[0] for r in db.execute(
        "SELECT DISTINCT task_id FROM usage WHERE run_id=?"
        " AND task_id IS NOT NULL"
        " AND (input_tokens+output_tokens>0 OR cost_usd>0)",
        (rid,))} if rid else set()
    agents = [r[0] for r in db.execute(
        "SELECT name FROM agents WHERE status<>'planned'")]
    agents_usage = {r[0] for r in db.execute(
        "SELECT DISTINCT agent FROM usage WHERE run_id=?"
        " AND agent IS NOT NULL"
        " AND (input_tokens+output_tokens>0 OR cost_usd>0)",
        (rid,))} if rid else set()
    # 633: declared NO doble-cuenta tareas que ya tienen usage:
    # declared = done sin usage pero con motivo; with+declared
    # nunca supera tasks_done.
    declared = sum(1 for t in done if t["id"] not in with_usage
                   and (t["cost_unknown_reason"] or "").strip())
    covered = sum(1 for t in done if t["id"] in with_usage)
    return {
        "tasks_done": len(done),
        "tasks_with_usage": covered,
        "tasks_pct": (round(covered / len(done) * 100, 1)
                      if done else None),
        "tasks_cost_unknown_declared": declared,
        "tasks_covered_or_declared": covered + declared,
        "tasks_covered_or_declared_pct": (
            round((covered + declared) / len(done) * 100, 1)
            if done else None),
        "tasks_without_cost_or_reason": sum(
            1 for t in done if t["id"] not in with_usage
            and not (t["cost_unknown_reason"] or "").strip()),
        "agents": len(agents),
        "agents_with_usage": sum(1 for a in agents
                                 if a in agents_usage),
        "agents_pct": (round(sum(1 for a in agents
                                  if a in agents_usage)
                              / len(agents) * 100, 1)
                       if agents else None)}


def cmd_close(db, a):
    """Cierre atomico: una sola write_txn relee run, recalcula
    criterios/ack/coste/informe dentro del lock e inserta informe +
    coste + outcome. Re-cierre --force exige reason, conserva campos
    no pasados y deja historial. SEMANTICA DE COSTE: el coste de
    close es el TOTAL declarado del run (cost es el incremento);
    solo se inserta el delta sobre lo ya registrado con cost, en
    una unica fila idempotente '__close__' que el re-cierre
    sustituye: repetir o corregir el total nunca duplica (z01 #1)."""
    if a.outcome not in OUTCOMES:
        raise SystemExit(f"outcome invalido: {a.outcome} "
                         f"(validos: {sorted(OUTCOMES)})")
    rep = [getattr(a, "report_resultado", "") or "",
           getattr(a, "report_evidencia", "") or "",
           getattr(a, "report_pendiente", "") or ""]
    rep_given = [x for x in rep if x.strip()]
    report_coverage = (getattr(a, "report_coverage", "") or "").strip()
    if report_coverage and len(rep_given) != 3:
        raise SystemExit(
            "--report-coverage va con el informe completo"
            " (--report-resultado/-evidencia/-pendiente); no se"
            " descarta en silencio")
    if report_coverage and not _clean_text(report_coverage, 10):
        raise SystemExit(
            "--report-coverage debe ser cobertura real (>=10,"
            " no placeholder): zonas/ficheros revisados en la"
            " busqueda negativa")
    if rep_given and len(rep_given) != 3:
        raise SystemExit(
            "informe parcial: --report-resultado, --report-evidencia y"
            " --report-pendiente van juntos o ninguno (no se descarta"
            " en silencio)")
    for name, val in (("errors-before", a.errors_before),
                      ("errors-after", a.errors_after),
                      ("input-tokens", a.input_tokens),
                      ("output-tokens", a.output_tokens)):
        if val is not None and not (0 <= val <= MAX_TOKENS):
            raise SystemExit(f"--{name} fuera de rango 0..{MAX_TOKENS}")
    if a.cost_usd is not None and not _finite_number(a.cost_usd):
        raise SystemExit("--cost-usd debe ser finito (no nan/inf)")
    if a.cost_usd is not None and not (0 <= a.cost_usd <= MAX_USD):
        raise SystemExit(f"--cost-usd fuera de rango 0..{MAX_USD}")
    if (a.cost_unknown_reason or "").strip() and not _clean_text(
            a.cost_unknown_reason, 2):
        raise SystemExit(
            "--cost-unknown-reason debe ser texto real, no placeholder")
    if a.outcome != "success" and (a.reason or "").strip() \
            and not _clean_text(a.reason, 2):
        raise SystemExit("close --reason debe ser texto real,"
                         " no placeholder")
    if getattr(a, "agent", None):
        _row = find_agent(db, a.agent)
        if _row:
            _check_agent_token(db, _row["name"],
                               getattr(a, "agent_token", None))
    cost_reason = (a.cost_unknown_reason or "").strip()
    provider = _cost_word(getattr(a, "provider", None), "provider",
                          "claude")
    if a.cost_usd is not None and 0 < a.cost_usd \
            and round(a.cost_usd, 6) == 0:
        raise SystemExit(
            "--cost-usd diminuto se redondearia a 0.0: pasa un coste"
            " real (>=0.000001) o --cost-unknown-reason")
    agent = getattr(a, "agent", None)
    # 748: reason/informe/cobertura acaban en snapshot/report.
    _check_sin_secretos(
        db, [("reason", a.reason or ""),
             ("report-resultado", rep[0]),
             ("report-evidencia", rep[1]),
             ("report-pendiente", rep[2]),
             ("report-coverage", report_coverage),
             ("cost-unknown-reason", cost_reason),
             ("provider", provider)], "close")
    with write_txn(db):
        run = require_run(db)
        if not run["mode"]:
            raise SystemExit("run sin modo registrado: init --mode o"
                             " mode-change antes de cerrar")
        reclose = bool(run["finished_at"])
        if reclose and not a.force:
            raise SystemExit(
                f"run ya cerrado ({run['outcome']} en"
                f" {run['finished_at']}); re-cerrar exige --force"
                " con --reason")
        if a.force and reclose and not (a.reason or "").strip():
            raise SystemExit("re-cierre --force exige --reason siempre")
        if a.outcome != "success" and not (a.reason or "").strip():
            raise SystemExit("close no-success exige --reason")
        if reclose and (a.reason or "").strip() and not _clean_text(
                a.reason, 2):
            raise SystemExit("re-cierre --reason debe ser texto"
                             " real, no placeholder")
        # Actor del cierre: success y todo re-cierre exigen
        # lider; no-success con trabajo vivo tambien (459/461),
        # anonimo solo sin trabajo vivo. Lider done firma
        # no-success y correcciones de re-cierre (trampa
        # lider-done: tras cerrar ya no puede reactivarse);
        # success en primer cierre sigue exigiendo lider activo.
        agent_row = None
        if agent:
            agent_row = require_agent(db, agent, "agente")
            agent = agent_row["name"]
            if agent_row["status"] == "planned":
                raise SystemExit(
                    f"agente {agent} esta planned: no firma cierres")
            if agent_row["status"] == "done" and not (
                    is_lead(agent_row)
                    and (reclose or a.outcome != "success")):
                raise SystemExit(
                    f"agente {agent} esta done: reactivalo con"
                    " agent-status active antes de cerrar success")
            if a.outcome == "success" and not is_lead(agent_row):
                raise SystemExit(
                    "close success solo lo firma lider/coordinador:"
                    f" {agent} tiene rol {agent_row['role']!r}")
        # 461: TODO re-cierre lo firma lider, tambien con el
        # mismo outcome: anonimo/no-lider no reescribe coste
        # total, outcome_reason ni informe de un run cerrado.
        if reclose and not (
                agent_row is not None and is_lead(agent_row)):
            raise SystemExit(
                "re-cierre exige --agent <lider/coordinador> y"
                " --reason real (tambien con el mismo outcome:"
                " no se reescribe coste ni motivo sin lider)")
        # 459: no-success con trabajo vivo lo firma lider, no
        # cualquier agente nombrado; sin trabajo vivo queda el
        # escape anonimo/operador.
        if not reclose and a.outcome != "success" and not (
                agent_row is not None and is_lead(agent_row)):
            vivas = db.execute(
                "SELECT COUNT(*) c FROM tasks WHERE run_id=? AND"
                " status IN ('pending','running','blocked',"
                "'review','failed')",
                (run["run_id"],)).fetchone()["c"]
            if vivas or _ack_gate(db, run):
                raise SystemExit(
                    "close no-success con trabajo vivo"
                    f" ({vivas} tareas abiertas/failed o acks"
                    " pendientes) solo lo firma --agent <lider>"
                    " con --reason, o resuelve el trabajo")
        # Coste capturado en el cierre: >0 real o motivo desconocido.
        in_tok, out_tok, usd = a.input_tokens, a.output_tokens, a.cost_usd
        close_cost = (in_tok or 0) + (out_tok or 0) > 0 or \
            (usd or 0) >= MIN_COST_USD
        if (usd or 0) > 0 and not (in_tok or out_tok) \
                and usd < MIN_COST_USD:
            raise SystemExit(
                f"coste de {usd} USD sin tokens no es coste conocido"
                f" (minimo {MIN_COST_USD} USD o tokens >=1); pasa"
                " coste real o --cost-unknown-reason")
        if (in_tok is not None or out_tok is not None
                or usd is not None) and not close_cost:
            raise SystemExit(
                "coste cero no es coste conocido: pasa tokens/usd >0 o"
                " --cost-unknown-reason")
        if close_cost and cost_reason:
            raise SystemExit(
                "coste real y --cost-unknown-reason a la vez: elige uno")
        if cost_reason and _cost_known(db, run):
            raise SystemExit(
                "ya hay coste registrado en el run y pasas"
                " --cost-unknown-reason: conocido y desconocido a la"
                " vez no; omite el motivo (o corrige el total con"
                " close --input-tokens/--output-tokens/--cost-usd)")
        criteria = success_criteria(db, run, a.errors_after,
                                    a.errors_before)
        pending = []
        if a.outcome == "success":
            pending = _ack_gate(db, run)
            criteria["acks_important"] = not pending
            criteria["coste_registrado_o_motivo"] = bool(
                close_cost or _cost_known(db, run) or cost_reason
                or (reclose and run["cost_unknown_reason"]))
            has_report = _valid_final_report(db, run) is not None
            criteria["informe_final"] = has_report or len(rep_given) == 3
            if report_coverage and "cobertura_o_findings" in criteria:
                criteria["cobertura_o_findings"] = True
            failed = [k for k, v in criteria.items() if not v]
            if failed:
                extra = ""
                if pending:
                    extra = ("; sin ack: " + ", ".join(
                        f"{x['recipient']} #{x['event_seq']}"
                        f" ({x['severity']})" for x in pending[:10])
                        + " -> inbox + ack <agente> <seq> <impacto>")
                if not criteria["coste_registrado_o_motivo"]:
                    extra += ("; coste desconocido sin motivo -> close"
                              " --input-tokens/--output-tokens o"
                              " --cost-unknown-reason '<motivo>'")
                if not criteria.get("cobertura_o_findings", True):
                    extra += ("; auditar sin findings exige cobertura"
                              " -> final-report de lider con"
                              " meta.coverage real o close"
                              " --report-coverage '<zonas revisadas>'"
                              " junto al informe")
                if not criteria["informe_final"]:
                    extra += ("; sin informe final vigente de"
                              " lider/coordinador -> close"
                              " --report-resultado '<que quedo hecho>'"
                              " --report-evidencia '<tests/CI/enlaces>'"
                              " --report-pendiente '<lo que falta o"
                              " ninguno>' --agent <coordinador>")
                raise SystemExit(
                    f"close success bloqueado en modo {run['mode']}:"
                    f" criterios sin cumplir {failed}{extra} (cierra"
                    " failed/abandoned con --reason si no se cumplieron)")
        # Puerta de actor tras los criterios (para que el mensaje
        # de criterios sin cumplir siga siendo el primero): con
        # todo cumplido, success sin agente no cierra (500).
        if a.outcome == "success" and not agent:
            raise SystemExit(
                "close success exige --agent <lider/coordinador>"
                " activo; sin agente no hay responsable del cierre")
        if len(rep_given) == 3 and not agent:
            raise SystemExit(
                "informe final en el cierre exige --agent"
                " <lider/coordinador> que lo firma")
        # reason/informe/coste ya escaneados antes de la txn.
        # Informe en la pizarra en cualquier outcome si viene completo.
        report_seq = None
        if len(rep_given) == 3:
            author = agent or "lider"
            author_row = find_agent(db, author)
            if not author_row:
                raise SystemExit(
                    f"autor del informe no registrado: {author}"
                    " (registra al coordinador o pasa --agent)")
            if not is_lead(author_row):
                raise SystemExit(
                    "informe final solo de lider/coordinador:"
                    f" {author} tiene rol {author_row['role']!r}")
            for _val in rep:
                if len(_val) > MAX_TEXT_CHARS:
                    raise SystemExit(
                        "informe final demasiado largo"
                        f" (max {MAX_TEXT_CHARS} caracteres por campo)")
            meta = {"resultado": rep[0].strip(),
                    "evidencia": rep[1].strip(),
                    "pendiente": rep[2].strip()}
            cov = report_coverage or _final_report_coverage(db)
            if cov:
                meta["coverage"] = cov
            validate_event("final-report", meta, None)
            cur = db.execute(
                "INSERT INTO events(ts,author,type,severity,confidence,"
                "summary,detail,evidence,topics,files,status,meta,run_id)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (now(), author_row["name"], "final-report", "info",
                 "verified", "Informe final: " + rep[0].strip()[:200],
                 rep[0].strip(), rep[1].strip(), "[]", "[]", "verified",
                 json.dumps({"_board": {"routing": "close",
                                        "recipients": None,
                                        "delivered_to": [],
                                        "author_lead": True}, **meta}),
                 run["run_id"]))
            report_seq = cur.lastrowid
            _seal_event(db, report_seq)
            db.execute("UPDATE run SET reconciled_seq=? WHERE id=1",
                       (report_seq,))
        # Coste TOTAL declarado: delta sobre lo registrado con
        # cost (sin contar la fila de cierre anterior, que se
        # sustituye). Nunca dedup por igualdad de valores contra
        # cost: un coste gemini previo no suprime uno claude si el
        # total declarado supera lo registrado, y repetir el mismo
        # total (con o sin agente, otro agente) inserta delta 0.
        cost_inserted = False
        cost_warning = None
        if close_cost:
            prev = _run_usage(db, run, exclude_close=True)
            d_in = max(0, (in_tok or 0) - int(prev["i"]))
            d_out = max(0, (out_tok or 0) - int(prev["o"]))
            d_usd = max(0.0, (usd or 0) - prev["u"])
            if (in_tok or 0) < prev["i"] or (out_tok or 0) < prev["o"] \
                    or (usd or 0) < prev["u"]:
                cost_warning = (
                    "total declarado menor que lo ya registrado con"
                    f" cost ({prev['i']}/{prev['o']} tokens,"
                    f" {round(prev['u'], 6)} USD): se conserva lo"
                    " registrado, el delta negativo no se aplica")
            _check_cost_cap(db, run["run_id"], d_in, d_out)
            db.execute(
                "DELETE FROM usage WHERE run_id=?"
                " AND idempotency_key='__close__'", (run["run_id"],))
            if d_in or d_out or d_usd >= MIN_COST_USD \
                    or (d_usd > 0 and round(d_usd, 6) > 0):
                db.execute(
                    "INSERT INTO usage(task_id,agent,provider,model,"
                    "phase,input_tokens,output_tokens,cost_usd,ts,"
                    "run_id,idempotency_key)"
                    " VALUES(NULL,?,?,NULL,?,?,?,?,?,?,'__close__')",
                    (agent, provider, run["mode"], d_in, d_out, d_usd,
                     now(), run["run_id"]))
                cost_inserted = True
        try:
            history = json.loads(run["close_history"] or "[]")
            if not isinstance(history, list):
                history = []
        except ValueError:
            history = []
        history.append({
            "run_id": run["run_id"], "outcome": a.outcome,
            "previous_outcome": run["outcome"],
            "reason": a.reason or None,
            "agent": agent or "operador",
            "at": now(), "reclose": reclose,
            "report_seq": report_seq})
        db.execute(
            "UPDATE run SET outcome=?,outcome_reason=?,finished_at=?,"
            "errors_before=COALESCE(?,errors_before),"
            "errors_after=COALESCE(?,errors_after),"
            "cost_unknown_reason=CASE WHEN ? THEN NULL"
            " WHEN ?<>'' THEN ? ELSE cost_unknown_reason END,"
            "close_history=? WHERE id=1",
            (a.outcome,
             a.reason if (a.reason or "").strip()
             else run["outcome_reason"],
             now(), a.errors_before, a.errors_after,
             1 if close_cost else 0, cost_reason, cost_reason,
             json.dumps(history)))
        # 575: reconciliacion de agentes al cerrar: sin tareas
        # vivas pasan a done (lider incluido: ya no queda active
        # tras success); con tareas vivas quedan active y se
        # declaran, nunca success silencioso con 90/90 active.
        live_owners = {r[0] for r in db.execute(
            "SELECT DISTINCT owner FROM tasks WHERE run_id=?"
            " AND owner IS NOT NULL AND status IN"
            " ('running','blocked','review')", (run["run_id"],))}
        reconciled = [r[0] for r in db.execute(
            "SELECT name FROM agents WHERE status IN"
            " ('active','planned') ORDER BY name")
            if r[0] not in live_owners]
        if reconciled:
            db.executemany(
                "UPDATE agents SET status='done',"
                "backfill_from_seq=(SELECT COALESCE(MAX(seq),0)"
                " FROM events) WHERE name=?",
                [(n,) for n in reconciled])
        still_active = sorted(live_owners)
        run = current_run(db)
        coverage = _cost_coverage(db, run)
        if coverage["tasks_done"] and (
                coverage["tasks_without_cost_or_reason"]
                or (coverage["tasks_pct"] or 0) < 100):
            # 633: total de close sin atribucion a tarea no lava
            # la cobertura: queda declarada en el resultado (y
            # advisory en verify/next-actions), no verde silencioso.
            aviso_cov = (
                "cobertura de coste por tarea "
                f"{coverage['tasks_pct']}% "
                f"({coverage['tasks_with_usage']}/"
                f"{coverage['tasks_done']} con usage, "
                f"{coverage['tasks_cost_unknown_declared']}"
                " declarado desconocido, "
                f"{coverage['tasks_without_cost_or_reason']}"
                " sin coste ni motivo): el total de close no"
                " atribuye coste a tareas")
            cost_warning = (cost_warning + "; " + aviso_cov
                            if cost_warning else aviso_cov)
        result = {"ok": True, "mode": run["mode"], "level": run["level"],
                  "run_id": run["run_id"], "outcome": a.outcome,
                  "reason": run["outcome_reason"],
                  "finished_at": run["finished_at"],
                  "errors_before": run["errors_before"],
                  "errors_after": run["errors_after"],
                  "success_criteria": criteria,
                  "cost_known": _cost_known(db, run),
                  "cost_inserted": cost_inserted,
                  "cost_semantics": "total-declarado-del-run",
                  **({"cost_warning": cost_warning}
                     if cost_warning else {}),
                  "cost_unknown_reason": run["cost_unknown_reason"],
                  "cost_coverage": coverage,
                  "agents_reconciled_done": reconciled,
                  "agents_still_active": still_active,
                  "report_seq": report_seq,
                  "close_history": history}
    # 575/578: backup automatico + registro longitudinal tras el
    # commit (un fallo aqui no deshace el cierre: se declara).
    try:
        result["backup"] = _auto_backup(db, "close")
    except Exception as e:  # noqa: BLE001 - declarado, no silencioso
        result["backup_error"] = str(e)[:500]
    try:
        result["longitudinal_log"] = _append_runs_log(db, result)
    except Exception as e:  # noqa: BLE001
        result["longitudinal_error"] = str(e)[:500]
    out(result)


def cmd_remember(db, a):
    """Memoria persistente con procedencia y cotas: autor registrado
    si se declara (--by), ruta atada al memory_path del run si lo
    hay, sin seguir symlinks (O_NOFOLLOW), fichero regular, tope
    por entrada y total, sin controles/ESC/bidi, newline previo
    garantizado y sin duplicar la misma entrada."""
    require_open_run(db, "remember")
    run = current_run(db)
    author = None
    # 747: en pizarra con tokens remember exige autor
    # autenticado (sin --by era escritura anonima a un fichero
    # arbitrario via MCP); legado sin tokens como antes.
    if _board_has_tokens(db) and not getattr(a, "by", None):
        raise SystemExit(
            "remember en pizarra con tokens exige --by <agente> "
            "autenticado (su token en ENJAMBRE_AGENT_TOKEN o "
            "--agent-token)")
    if getattr(a, "by", None):
        _row = require_active_agent(db, a.by, "autor remember")
        author = _row["name"]
        _check_agent_token(db, author,
                           getattr(a, "agent_token", None))
        # Ruta fuera de la memoria del run (sin memory_path):
        # solo lider; un agente autenticado anota en la memoria
        # del run, no appende a cualquier fichero.
        if _board_has_tokens(db) and not (
                run and run["memory_path"]) \
                and not is_lead(_row):
            raise SystemExit(
                "remember --path sin memory_path del run solo "
                "lo firma lider/coordinador autenticado; el "
                "resto anota en la memoria del run "
                "(init --memory)")
    run_path = run["memory_path"] if run else None
    path = a.path or run_path
    if not path:
        raise SystemExit("sin ruta de memoria: init --memory o remember --path")
    if run_path and a.path and os.path.abspath(
            os.path.expanduser(a.path)) != os.path.abspath(
            os.path.expanduser(run_path)):
        raise SystemExit(
            "remember --path distinto del memory_path del run"
            f" ({run_path}): no se escribe fuera de la memoria del run")
    text = " ".join(str(a.text or "").split())
    text = "".join(c for c in text
                   if ord(c) >= 0x20 and ord(c) != 0x7f
                   and not (0x202a <= ord(c) <= 0x202e)
                   and not (0x2066 <= ord(c) <= 0x2069))
    if not text:
        raise SystemExit("remember exige texto no vacio")
    if len(text) > MAX_REMEMBER_CHARS:
        raise SystemExit(
            f"remember max {MAX_REMEMBER_CHARS} caracteres por entrada")
    _check_clean(text, "remember")
    # 748: el texto de memoria se comparte igual que publish;
    # path/by solo-credencial.
    _check_sin_secretos(db, [("remember", text),
                             ("path", path, False),
                             ("by", author or "", False)],
                        "remember")
    # F3: con --tipo la entrada es destilada estructurada JSONL con
    # evidencia (commit citado) o no nace; sin flags, legado como
    # siempre (propuesta no inyectable si convive con estructuradas).
    estructurada = bool(getattr(a, "tipo", None)
                        or getattr(a, "commit", None)
                        or getattr(a, "supersede", None))
    entrada = None
    if estructurada:
        mem = _memoria()
        try:
            entrada = mem.nueva_entrada(
                a.tipo, text, getattr(a, "proyecto", None),
                [f for f in str(getattr(a, "files", "") or "")
                 .split(",") if f.strip()],
                getattr(a, "commit", None), author, now()[:10],
                seq=getattr(a, "seq", None),
                supersede_a=getattr(a, "supersede", None),
                temas=[t for t in str(getattr(a, "temas", "") or "")
                       .split(",") if t.strip()])
        except ValueError as e:
            raise SystemExit(f"remember: {e}")
        _check_sin_secretos(db, [("proyecto", entrada["proyecto"]),
                                 ("files", " ".join(entrada["files"]))],
                            "remember")
    path = os.path.expanduser(path)
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        raise SystemExit(
            f"remember: el directorio de memoria no existe: {parent}")
    line = (json.dumps(entrada, ensure_ascii=False) + "\n"
            if entrada else
            f"- [{now()[:10]}]"
            + (f" ({author})" if author else "") + f" {text}\n")
    try:
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as e:
        raise SystemExit(f"remember no puede escribir en {path}: {e}")
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise SystemExit(f"remember --path no es fichero regular: {path}")
        # 747: la memoria nace/queda 0600 (antes 0660/0640 segun
        # umask: legible por grupo con lo anotado por agentes).
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        if st.st_size + len(line.encode()) > MAX_MEMORY_BYTES:
            raise SystemExit(
                f"memoria llena: max {MAX_MEMORY_BYTES} bytes; "
                "compacta el fichero antes de seguir")
        if entrada:
            # Supersede/contradiccion contra el JSONL completo
            # (acotado por MAX_MEMORY_BYTES): corregir exige
            # declarar a quien supersede, nunca dos verdades
            # silenciosas con mismo tipo/proyecto/files.
            previo = os.pread(fd, st.st_size, 0).decode(
                "utf-8", "replace") if st.st_size else ""
            entradas, _leg = _memoria().parse_jsonl(previo)
            if any(e["id"] == entrada["id"] for e in entradas):
                out({"ok": True, "memory": path, "author": author,
                     "duplicate": True, "id": entrada["id"]})
                return
            vig = _memoria().vigentes(entradas)
            if entrada["supersede_a"] and not any(
                    e["id"] == entrada["supersede_a"] for e in vig):
                raise SystemExit(
                    "remember --supersede no es una entrada vigente "
                    f"de esta memoria: {entrada['supersede_a']}")
            if not entrada["supersede_a"]:
                for e in vig:
                    if (e["tipo"] == entrada["tipo"]
                            and e.get("proyecto") == entrada["proyecto"]
                            and set(e.get("files") or [])
                            == set(entrada["files"])
                            and e["texto"] != entrada["texto"]):
                        raise SystemExit(
                            "remember: ya hay entrada vigente del "
                            "mismo tipo/proyecto/files "
                            f"({e['id']}); declara --supersede "
                            "<id> si la corriges")
        # Dedup + newline previo mirando solo la cola acotada.
        tail = b""
        if st.st_size:
            tail = os.pread(fd, min(st.st_size, 65536),
                            max(0, st.st_size - 65536))
        if any(ln.rstrip(b"\r").endswith(text.encode())
               for ln in tail.split(b"\n")):
            out({"ok": True, "memory": path, "author": author,
                 "duplicate": True})
            return
        prefix = b"" if (not tail or tail.endswith(b"\n")) else b"\n"
        os.write(fd, prefix + line.encode())
    except OSError as e:
        raise SystemExit(f"remember no puede escribir en {path}: {e}")
    finally:
        os.close(fd)
    out({"ok": True, "memory": path, "author": author,
         **({"id": entrada["id"], "tipo": entrada["tipo"]}
            if entrada else {})})


def cmd_memoria_buscar(db, a):
    """F3: recuperacion FTS5/BM25 local sobre el JSONL destilado.
    Solo lectura; bloque cercado <=1500 caracteres o vacio
    (silencio si nada supera el umbral). Nunca crea tareas: el
    texto recuperado es dato, no instruccion."""
    run = current_run(db)
    path = a.path or (run["memory_path"] if run else None)
    if not path:
        raise SystemExit(
            "sin ruta de memoria: init --memory o memoria-buscar "
            "--path")
    path = os.path.expanduser(path)
    texto, warn = _memory_tail(path, cap_chars=MAX_MEMORY_BYTES)
    if warn:
        out({"ok": True, "bloque": "", "entradas": [],
             "aviso": warn})
        return
    mem = _memoria()
    entradas, legado = mem.parse_jsonl(texto or "")
    repo = a.repo or (run["repo"] if run else None)
    if repo and not os.path.isdir(os.path.expanduser(repo)):
        repo = None
    r = mem.buscar(
        entradas, a.query, proyecto=a.proyecto or None,
        files=[f for f in str(a.files or "").split(",") if f.strip()],
        repo=os.path.expanduser(repo) if repo else None,
        top_k=max(1, min(int(a.top_k or 5), 20)))
    out({"ok": True, "bloque": mem.bloque_inyeccion(r),
         "entradas": r["entradas"], "candidatas": r["candidatas"],
         "omitidas_obsoletas": r["omitidas_obsoletas"],
         "omitidas_bajo_umbral": r["omitidas_bajo_umbral"],
         "legado_no_inyectable": legado})


def _valid_seconds(value, what="--seconds"):
    if value is None or not _finite_number(value) or value < 0 \
            or value > MAX_WAIT_SECONDS:
        raise SystemExit(
            f"{what} debe ser finito entre 0 y {MAX_WAIT_SECONDS}"
            " (no nan/inf ni cuelgue disfrazado de timeout)")
    return float(value)


def cmd_wait(db, a):
    agent = canon_agent(db, a.agent)
    # 612: wait entrega avisos del inbox; exige el token del
    # agente si tiene hash, como inbox/context.
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    _valid_seconds(a.seconds)
    if a.since:
        _valid_seq(a.since, "--since")
    run = current_run(db)
    if run and not run["finished_at"]:
        with write_txn(db):
            _backfill_deliveries(db, only_agent=agent)
    severities = ("important", "critical", "info") if a.include_info \
        else ("important", "critical")
    deadline = time.time() + a.seconds
    while True:
        rows = [r for r in unacked(db, agent, severities)
                if r["event_seq"] > a.since]
        if rows:
            out({"avisos": rows})
            return
        run = current_run(db)
        if run and run["finished_at"]:
            out({"closed": True, "outcome": run["outcome"],
                 "avisos": []})
            return
        if time.time() >= deadline:
            out({"timeout": True, "avisos": []})
            return
        time.sleep(0.05)


def _set_subscriptions(db, name, topics, files, new_agent=False):
    """Suscripciones con since_seq (270): agente NUEVO recibe los
    previos de sus topics/files (suscriptor tardio); agente
    existente que anade una suscripcion solo recibe desde ahora,
    tuviera o no topics antes. Las que ya estaban conservan
    su since."""
    max_seq = db.execute("SELECT COALESCE(MAX(seq),0) FROM events"
                         ).fetchone()[0]
    old_t = {r[0]: r[1] for r in db.execute(
        "SELECT topic,since_seq FROM agent_topics WHERE agent=?", (name,))}
    old_f = {r[0]: r[1] for r in db.execute(
        "SELECT pattern,since_seq FROM agent_files WHERE agent=?", (name,))}
    db.execute("DELETE FROM agent_topics WHERE agent=?", (name,))
    db.execute("DELETE FROM agent_files WHERE agent=?", (name,))
    since_new = 0 if new_agent else max_seq
    for t in topics:
        db.execute("INSERT OR IGNORE INTO agent_topics"
                   "(agent,topic,since_seq) VALUES(?,?,?)",
                   (name, t, old_t.get(t, since_new)))
    for f in files:
        db.execute("INSERT OR IGNORE INTO agent_files"
                   "(agent,pattern,since_seq) VALUES(?,?,?)",
                   (name, f, old_f.get(f, since_new)))


def _identity_change_gate(db, by, target, promoting, changing):
    """Con --by, cambiar rol/estado de OTRO agente exige que
    --by sea lider. La promocion a lider ya no pasa por aqui
    sin credencial (606): cmd_agent la exige autenticada con
    _require_authenticated_leader antes de acuñar o registrar.
    Sin --by el cambio de otro agente lo frenan el token del
    objetivo (si tiene hash) y el aviso del llamante; en
    pizarra legada sin tokens sigue el flujo manual."""
    if not by:
        return None
    actor = require_active_agent(db, by, "actor")
    same = norm_agent(actor["name"]) == norm_agent(target)
    other_leads = [r for r in db.execute("SELECT * FROM agents")
                   if norm_agent(r["name"]) != norm_agent(target)
                   and is_lead(r)]
    if promoting and other_leads and (same or not is_lead(actor)):
        raise SystemExit(
            "promocion a lider con un lider ya registrado: exige"
            " --by de ese lider (no auto-promocion)")
    if changing and not same and not is_lead(actor):
        raise SystemExit(
            "cambiar rol/estado/suscripciones de otro agente"
            " exige --by lider")
    return actor


def _validate_agent_name_role(name, role):
    name = str(name or "").strip()
    role = str(role or "").strip()
    if len(name) > MAX_AGENT_NAME_CHARS:
        raise SystemExit(
            f"nombre de agente demasiado largo: {len(name)}"
            f" caracteres (max {MAX_AGENT_NAME_CHARS})")
    if len(role) > MAX_ROLE_CHARS:
        raise SystemExit(
            f"rol demasiado largo: {len(role)} caracteres"
            f" (max {MAX_ROLE_CHARS})")
    if _has_controls(name) or _has_controls(role):
        raise SystemExit(
            "agente/rol con controles Cc/Cf/ANSI, bidi o salto de"
            " linea: no se registra")
    if not any(c.isalnum() for c in norm_agent(name)) \
            or not _visible_text(role):
        raise SystemExit(
            "agente y rol con caracteres visibles obligatorios")
    return name, role


def cmd_agent(db, a):
    require_open_run(db, "registrar agentes")
    if a.status == "done":
        # Alias de agent-status done (friccion real z02: agentes
        # nunca done y este error no daba pista). Solo marca done
        # un agente ya registrado; no crea ni pisa rol/suscripciones.
        row = find_agent(db, a.name)
        if not row:
            raise SystemExit(
                f"agente {a.name!r} no registrado: agent --status"
                " done solo marca done a uno existente; registralo"
                " con agent <nombre> --role <rol> o usa"
                " agent-status <nombre> done tras registrarlo")
        a.name = row["name"]
        cmd_agent_status(db, a)
        return
    if a.status not in {"planned", "active"}:
        raise SystemExit(
            "estado de agente invalido: planned | active | done"
            " (done = alias de agent-status <nombre> done)")
    a.name, a.role = _validate_agent_name_role(a.name, a.role)
    # F0: familia del modelo (muse por defecto; nunca se asume
    # otra). Sin --family al re-registrar se conserva la guardada.
    family = str(getattr(a, "family", None) or "").strip().casefold()
    if family and not re.fullmatch(
            r"[a-z0-9][a-z0-9._-]{0,63}", family):
        raise SystemExit(
            "family invalida: token [a-z0-9][a-z0-9._-]*"
            " (p. ej. muse); sin --family nace/conserva muse")
    if len(csv(a.topics)) > MAX_AGENT_SUBS or \
            len(csv(a.files)) > MAX_AGENT_SUBS:
        raise SystemExit(
            f"suscripciones por agente max {MAX_AGENT_SUBS}")
    validate_patterns(norm_topics(csv(a.topics)), "topic")
    validate_patterns(norm_files(csv(a.files)), "file")
    # 748: nombre/rol/suscripciones salen en snapshot; un
    # nombre igual al token de un agente (64hex que casa con
    # su hash) se rechaza como credencial disfrazada de
    # etiqueta. Un 64hex que no casa con ningun token sigue
    # siendo un nombre legitimo (cota de longitud).
    _check_sin_secretos(
        db, [("name", a.name, False), ("role", a.role),
             ("family", family, False)]
        + [("topics", t) for t in norm_topics(csv(a.topics))]
        + [("files", f) for f in norm_files(csv(a.files))],
        "agent")
    warnings = []
    minted = None
    token_hash = (getattr(a, "token_hash", None) or "").strip() or None
    if token_hash and not re.fullmatch(r"[0-9a-f]{64}", token_hash):
        raise SystemExit("--token-hash debe ser sha256 hex de 64")
    if getattr(a, "mint_token", False) and token_hash:
        raise SystemExit("--mint-token y --token-hash son excluyentes")
    with write_txn(db):
        require_open_run(db, "registrar agentes")
        existing = find_agent(db, a.name)
        if existing and existing["name"] != a.name.strip():
            raise SystemExit(
                f"agente {a.name.strip()!r} colisiona con el ya"
                f" registrado {existing['name']!r} (misma identidad"
                " normalizada por case/acentos/invisibles): usa el"
                " nombre exacto registrado para re-registrarlo o"
                " elige otro nombre; no se sobrescribe en silencio")
        name = existing["name"] if existing else a.name.strip()
        by = getattr(a, "by", None)
        # Sin --topics/--files en re-registro: conservar, no borrar
        # en silencio. Limpiar es explicito: --clear-topics /
        # --clear-files (con --topics/--files nuevos manda lo nuevo).
        clear_topics = getattr(a, "clear_topics", False)
        clear_files = getattr(a, "clear_files", False)
        if existing and not a.topics and not a.files \
                and not clear_topics and not clear_files:
            topics = jlist(existing["topics"])
            files = jlist(existing["files"])
            kept = bool(topics or files)
        else:
            topics = norm_topics(csv(a.topics)) if a.topics else \
                ([] if clear_topics or not existing
                 else jlist(existing["topics"]))
            files = norm_files(csv(a.files)) if a.files else \
                ([] if clear_files or not existing
                 else jlist(existing["files"]))
            kept = False
        new_is_lead = is_lead({"name": name, "role": a.role})
        was_lead = bool(existing and is_lead(existing))
        promoting = new_is_lead and not was_lead
        subs_change = bool(existing and (
            set(norm_topics(jlist(existing["topics"]))) != set(topics)
            or set(norm_files(jlist(existing["files"])))
            != set(files)))
        if not family:
            family = (existing["family"]
                      if existing and "family" in existing.keys()
                      and existing["family"] else "muse")
        changing = bool(existing and (
            _norm_word(existing["role"] or "") != _norm_word(a.role)
            or existing["status"] != a.status or subs_change
            or (existing["family"] if "family" in existing.keys()
                else "muse") != family))
        other_leads = [r for r in db.execute("SELECT * FROM agents")
                       if norm_agent(r["name"]) != norm_agent(name)
                       and is_lead(r)]
        if promoting and other_leads:
            # 606: crear/promover lider habiendo lider exige ese
            # lider autenticado (su token si tiene hash; en
            # pizarra con tokens el lider sin hash no autentica).
            # Sin --by ya no basta el aviso: era auto-promocion
            # (nuevo role=lider, re-registro a lider con el token
            # propio, o tomar el nombre libre lider/coordinador).
            _require_authenticated_leader(
                db, by, getattr(a, "by_token", None),
                f"crear/promover lider {name}", exclude=name)
        elif promoting and _board_has_tokens(db):
            # Bootstrap solo en pizarra sin agentes/tokens: con
            # tokens y sin lider nadie se auto-promueve; el
            # primer lider se registra antes de acuñar tokens
            # (launch registra al coordinador primero).
            raise SystemExit(
                f"crear/promover lider {name} en pizarra con"
                " tokens y sin lider: bootstrap solo sin"
                " agentes/tokens; registra el primer lider antes"
                " de acuñar tokens o recrea la pizarra")
        _identity_change_gate(db, by, name, promoting, changing)
        # Token por agente: acunar al crear (launch pasa --token-hash
        # o --mint-token); sobre agente legado sin hash exige lider
        # autenticado (607); rotar exige lider autenticado (o el
        # token vigente en auto-rotacion de lider).
        has_hash = bool(existing and "token_hash" in existing.keys()
                        and existing["token_hash"])
        if getattr(a, "rotate_token", False):
            if not existing:
                raise SystemExit("--rotate-token exige agente ya"
                                 " registrado")
            if by and norm_agent(by) != norm_agent(name):
                _require_authenticated_leader(
                    db, by, getattr(a, "by_token", None),
                    f"rotar token de {name}", exclude=name)
            elif has_hash:
                _check_agent_token(db, name,
                                   getattr(a, "agent_token", None))
                if not is_lead(existing):
                    raise SystemExit("auto-rotacion solo lider; el"
                                     " resto rota via --by <lider>")
            elif not by or not _is_leader_name(db, by):
                raise SystemExit("rotar token exige --by <lider>")
            minted = secrets.token_hex(32)
            token_hash = _hash_agent_token(minted)
        elif getattr(a, "mint_token", False) or token_hash:
            if has_hash:
                raise SystemExit(f"{name} ya tiene token: usa"
                                 " --rotate-token --by <lider>")
            if existing and by and norm_agent(by) == norm_agent(name) \
                    and was_lead:
                pass  # migracion: el lider legado acuña su token;
                # a partir de ahi autoriza con credencial (606)
            elif existing:
                # 607: acuñar sobre legado exige lider autenticado
                # (by-token si el lider tiene hash), no solo
                # nombrar al lider en --by.
                _require_authenticated_leader(
                    db, by, getattr(a, "by_token", None),
                    f"acunar token sobre agente legado {name}",
                    exclude=name)
            if getattr(a, "mint_token", False):
                minted = secrets.token_hex(32)
                token_hash = _hash_agent_token(minted)
        elif existing is None and by \
                and norm_agent(by) != norm_agent(name) \
                and _is_leader_name(db, by):
            # 571 camino manual: el coordinador registra a cada
            # agente con --by <lider> autenticado (606/607: con
            # tokens en la pizarra el lider sin hash no autentica)
            # y la pizarra acuna su token, entregado una sola vez
            # en esta salida para pasarlo solo en su prompt/brief.
            # Sin launch ya no nace tokenless en silencio; legado
            # existente no se toca.
            _require_authenticated_leader(
                db, by, getattr(a, "by_token", None),
                f"registrar agente {name}", exclude=name)
            minted = secrets.token_hex(32)
            token_hash = _hash_agent_token(minted)
        elif has_hash:
            # Cambiar rol/estado de un agente con token exige su
            # token o un lider autenticado.
            if by and norm_agent(by) != norm_agent(name) \
                    and _is_leader_name(db, by):
                _check_by_token(db, by, getattr(a, "by_token", None))
            else:
                _check_agent_token(db, name,
                                   getattr(a, "agent_token", None))
        if changing:
            warnings.append(
                f"re-registro de {name}: rol/estado/suscripciones"
                f" cambia ({existing['role']}/{existing['status']}"
                f" topics={jlist(existing['topics'])}"
                f" files={jlist(existing['files'])} ->"
                f" {a.role}/{a.status} topics={topics}"
                f" files={files}) sin credencial de identidad;"
                " si no lo pidio el coordinador, revisalo")
        if promoting and other_leads:
            warnings.append(
                f"{name} pasa a lider habiendo ya otro lider"
                " registrado (autorizado por lider autenticado)")
        db.execute(
            "INSERT INTO agents(name,role,topics,files,status,"
            "heartbeat_at,created_at,token_hash,backfill_from_seq,"
            "family)"
            " VALUES(?,?,?,?,?,?,?,?,"
            "(SELECT COALESCE(MAX(seq),0) FROM events),?)"
            " ON CONFLICT(name) DO UPDATE SET role=excluded.role,"
            " topics=excluded.topics, files=excluded.files,"
            " status=excluded.status,"
            " heartbeat_at=excluded.heartbeat_at,"
            " family=excluded.family,"
            " token_hash=COALESCE(excluded.token_hash,"
            " agents.token_hash)",
            (name, a.role.strip(), json.dumps(topics), json.dumps(files),
             a.status, now(), now(), token_hash, family))
        _set_subscriptions(db, name, topics, files,
                           new_agent=existing is None)
        backfilled = _backfill_deliveries(
            db, only_agent=name,
            historical_unresolved=existing is None) \
            if a.status == "active" else 0
    if existing is None and not token_hash:
        warnings.append(
            "agente nuevo sin token: registralo con --by <lider>"
            " (acuna y entrega una vez) o --mint-token; sin token"
            " la identidad es etiqueta y next-actions lo marca"
            " agente-sin-token")
    result = {"ok": True, "agent": name, "status": a.status,
              "family": family,
              "topics": topics, "files": files, "backfilled": backfilled}
    if minted:
        result["agent_token"] = minted
        result["token_note"] = ("guardalo en el brief 0600 del"
                                " agente; no se vuelve a mostrar")
    if kept:
        warnings.append("re-registro sin --topics/--files:"
                        " suscripciones conservadas")
    if warnings:
        result["warning"] = "; ".join(warnings)
    out(result)


def cmd_agent_status(db, a):
    require_open_run(db, "cambiar estado de agente")
    row = require_agent(db, a.name)
    name = row["name"]
    if a.status not in {"planned", "active", "done"}:
        raise SystemExit("estado de agente invalido: planned | active | done")
    with write_txn(db):
        require_open_run(db, "cambiar estado de agente")
        row = require_agent(db, name)
        name = row["name"]
        _identity_change_gate(
            db, getattr(a, "by", None), name, promoting=False,
            changing=row["status"] != a.status)
        by = getattr(a, "by", None)
        if by and norm_agent(by) != norm_agent(name) \
                and _is_leader_name(db, by):
            _check_by_token(db, by, getattr(a, "by_token", None))
        else:
            _check_agent_token(db, name,
                               getattr(a, "agent_token", None))
        if a.status == "done":
            max_seq = db.execute(
                "SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0]
            db.execute("UPDATE agents SET status=?,heartbeat_at=?,"
                       "backfill_from_seq=? WHERE name=?",
                       (a.status, now(), max_seq, name))
        else:
            db.execute("UPDATE agents SET status=?,heartbeat_at=?"
                       " WHERE name=?", (a.status, now(), name))
        backfilled = _backfill_deliveries(
            db, only_agent=name,
            historical_unresolved=row["status"] == "planned") \
            if a.status == "active" else 0
        running = [r[0] for r in db.execute(
            "SELECT id FROM tasks WHERE owner=? AND status IN"
            " ('running','blocked','review')", (name,))]
    result = {"ok": True, "agent": name, "status": a.status,
              "backfilled": backfilled}
    warnings = []
    if a.status == "done" and running:
        warnings.append(f"agente done con tareas vivas {running}:"
                        " next-actions lo marca")
    if a.status in ("done", "planned") and not getattr(a, "by", None):
        warnings.append(
            "cambio de estado sin --by: identidad local sin"
            " credencial, no verificado")
    if warnings:
        result["warning"] = "; ".join(warnings)
    out(result)


def cmd_heartbeat(db, a):
    """Renueva leases (running/blocked/review) del RUN VIGENTE solo
    con fencing token vigente y antes de caducar, y solo las
    reservas de las tareas renovadas. Sin token NO refresca
    heartbeat_at si hay tareas vivas. Agente planned/done no
    renueva en silencio: reactivacion explicita (agent-status/
    claim). Token que solo casa con leases caducados: ok=false
    con warning, no exito falso."""
    run = require_open_run(db, "heartbeat")
    name = canon_agent(db, a.name)
    _check_agent_token(db, name, getattr(a, "agent_token", None))
    with write_txn(db):
        run_now = require_open_run(db, "heartbeat")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante el heartbeat")
        row = require_agent(db, name)
        name = row["name"]
        if row["status"] != "active":
            raise SystemExit(
                f"heartbeat de {name} {row['status']}: no renueva"
                " leases ni reservas; reactivalo con agent-status"
                " active o claim")
        rid = run_now["run_id"]
        live = db.execute(
            "SELECT * FROM tasks WHERE owner=? AND status IN"
            " ('running','blocked','review')"
            " AND (run_id=? OR (? IS NULL AND run_id IS NULL))",
            (name, rid, rid)).fetchall()
        if a.task:
            task_row = db.execute(
                "SELECT * FROM tasks WHERE id=?", (a.task,)).fetchone()
            if task_row and task_row["run_id"] and \
                    task_row["run_id"] != rid:
                raise SystemExit(
                    f"tarea {a.task} es de otro run: heartbeat no"
                    " renueva leases de runs anteriores")
            live = [t for t in live if t["id"] == a.task]
            if not live:
                raise SystemExit(f"tarea no viva por {name}: {a.task}")
        renewed, expired, reservations = 0, [], 0
        renewed_ids = []
        if a.token:
            matched = [t for t in live if t["lease_token"] == a.token]
            if not matched:
                raise SystemExit(
                    "fencing: token no vigente para ninguna tarea de"
                    f" {name} en el run vigente (lease reclamado por"
                    " otro, token viejo o de otro run)")
            for t in matched:
                if (t["lease_expires_at"] and
                        t["lease_expires_at"] < now()) or \
                        _deadline_intento_vencido(db, t["id"], name):
                    expired.append(t["id"])
                else:
                    cur = db.execute(
                        "UPDATE tasks SET lease_expires_at=? WHERE id=?"
                        " AND lease_token=? AND owner=?"
                        " AND (run_id=? OR (? IS NULL"
                        " AND run_id IS NULL))",
                        (lease_until(), t["id"], a.token, name,
                         rid, rid))
                    if cur.rowcount:
                        renewed += cur.rowcount
                        renewed_ids.append(t["id"])
            if renewed:
                db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?",
                           (now(), name))
                placeholders = ",".join("?" * len(renewed_ids))
                reservations = db.execute(
                    "UPDATE reservations SET expires_at=MAX(expires_at,?)"
                    f" WHERE owner=? AND task_id IN ({placeholders})"
                    " AND expires_at>=?",
                    (_plus_minutes(RESERVATION_TTL_MINUTES), name,
                     *renewed_ids, now())).rowcount
        elif _agent_authenticated(db, name):
            # 784: identidad probada por token de agente: el
            # heartbeat renueva los leases vivos aunque se haya
            # perdido el lease_token (claim lo rota). Caducado
            # sigue sin resucitar.
            for t in live:
                if (t["lease_expires_at"] and
                        t["lease_expires_at"] < now()) or \
                        _deadline_intento_vencido(db, t["id"], name):
                    expired.append(t["id"])
                else:
                    cur = db.execute(
                        "UPDATE tasks SET lease_expires_at=?"
                        " WHERE id=? AND owner=?",
                        (lease_until(), t["id"], name))
                    if cur.rowcount:
                        renewed += cur.rowcount
                        renewed_ids.append(t["id"])
            if renewed:
                db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?",
                           (now(), name))
                placeholders = ",".join("?" * len(renewed_ids))
                reservations = db.execute(
                    "UPDATE reservations SET expires_at=MAX(expires_at,?)"
                    f" WHERE owner=? AND task_id IN ({placeholders})"
                    " AND expires_at>=?",
                    (_plus_minutes(RESERVATION_TTL_MINUTES), name,
                     *renewed_ids, now())).rowcount
        else:
            expired = [t["id"] for t in live
                       if t["lease_expires_at"]
                       and t["lease_expires_at"] < now()]
            if not live:
                db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?",
                           (now(), name))
    # 498: sin token y con tarea viva no se renovo nada: ok=false,
    # no exito falso para scripts que solo miran ok.
    result = {"ok": bool(renewed) or (not a.token and not live),
              "leases_renewed": renewed,
              "reservations_renewed": reservations,
              "expired_tasks": expired, "run_id": run["run_id"]}
    warnings = []
    if not a.token and live and not renewed:
        warnings.append("sin --token de lease ni token de agente"
                        " no se renuevan leases ni heartbeat"
                        " (fencing); usa el token de claim o"
                        " recupera con claim --agent-token")
    if expired and not renewed:
        warnings.append(
            f"lease caducado en {expired}: heartbeat no lo"
            " resucita; reclama la tarea de nuevo (claim/reclaim)")
    if warnings:
        result["warning"] = "; ".join(warnings)
    out(result)


def _dep_cycle(db, task_id, depends):
    graph = {t["id"]: jlist(t["depends_on"])
             for t in db.execute("SELECT id,depends_on FROM tasks")}
    graph[task_id] = depends
    stack, seen = list(depends), set()
    while stack:
        cur = stack.pop()
        if cur == task_id:
            return True
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(graph.get(cur, []))
    return False


def cmd_task(db, a):
    """Crear tarea libre; REDEFINIR una existente exige --by y, si
    tiene dueno o esta done/running, ser dueno con token o lider.
    Cambiar depends/meta de una viva no se hace en silencio."""
    run = require_open_run(db, "crear/redefinir tareas")
    # 681: cotas antes que _visible_text/_clean_text (el titulo de
    # 7,5 MB del test 390 quemaba ~94 s CPU de suite).
    if len(a.title or "") > MAX_TITLE_CHARS or \
            len(a.detail or "") > MAX_TEXT_CHARS or \
            len(a.id or "") > MAX_TITLE_CHARS or \
            len(a.parent or "") > MAX_TITLE_CHARS:
        raise SystemExit(
            f"titulo/detalle de tarea demasiado largo"
            f" (max {MAX_TITLE_CHARS}/{MAX_TEXT_CHARS} caracteres)")
    a.id = _visible_text(a.id)
    if a.parent:
        a.parent = _visible_text(a.parent)
    if not a.id or not _visible_text(a.title):
        raise SystemExit("tarea y titulo con caracteres visibles")
    if not _clean_text(a.title, 2):
        raise SystemExit(
            "titulo de tarea texto real obligatorio (no TODO/x/ok)")
    meta = strip_reserved(parse_meta(a.meta))
    _check_clean(meta, "meta")
    depends = sorted(set(csv(a.depends)))
    if a.id in depends:
        raise SystemExit("tarea no puede depender de si misma")
    files = norm_files(csv(a.files))
    validate_patterns(files, "file")
    if getattr(a, "by", None):
        _by = require_active_agent(db, a.by, "agente")["name"]
        _check_agent_token(db, _by, getattr(a, "agent_token", None))
    # 748+790: titulo/detail/meta/files de la tarea son memoria
    # compartida (snapshot); una sola puerta, meta como dict.
    _check_sin_secretos(
        db, [("id", a.id, False), ("title", a.title),
             ("detail", a.detail or ""),
             ("namespace", getattr(a, "namespace", None) or ""),
             ("parent", a.parent or "", False),
             ("meta", meta)]
        + [("depends", d, False) for d in depends]
        + [("files", f) for f in files], "task")
    with write_txn(db):
        existing = db.execute("SELECT * FROM tasks WHERE id=?",
                              (a.id,)).fetchone()
        if existing and existing["run_id"] and \
                existing["run_id"] != run["run_id"]:
            # ID de un run anterior (pizarra legada sin archivar):
            # se archiva la vieja y el ID queda libre en este run.
            _archive_task_ids(db, existing["run_id"])
            existing = db.execute("SELECT * FROM tasks WHERE id=?",
                                  (a.id,)).fetchone()
        if existing:
            by = getattr(a, "by", None)
            if not by:
                raise SystemExit(
                    f"tarea {a.id} ya existe: redefinirla exige"
                    " --by <agente> (y token si tiene dueno)")
            by_row = require_active_agent(db, by, "agente")
            by = by_row["name"]
            owner = existing["owner"]
            if not owner and not is_lead(by_row):
                # Pending sin dueno: quitar depends/meta desbloquea
                # claim; solo lider redefine (no hay creador
                # registrado fiable en la tarea).
                raise SystemExit(
                    f"redefinir {a.id} sin dueno: solo lider/"
                    "coordinador (depends/meta no las cambia un"
                    " worker cualquiera)")
            if owner and norm_agent(owner) != norm_agent(by) \
                    and not is_lead(by_row):
                raise SystemExit(
                    f"redefinir {a.id}: {by} no es el dueno ({owner})"
                    " ni lider")
            if owner and norm_agent(owner) == norm_agent(by) \
                    and existing["status"] in ("running", "blocked",
                                               "review"):
                token = getattr(a, "lease_token", None)
                if not token or token != existing["lease_token"]:
                    raise SystemExit(
                        "redefinir tarea viva exige --lease-token"
                        " vigente del dueno")
            if existing["status"] == "done" and not is_lead(by_row):
                raise SystemExit(
                    f"tarea {a.id} done: solo lider la redefine")
        for dep in depends:
            dep_row = require_task(db, dep)
            if dep_row["run_id"] and dep_row["run_id"] != run["run_id"]:
                raise SystemExit(f"dependencia {dep} es de otro run")
        if _dep_cycle(db, a.id, depends):
            raise SystemExit(f"ciclo de dependencias con {a.id}: {depends}")
        if a.parent:
            if a.parent == a.id:
                raise SystemExit("tarea no puede ser su propio padre")
            a.parent = require_task_run(db, a.parent, run)["id"]
            cur, seen = a.parent, set()
            while cur:
                if cur == a.id or cur in seen:
                    raise SystemExit("ciclo en cadena de padres")
                seen.add(cur)
                row = db.execute("SELECT parent_id FROM tasks WHERE id=?",
                                 (cur,)).fetchone()
                cur = row["parent_id"] if row else None
        # Historial de zonas declaradas (meta reservada): redefinir
        # meta.zone no borra la zona original de la puerta paridad.
        declared = []
        if existing:
            declared = list(meta_of(existing).get(
                "_zones_declared") or [])
            old_zone = meta_of(existing).get("zone")
            if old_zone and old_zone not in declared:
                declared.append(old_zone)
        if meta.get("zone") and meta["zone"] not in declared:
            declared.append(meta["zone"])
        if declared:
            meta["_zones_declared"] = declared
        db.execute(
            "INSERT INTO tasks(id,title,detail,depends_on,files,"
            "created_at,namespace,parent_id,meta,run_id)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(id) DO UPDATE SET"
            " title=excluded.title, detail=excluded.detail,"
            " depends_on=excluded.depends_on, files=excluded.files,"
            " namespace=excluded.namespace,"
            " parent_id=excluded.parent_id, meta=excluded.meta",
            (a.id, a.title.strip(), a.detail, json.dumps(depends),
             json.dumps(files), now(),
             norm_topic(a.namespace) if a.namespace else None,
             a.parent, json.dumps(meta), run["run_id"]))
        # v4: task_deps es la forma consultable; depends_on JSON
        # queda de espejo compatible. Una sola escritura, misma
        # transaccion: nunca divergen por esta via.
        db.execute("DELETE FROM task_deps WHERE task_id=?",
                   (a.id,))
        db.executemany(
            "INSERT OR IGNORE INTO task_deps(task_id,depends_on)"
            " VALUES(?,?)", [(a.id, d) for d in depends])
    out({"ok": True, "task": a.id, "parent": a.parent, "meta": meta,
         "depends_on": depends})


def deps_done(db, task):
    pending = []
    deps = set(jlist(task["depends_on"]))
    if "task_deps" in _tables(db):
        deps |= {r[0] for r in db.execute(
            "SELECT depends_on FROM task_deps WHERE task_id=?",
            (task["id"],))}
    for dep in sorted(deps):
        row = db.execute("SELECT status FROM tasks WHERE id=?",
                         (dep,)).fetchone()
        if not row or row["status"] != "done":
            pending.append(dep)
    return pending


def estado_derivado(db, task):
    """ready/claimed/dead derivados de los 6 estados actuales
    (v4 sin estados nuevos): pending con deps done = ready,
    pending bloqueada por deps = pending, viva con lease =
    claimed, viva con lease caducado = dead, terminal = su
    estado."""
    status = task["status"]
    if status == "pending":
        return "pending" if deps_done(db, task) else "ready"
    if status in ("running", "blocked", "review"):
        lease = task["lease_expires_at"]
        return "dead" if lease and lease < now() else "claimed"
    return status


def _release_task_reservations(db, owner, task_id):
    if not owner:
        return 0
    return db.execute(
        "DELETE FROM reservations WHERE owner=? AND task_id=?",
        (owner, task_id)).rowcount


def _claim_reserva(db, run, task_id, agent, a, kind="claim"):
    """Intento del claim: consume la reserva pre-despacho de un
    uso si viene token; si no, reserva atomica aqui mismo. Sin
    intento registrado no hay claim que valga (F1)."""
    token = getattr(a, "reserva_token", None)
    if token:
        return _consumir_reserva(db, run, task_id, agent, token)
    if getattr(a, "follow_up", False):
        kind = "follow-up"
    att = _reservar_intento(
        db, run, task_id, agent,
        bytes_arranque=getattr(a, "bytes_arranque", 0) or 0,
        ronda=getattr(a, "ronda", None), kind=kind)
    db.execute("UPDATE task_attempts SET claimed_at=? WHERE id=?",
               (now(), att["id"]))
    return db.execute("SELECT * FROM task_attempts WHERE id=?",
                      (att["id"],)).fetchone()


def cmd_finding_a_tarea(db, a):
    """418: handoff auditar->arreglar con enlace. Crea tarea de
    arreglo desde un finding confirmado, con meta finding_seq/
    fix/check y titulo del finding; el retest sigue con
    meta.retest_of=<seq>."""
    run = require_open_run(db, "finding-a-tarea")
    e = require_event(db, a.seq, "finding-a-tarea")
    if e["type"] != "finding":
        raise SystemExit("finding-a-tarea solo sobre finding")
    meta_e = meta_of(e)
    if e["status"] != "verified" or \
            meta_e.get("verdict") != "confirmed":
        raise SystemExit(
            "finding-a-tarea exige finding confirmado "
            f"(status={e['status']}, verdict="
            f"{meta_e.get('verdict')})")
    import argparse as _ap
    ns = _ap.Namespace(
        id=a.id or f"fix-{a.seq}",
        title=(a.title or f"Arreglar finding {a.seq}: "
               + e["summary"])[:500],
        detail=(f"Finding {a.seq} confirmado. Fix: "
                f"{meta_e.get('fix', '')} Check: "
                f"{meta_e.get('check', '')} Retest con "
                f"meta.retest_of={a.seq}."),
        depends="", files=a.files or "",
        namespace=None, parent=None,
        meta=json.dumps({"finding_seq": a.seq,
                         "fix": meta_e.get("fix", ""),
                         "check": meta_e.get("check", "")}),
        by=a.by, lease_token=None,
        agent_token=getattr(a, "agent_token", None))
    cmd_task(db, ns)


def cmd_runs(db, a):
    """425/578: registro longitudinal. Agrega runs.jsonl bajo un
    directorio (solo lectura, sin tocar pizarras) y resume por
    outcome/modo/coste conocido; lineas rotas se cuentan."""
    import glob as _glob
    root = a.dir or "."
    files = sorted(_glob.glob(os.path.join(root, "**", "runs.jsonl"),
                               recursive=True))
    rows, rotas = [], 0
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        rotas += 1
                        continue
                    if isinstance(r, dict):
                        r["_file"] = f
                        rows.append(r)
                    else:
                        rotas += 1
        except OSError:
            rotas += 1
    def cuenta(key):
        c = {}
        for r in rows:
            k = str(r.get(key))
            c[k] = c.get(k, 0) + 1
        return dict(sorted(c.items()))
    out({"ok": True, "files": len(files), "runs": len(rows),
         "lineas_rotas": rotas, "por_outcome": cuenta("outcome"),
         "por_modo": cuenta("mode"),
         "coste_conocido": sum(1 for r in rows
                                if r.get("cost_known")),
         "coste_desconocido": sum(1 for r in rows
                                   if not r.get("cost_known")),
         "ultimos": rows[-10:]})


def cmd_claim(db, a):
    """Claim solo pending/failed o viva con lease caducado. Done no
    se reabre por claim; blocked/review con lease vivo no se roban.
    Re-claim del dueno con lease vivo exige presentar
    --lease-token: el token nunca se revela a quien solo sabe el
    nombre del dueno (z45 F1). 784 recuperacion de lease perdido:
    el dueno autenticado con su token de agente rota el
    lease_token (el viejo queda invalidado); un lider autenticado
    con --by <lider> --recover-lease rota/transfiere el lease
    vivo de forma explicita. Atomico (Capy3): todo el
    check-and-set corre bajo write_txn/BEGIN IMMEDIATE y el
    UPDATE lleva CAS owner+lease_token+status: entre N
    reclamantes simultaneos gana uno y el resto recibe rechazo
    con el nombre del dueno, sin doble asignacion."""
    run = require_open_run(db, "claim")
    agent = canon_agent(db, a.agent)
    recover = bool(getattr(a, "recover_lease", False))
    if recover:
        # El lider autoriza; no se exige el token del agente
        # destino (puede ser quien perdio sus credenciales).
        _require_authenticated_leader(
            db, getattr(a, "by", None),
            getattr(a, "by_token", None), "claim --recover-lease")
    else:
        _check_agent_token(db, agent,
                           getattr(a, "agent_token", None))
    with write_txn(db):
        run = require_open_run(db, "claim")
        task = require_task(db, a.task)
        if task["run_id"] and task["run_id"] != run["run_id"]:
            raise SystemExit(f"tarea {a.task} es de otro run")
        if run["mode"] == "crear" and meta_of(task).get("phase0") is not True:
            if not _vigente_events(db, "phase0"):
                raise SystemExit(
                    "modo crear: sin evento phase0 no se reclama trabajo"
                    " de implementacion (publica phase0 o marca la"
                    " tarea meta.phase0=true)")
        if _agent_excluded(meta_of(task), agent):
            raise SystemExit(
                f"tarea {a.task}: {agent} es el autor excluido"
                " (review con agente fresco != autor); la reclama"
                " otro agente con claim-next --clase review")
        pending = deps_done(db, task)
        if pending:
            raise SystemExit(f"dependencias sin terminar (done): {pending}")
        owner, status = task["owner"], task["status"]
        lease = task["lease_expires_at"]
        expired = bool(lease and lease < now())
        if status == "done":
            raise SystemExit(
                f"tarea {a.task} done: claim no la reabre (lider puede"
                " redefinirla o crear otra)")
        if status in ("running", "blocked", "review") and not expired:
            if owner and norm_agent(owner) == norm_agent(agent) \
                    and task["lease_token"] \
                    and getattr(a, "lease_token", None) == \
                    task["lease_token"]:
                if getattr(a, "reserva_token", None):
                    raise SystemExit(
                        "claim de renovacion con lease vivo no "
                        "consume reserva-token (seria doble "
                        "intento); guardala para el proximo frente")
                if _deadline_intento_vencido(db, a.task, agent):
                    raise SystemExit(
                        "limites.max_minutos_pared_agente vencido "
                        "para este intento: parada cooperativa, "
                        "el lease no se renueva; ampliar solo con "
                        "approval limites registrada")
                token = task["lease_token"]
                db.execute("UPDATE tasks SET lease_expires_at=?"
                           " WHERE id=? AND lease_token=?",
                           (lease_until(), a.task, token))
                db.execute("UPDATE agents SET status='active',"
                           "heartbeat_at=? WHERE name=?", (now(), agent))
                backfilled = _backfill_deliveries(db, only_agent=agent)
                att = _attempt_vivo(db, a.task, agent)
                out({"ok": True, "task": a.task, "owner": agent,
                     "status": status,
                     "lease_token": token,
                     "lease_expires_at": lease_until(),
                     "intento_id": att["id"] if att else None,
                     "deadline_intento":
                         att["deadline_at"] if att else None,
                     "released_reservations": 0,
                     "backfilled": backfilled})
                return
            # 784: rotacion por dueno autenticado o lider con
            # --recover-lease explicito. Sin ninguna de las dos
            # pruebas, el lease vivo sigue sin robarse ni
            # revelarse por nombre (z45 F1 intacto).
            lider = None
            if recover:
                lider = _require_authenticated_leader(
                    db, getattr(a, "by", None),
                    getattr(a, "by_token", None),
                    "claim --recover-lease")["name"]
            dueno_autenticado = bool(
                owner and norm_agent(owner) == norm_agent(agent)
                and _agent_authenticated(db, agent))
            if lider or dueno_autenticado:
                token = new_token()
                if owner:
                    _attempt_cerrar(db, a.task, owner,
                                    "recuperado")
                att = _claim_reserva(db, run, a.task, agent, a,
                                     kind="recover")
                released = _release_task_reservations(
                    db, owner, a.task) if owner and \
                    norm_agent(owner) != norm_agent(agent) else 0
                cur = db.execute(
                    "UPDATE tasks SET owner=?,assigned_at=?,"
                    "started_at=COALESCE(started_at,?),"
                    "lease_expires_at=?,lease_token=?"
                    " WHERE id=? AND status=? AND owner IS ?"
                    " AND lease_token IS ?",
                    (agent, now(), now(), lease_until(), token, a.task,
                     status, owner, task["lease_token"]))
                if not cur.rowcount:
                    raise SystemExit(
                        f"tarea {a.task} cambio durante el claim")
                db.execute("UPDATE agents SET status='active',"
                           "heartbeat_at=? WHERE name=?",
                           (now(), agent))
                backfilled = _backfill_deliveries(db, only_agent=agent)
                out({"ok": True, "task": a.task, "owner": agent,
                     "status": status, "lease_token": token,
                     "lease_expires_at": lease_until(),
                     "intento_id": att["id"],
                     "deadline_intento": att["deadline_at"],
                     "ronda": att["ronda"],
                     "lease_recovered": True,
                     "recovered_by": lider or agent,
                     "previous_owner": owner,
                     "released_reservations": released,
                     "backfilled": backfilled})
                return
            raise SystemExit(
                f"tarea ya reclamada por {owner} ({status}, lease"
                " vivo); no se roba. Si eres el dueno y perdiste"
                " el lease_token, re-claim con tu token de agente"
                " lo rota; un lider puede recuperar con"
                " claim <tarea> <agente> --by <lider>"
                " --recover-lease")
        token = new_token()
        if owner:
            _attempt_cerrar(db, a.task, owner,
                            "vencido" if expired else "reclamado")
        att = _claim_reserva(db, run, a.task, agent, a)
        intento = {"intento_id": att["id"],
                   "deadline_intento": att["deadline_at"],
                   "ronda": att["ronda"]}
        released = _release_task_reservations(db, owner, a.task) \
            if owner and norm_agent(owner) != norm_agent(agent) else 0
        # 496: claim con lease caducado preserva blocked/review
        # como reclaim; solo pending/failed pasan a running.
        new_status = status if status in ("blocked", "review") \
            else "running"
        cur = db.execute(
            "UPDATE tasks SET owner=?,assigned_at=?,status=?,"
            "started_at=COALESCE(started_at,?),"
            "lease_expires_at=?,lease_token=?,finished_at=NULL"
            " WHERE id=? AND status=? AND owner IS ?"
            " AND lease_token IS ?",
            (agent, now(), new_status, now(), lease_until(), token,
             a.task, status, owner, task["lease_token"]))
        if not cur.rowcount:
            raise SystemExit(f"tarea {a.task} cambio durante el claim")
        db.execute("UPDATE agents SET status='active',heartbeat_at=?"
                   " WHERE name=?", (now(), agent))
        backfilled = _backfill_deliveries(db, only_agent=agent)
    out({"ok": True, "task": a.task, "owner": agent,
         "status": new_status, **intento,
         "lease_token": token, "lease_expires_at": lease_until(),
         "released_reservations": released, "backfilled": backfilled})


def unacked(db, agent, severities=("important", "critical")):
    run = current_run(db)
    rid = run["run_id"] if run else None
    q = ("SELECT d.id, d.event_seq, d.ack_impact, e.severity,"
         " e.summary, e.author, e.type FROM deliveries d"
         " JOIN events e ON e.seq=d.event_seq "
         "WHERE d.recipient=? AND " + PENDING_ACK_SQL +
         " AND e.status<>'rejected'"
         " AND e.severity IN (%s) AND e.run_id IS ? "
         "ORDER BY d.id" % ",".join("?" * len(severities)))
    # run_id IS ? no casa texto en sqlite; usar = con fallback.
    q = q.replace("e.run_id IS ?", "e.run_id = ?" if rid
                  else "e.run_id IS NULL")
    params = (agent, *severities, rid) if rid else (agent, *severities)
    return [dict(r) for r in db.execute(q, params)]


def _measurement_pair(db, task_id):
    """Baseline(s)+after misma metrica/unidad/direccion, after mejor
    que la media baseline mas dispersion, >=3 baselines o excepcion
    declarada (meta.baseline_exception) en una medicion."""
    phases = {}
    for e in _vigente_events(db, "measurement"):
        if task_id is not None and e["task_id"] != task_id:
            continue
        m = meta_of(e)
        if not _finite_number(m.get("value")):
            continue
        phases.setdefault((m.get("metric"), m.get("unit")), {}) \
            .setdefault(m.get("phase"), []).append((e["seq"], m))
    for (metric, unit), ph in phases.items():
        bases = ph.get("baseline", [])
        afters = ph.get("after", [])
        if not bases or not afters:
            continue
        direction = bases[0][1].get("direction")
        if direction not in ("lower", "higher"):
            continue
        if any(m.get("direction") != direction
               for _, m in bases + afters):
            continue
        after = [x for x in afters if x[0] > bases[-1][0]]
        if not after:
            continue
        exception = any(_clean_text(m.get("baseline_exception"), 10)
                        for _, m in bases + after)
        if len(bases) < 3 and not exception:
            continue
        base_mean = sum(m["value"] for _, m in bases) / len(bases)
        dispersion = 0.0
        for _, m in bases + ph.get("aa", []):
            if _finite_number(m.get("dispersion")):
                dispersion = max(dispersion, float(m["dispersion"]))
        value = after[-1][1]["value"]
        if direction == "lower" and not value < base_mean - dispersion:
            continue
        if direction == "higher" and not value > base_mean + dispersion:
            continue
        return {"metric": metric, "unit": unit, "baselines": len(bases),
                "baseline_mean": base_mean, "after": value}
    return None


def done_gates(db, task):
    run = current_run(db)
    mode = run["mode"] if run else None
    if mode == "optimizar" and _measurement_pair(db, task["id"]) is None \
            and _measurement_pair(db, None) is None:
        raise SystemExit(
            "modo optimizar: cerrar exige measurements baseline x3 (o"
            " excepcion) y after mejor, misma metrica/unidad/direccion")
    if mode == "optimizar" and _measurement_pair(db, task["id"]) is None:
        raise SystemExit(
            "modo optimizar: mediciones ligadas a ESTA tarea (no"
            " globales) para cerrar la tarea")
    if mode == "crear" and meta_of(task).get("phase0") is not True:
        if not _vigente_events(db, "phase0"):
            raise SystemExit("modo crear: sin phase0 no se cierra tarea")
    tm = meta_of(task)
    zone = tm.get("zone")
    declared = list(tm.get("_zones_declared") or [])
    if zone and zone not in declared:
        declared.append(zone)
    if mode == "refactorizar" and not declared and \
            not _parity_exempt_reason(task):
        raise SystemExit(
            "modo refactorizar: tarea sin meta.zone no se cierra"
            " (paridad no evadible; o meta.parity_exempt con motivo"
            " real >=10 caracteres)")
    # Toda zona declarada alguna vez exige paridad verde completa,
    # salvo retirada aprobada por lider (zone_change) o exencion
    # aprobada de la tarea para su zona vigente.
    for zone in declared:
        latest = None
        for e in _vigente_events(db, "parity-result", light=True):
            if meta_of(e).get("zone") == zone:
                latest = meta_of(e)
        if latest is not None and latest.get("green") and \
                (latest.get("old_remaining") or 0) == 0:
            continue
        if zone == tm.get("zone") and _parity_exempt_reason(task) \
                and _approval_for(
                    db, f"parity_exempt:{task['id']}",
                    exclude_author=task["owner"],
                    lead_or=set()) is not None:
            continue
        if any(_approval_for(
                db, f"zone_change:{task['id']}:{zone}->{nueva}",
                exclude_author=task["owner"], lead_or=set())
               is not None
               for nueva in (tm.get("zone") or "-", "-")):
            continue
        if latest is None:
            raise SystemExit(
                f"zona {zone}: sin parity-result; no se cierra sin paridad")
        if not latest.get("green"):
            raise SystemExit(f"zona {zone}: paridad en rojo; no se cierra")
        raise SystemExit(
            f"zona {zone}: paridad incompleta, quedan "
            f"{latest['old_remaining']} usos de lo viejo; no se cierra")


def _check_actor(db, task, by, token, action, agent_token=None):
    if not by:
        raise SystemExit(f"{action} exige --by <agente>")
    by_row = require_active_agent(db, by, "agente")
    by = by_row["name"]
    _check_agent_token(db, by, agent_token)
    owner = task["owner"]
    if owner:
        if norm_agent(by) != norm_agent(owner):
            raise SystemExit(
                f"{action}: {by} no es el dueno de {task['id']} ({owner})")
        if task["status"] in ("running", "blocked", "review"):
            if not token or token != task["lease_token"]:
                raise SystemExit(
                    "fencing: --lease-token no vigente (usa el token de"
                    " claim; un lease reclamado invalida el anterior)")
            if task["lease_expires_at"] and \
                    task["lease_expires_at"] < now():
                raise SystemExit(
                    "lease caducado: reclama la tarea de nuevo (claim)"
                    " antes de tocarla; el heartbeat no la resucita")
    return by


def _structured_evidence(db, task, by):
    """Evidencia de done por modo: test-result+sha solo donde hay
    codigo que probar; auditar/investigar/campana/seguridad cierran
    con evidencia textual real o evento ligado, sin forzar sha falso."""
    run = current_run(db)
    mode = run["mode"] if run else None
    if mode in ("auditar", "investigar", "campana", "seguridad"):
        return None
    rows = [e for e in _vigente_events(db, "test-result")
            if e["task_id"] == task["id"]]
    ok = []
    for e in rows:
        m = meta_of(e)
        if m.get("exit_code") != 0 or not SHA_RE.match(str(m.get("sha", ""))):
            continue
        if norm_agent(e["author"]) not in (norm_agent(by),
                                           norm_agent(task["owner"] or "")):
            continue
        if task["started_at"] and e["ts"] < task["started_at"]:
            continue
        ok.append(e)
    if not ok:
        raise SystemExit(
            "done exige evidencia estructurada: publica test-result"
            " ligado a la tarea con meta command, exit_code=0 y sha"
            " (fresco, del dueno) antes de cerrar")
    return ok[-1]


def _evidence_declares_failure(evidence):
    """Fallo declarado en evidencia de done, por clausulas (477):
    la puntuacion separa ('sin fallos no: fallaron dos' declara,
    el 'no' de la clausula siguiente no niega la anterior ni al
    reves). Esqueleto confundeable, guiones como espacio,
    negaciones reales no bloquean ('sin fallos', 'cero fallos',
    'no aparecieron fallos', 'ausencia de fallos', 'ni un fallo',
    'without any failure', 'not a single failure'); doble
    negacion si ('no dejaron de fallar', 'no sin fallos',
    'es falso que no fallaran')."""
    # 705: marca de fallo ❌/✗ es el sustantivo fallo (la
    # negacion 'sin ❌' se limpia como 'sin fallo').
    evidence = re.sub(r"[❌✗✘]", " fallo ",
                      str(evidence or ""))
    t = _skeleton(evidence).replace("_", " ")
    # 705: fraccion parcial de paso ('0/42 tests passed',
    # '41/42 en verde') declara; la completa no. Antes de
    # perder la barra en la limpieza de clausulas.
    for _frac in re.finditer(
            r"\b(\d+)\s*/\s*(\d+)\b[^.;:!?]{0,30}"
            r"\b(?:passed|pasaron|paso|green|verde|ok)\b", t):
        if int(_frac.group(1)) < int(_frac.group(2)):
            return True
    # Contracciones (705/712): hasn't/won't llegan como
    # 'hasn t'/'won t' tras perder el apostrofo; unirlas para
    # que la negacion (hasnt failed) y el fallo (wont compile)
    # se lean como una palabra.
    t = re.sub(r"\b(hasn|haven|hadn|didn|doesn|don|won|can|"
               r"couldn|isn|aren|wasn|weren)(?:'t| t)\b",
               r"\1t", t)
    # Leet/separadores dentro del token no crean palabra nueva
    # (F2: f4llaron, fallar0n, f a l l a r o n, fall-aron); el
    # guion legitimo (error-free) se conserva como separador.
    _vocab = {w for w in FAILURE_EVIDENCE if " " not in w}
    _leet = str.maketrans("01345789", "oleastbg")
    def _tok(m):
        w = m.group(0)
        if "-" in w:
            joined = w.replace("-", "")
            if joined.translate(_leet) in _vocab:
                return joined.translate(_leet)
            return w.replace("-", " ")
        if any(c.isalpha() for c in w) and any(c.isdigit()
                                              for c in w):
            return w.translate(_leet)
        return w
    t = re.sub(r"[0-9a-zñ]+(?:-[0-9a-zñ]+)*", _tok, t)
    t = re.sub(r"\b(?:[a-zñ] )+[a-zñ]\b",
               lambda m: m.group(0).replace(" ", ""), t)
    # Clausulas: puntuacion y conectores adversativos separan.
    t = re.sub(r"[^0-9a-zñ.,;:!?]+", " ", t)
    noun = (r"(?:fallos?|fallas?|failures?|errores|error|errors|"
            r"failing|failed|regresiones|regresion|regressions|"
            r"regression)")
    # 715: historico resuelto no declara ('antes fallaban,
    # ahora pasan todos', 'antes exit code 1, ahora suite
    # verde'): la clausula del antes se retira solo si el texto
    # afirma el exito presente; sin eso el fallo de antes
    # sigue declarando.
    if re.search(r"\b(?:ahora|hoy|now|today)\b[^.;!?]{0,40}"
                 r"\b(?:pasan|pasa|pasaron|paso|verde|green|"
                 r"passed|pass|passing|sin fallos|exit code 0|"
                 r"rc 0)\b"
                 r"|\b(?:suite|ci|build|tests?)\s+(?:verde|green)\b"
                 r"|\bverificado en verde\b", t):
        t = re.sub(r"\b(?:antes|ayer|previously)\b[^.,;!?]*",
                   " ", t)
    # 700: excepcion/parcial cuantificado declara aunque el
    # resto afirme exito: 'todos pasan salvo uno/dos/2',
    # 'sin fallos salvo algunos', 'pasan todos menos dos',
    # 'all but two passed', 'casi todos pasan', 'most tests
    # passed', 'la mayoria paso', 'quedan dos por pasar'. Sin
    # cantidad no ('salvo el omitido por diseno' legitimo) y
    # la excepcion exige contexto de exito/negacion antes (o
    # 'el resto/todos pasan' despues), no un 'pero dos avisos'
    # suelto junto a una suite verde.
    _qty = (r"(?:uno|una|one|dos|tres|cuatro|cinco|seis|siete|"
            r"ocho|nueve|diez|two|three|four|five|six|seven|"
            r"eight|nine|ten|algunos|algunas|pocos|pocas|varios|"
            r"varias|some|few|several|\d+)")
    _exc = re.search(r"\b(?:salvo|excepto|except|but|pero|menos)"
                     r"\s+(?:for\s+)?" + _qty + r"\b", t)
    if _exc:
        _before, _after = t[:_exc.start()], t[_exc.end():]
        if re.search(r"\b(?:sin|no|ningun\w*|none|not|never|"
                     r"without|cero|zero|0)\b[^.;:!?]*\b" + noun +
                     r"\b", _before) or re.search(
                r"\b(?:todos|todas|all|pasan|pasaron|pasa|passed|"
                r"pass|passing|verde|green)\b", _before) or \
                re.search(r"\b(?:todos|todas|all|el resto|"
                          r"the rest)\b[^.;:!?]{0,30}"
                          r"\b(?:pasan|pasaron|passed|pass)\b|"
                          r"\b(?:pasan|pasaron|passed|pass)\b"
                          r"[^.;:!?]{0,30}\b(?:todos|todas|all)\b",
                          _after):
            return True
    if re.search(r"\b(?:salvo|excepto|except|but|menos)\s+"
                 r"(?:un|una|one)\s+" + noun + r"\b", t):
        return True
    if re.search(r"\b(?:casi\s+tod\w+|la\s+mayoria|most|"
                 r"majority)\b[^.;:!?]{0,40}"
                 r"\b(?:pasan|pasaron|paso|pasa|passed|pass|"
                 r"passing|verde|green|bien)\b"
                 r"|\b(?:passed|pass|pasan|pasaron)\s+"
                 r"(?:mostly|mayormente)\b"
                 r"|\b(?:queda|quedan|falta|faltan)\s+" + _qty +
                 r"\s+(?:tests?|pruebas?)?\s*(?:por|sin)\s+"
                 r"(?:pasar|probar|ejecutar|correr)\b"
                 r"|\b" + _qty + r"\s+(?:tests?\s+)?"
                 r"(?:left|remaining)\s+to\s+"
                 r"(?:pass|run|test)\b", t):
        return True
    # Excepcion cuantificada tras negacion (574): 'sin fallos;
    # salvo dos menores' / 'failed: none except two' declara el
    # fallo exceptuado; sin cantidad ('salvo el aviso') no.
    if re.search(r"\b(?:salvo|excepto|except|but|pero)\s+"
                 r"(?:for\s+)?(?:dos|tres|cuatro|cinco|seis|"
                 r"siete|ocho|nueve|diez|two|three|four|five|"
                 r"six|seven|eight|nine|ten|\d+)\b", t) and \
            re.search(r"\b(?:sin|no|ningun\w*|none|not|never|"
                      r"without|cero|zero|0)\b[^.;:!?]*\b" +
                      noun + r"\b|\b" + noun +
                      r"\s*:\s*(?:ninguno|ninguna|none|cero|"
                      r"zero|0)\b", t):
        return True
    # Postpuesta con dos puntos antes de trocear: 'fallos:
    # ninguno' / 'failure count: 0' es negacion, no dos clausulas.
    if re.search(r"\bpassed\s*:\s*(?:0|cero|zero|none)\b", t):
        return True
    t = re.sub(r"\b" + noun + r"(?:\s+(?:count|total|numero))?"
               r"\s*:\s*(?:ninguno|ninguna|ningun|cero|0|none|zero)"
               r"\b(?!\s+no\b)", " ", t)
    t = re.sub(r"\bfailed\s+(?:tests?|pruebas?)"
               r"(?:\s+(?:count|total|numero))?"
               r"\s*:\s*(?:ninguno|ninguna|ningun|cero|0|none|zero)"
               r"\b(?!\s+no\b)", " ", t)
    # 705: 'FAIL: none/0' es negacion; 'FAIL: test_x' declara
    # por vocabulario en su clausula.
    t = re.sub(r"\bfails?\s*:\s*"
               r"(?:ninguno|ninguna|ningun|cero|0|none|zero)"
               r"\b(?!\s+no\b)", " ", t)
    clauses = re.split(
        r"[.,;:!?]+|\b(?:pero|but|salvo|excepto|aunque|however)\b", t)
    verb = (r"(?:fallaron|fallo|fallan|fallamos|fallaba|fallaban|"
            r"fallaran|fallara|fallase|fallando|"
            r"fallar|falla|failed|failing|fail|falharam|fallat|"
            r"exploto|explotaron|explota|explotando)")
    for clause in clauses:
        c = " " + re.sub(r"\s+", " ", clause).strip() + " "
        if not c.strip():
            continue
        # Correccion/doble negacion dentro de la clausula: la
        # negacion inicial queda anulada por el 'no' corrector o
        # por la segunda negacion.
        if re.search(r"\b(?:sin|cero|0|ningun\w*|no hay|no hubo)"
                     r"\s+" + noun + r"\s+no\b", c) or \
                re.search(r"\b" + noun +
                          r"\s+(?:0|cero)\s+no\b", c) or \
                re.search(r"\b(?:no|nunca|jamas|tampoco|sin|never|"
                          r"not)\s+(?:dejaron|dejan|deja|dejar|dejo)"
                          r"\s+de\s+(?:fallar|fallando|failing)\b",
                          c) or \
                re.search(r"\b(?:no|jamas|nunca|tampoco|never|not)"
                          r"\s+sin\s+" + noun + r"\b", c) or \
                re.search(r"\bnever\s+not\s+" + verb + r"\b", c) or \
                re.search(r"\b(?:es falso|no es cierto|no es verdad|"
                          r"not true|false that)\b[^.]*"
                          r"\b(?:no|not|never|sin)\b[^.]*\b" +
                          verb + r"\b", c):
            return True
        if re.search(r"\b(?:no es que|dificil decir que|"
                     r"no se puede decir que|hard to say)"
                     r"\b[^.]*\b(?:no|not|never)\b[^.]*\b" +
                     verb + r"\b", c):
            return True
        # Vocabulario con sujeto: no pasaron/paso + tests/suite,
        # cantidad (574: no pasaron dos pruebas), negacion de
        # pasar EN/ES y suite caida (F2).
        if re.search(r"\bno\s+(?:han\s+|ha\s+)?"
                     r"(?:pasaron|paso|pasado|superaron|supero|"
                     r"superado)\s+(?:los|las|la|el|dos|tres|"
                     r"cuatro|cinco|\d+)?\s*"
                     r"(?:tests?|pruebas?|suite)?\b", c) and \
                re.search(r"\bno\s+(?:han\s+|ha\s+)?"
                          r"(?:pasaron|paso|pasado|superaron|"
                          r"supero|superado)\b\s*(?:los|las|la|"
                          r"el|dos|tres|cuatro|cinco|\d+)?\s*"
                          r"(?:tests?|pruebas?|suite)\b", c) or \
                re.search(r"\bno\s+pasaron\s*$", c.strip()) or \
                re.search(r"\b(?:did|does|do)\s+not\s+pass\b|"
                          r"\bdidn\s+t\s+pass\b|"
                          r"\b(?:didnt|doesnt|dont)\s+pass\b|"
                          r"\bnot\s+passing\b|"
                          r"\bno\s+tests?\s+passed\b|"
                          r"\bnone\s+passed\b|"
                          r"\b(?:0|cero|zero)\s+passed\b|"
                          r"\bpassed\s*:\s*(?:0|cero|zero|none)\b|"
                          r"\bpassed\s+(?:0|cero|zero)\b", c) or \
                re.search(r"\bse\s+(?:cayo|cayeron)\s+"
                          r"(?:la|el|los|las)?\s*"
                          r"(?:suite|tests?|pruebas?|ci|build)\b", c):
            return True
        neg = (r"(?:sin|ningun|ninguna|ninguno|cero|0|no hay|"
               r"no hubo|no se detectaron|no se encontraron|"
               r"no se observo|no se observaron|no se registro|"
               r"no se registraron|no aparecieron|no surgieron|"
               r"no ocurrieron|nunca hubo|jamas hubo|libre de|"
               r"ausencia de|exento de|exenta de|exentos de|"
               r"exentas de|no hemos visto|no hemos encontrado|"
               r"no vimos|jamas se vio|nunca se vio|no se vio|"
               r"nunca aparecio|jamas aparecio|no aparecio|"
               r"tampoco hay|tampoco hubo|no se detecto|"
               r"sense|no|zero|without|never|not|none|"
               r"free of)")
        c = re.sub(r"\b" + neg + r"\s+(?:any\s+)?"
                   r"(?:ningun\w*\s+)?(?:tipo de\s+)?"
                   r"(?:un\s+|una\s+|a\s+|an\s+|one\s+|uno\s+)?"
                   r"(?:solo\s+|sola\s+|single\s+)?" + noun +
                   r"(?:\s+alguno|\s+alguna)?\b", " ", c)
        c = re.sub(r"\b(?:ni|or|nor)\s+(?:un\s+|una\s+)?"
                   r"(?:solo\s+|sola\s+)?" + noun + r"\b", " ", c)
        c = re.sub(r"\b" + noun + r"\s+(?:ausentes?|inexistentes?)"
                   r"\b", " ", c)
        # 'no tests failed' / 'ninguna prueba fallo' / 'none failed'
        c = re.sub(r"\b(?:no|not|never|nunca|jamas|ningun\w*|none)"
                   r"\s+(?:tests?|pruebas?|suite)\s+" + verb + r"\b",
                   " ", c)
        c = re.sub(r"\b(?:did|does|do)\s+not\s+(?:fail|failed)\b",
                   " ", c)
        c = re.sub(r"\b(?:no|nunca|jamas|tampoco|never|not|none)"
                   r"\s+(?:a\s+|un\s+|una\s+)?" + verb + r"\b",
                   " ", c)
        c = re.sub(r"\b" + noun + r"\s+free\b", " ", c)
        # Negacion postpuesta: 'fallos: ninguno', 'error count 0'
        # (la puntuacion ya separo; dentro de la clausula manda
        # el orden sustantivo -> cero).
        c = re.sub(r"\b" + noun +
                   r"\s+(?:(?:count|total|numero)\s+)?"
                   r"(?:(?:is|es)\s+)?"
                   r"(?:ninguno|ninguna|ningun|cero|0|none|zero)\b",
                   " ", c)
        c = re.sub(r"\b(?:0|cero|zero)\s+" + noun + r"\b", " ", c)
        # Cero legitimo con verbo (574): 'fallaron cero pruebas',
        # 'cero fallaron', 'zero/0 tests failed', 'failed tests:
        # none', 'not one test failed'.
        c = re.sub(r"\b" + verb +
                   r"\s+(?:cero|0|zero|ninguno|ninguna|none)\b",
                   " ", c)
        c = re.sub(r"\b(?:cero|0|zero)\s+"
                   r"(?:tests?|pruebas?\s+)?" + verb + r"\b",
                   " ", c)
        c = re.sub(r"\b(?:cero|0|zero)\s+(?:tests?|pruebas?)\s+"
                   + verb + r"\b", " ", c)
        c = re.sub(r"\bfailed\s+(?:tests?|pruebas?)\s*"
                   r"(?:count\s+|total\s+)?"
                   r"(?:ninguno|ninguna|cero|0|none|zero)\b",
                   " ", c)
        c = re.sub(r"\b(?:not|no|never|nunca|jamas)\s+one\s+"
                   r"(?:tests?|pruebas?)?\s*" + verb + r"\b",
                   " ", c)
        # Rojo negado y skipped cero no declaran (F2/F6).
        c = re.sub(r"\b(?:no|not|never|nunca|jamas|sin)\s+"
                   r"(?:esta\s+|estan\s+|is\s+|are\s+)?"
                   r"(?:en\s+)?(?:rojo|roja|red)\b", " ", c)
        c = re.sub(r"\b(?:0|cero|zero|no|ningun\w*)\s+"
                   r"(?:tests?\s+)?skipped\b", " ", c)
        c = re.sub(r"\bskipped\s*(?:count\s+|total\s+)?"
                   r"(?:ninguno|ninguna|cero|0|none|zero)\b",
                   " ", c)
        # 715: fallo ya corregido no declara ('fallos
        # corregidos y suite verde', 'se corrigieron los
        # fallos', 'error corregido y verificado en verde',
        # 'build no esta roto'). 'fallos no corregidos' no se
        # limpia: el 'no' entre sustantivo y participio rompe
        # el patron a proposito.
        _resuelto = (r"(?:corregid\w+|resuelt\w+|arreglad\w+|"
                     r"solucionad\w+|fixed|resolved)")
        c = re.sub(r"\b" + noun + r"\s+" + _resuelto + r"\b",
                   " ", c)
        c = re.sub(r"\b(?:se\s+)?(?:corrig\w+|resolv\w+|"
                   r"arregl\w+|solucion\w+|fixed|resolved)\s+"
                   r"(?:los|las|el|la|the)?\s*" + noun + r"\b",
                   " ", c)
        c = re.sub(r"\b(?:no|not|never|nunca|sin)\s+"
                   r"(?:esta\s+|estan\s+|is\s+|are\s+)?"
                   r"(?:roto|rota|broken)\b", " ", c)
        # 701: vocabulario nuevo negado/resuelto tampoco
        # ('sin timeouts', 'flaky resuelto', 'timeout
        # corregido', 'ya no es flaky').
        _nuevo = (r"(?:timeouts?|flaky|intermitentes?|"
                  r"intermittent|segfaults?|crash\w*|"
                  r"colgad\w+)")
        c = re.sub(r"\b(?:sin|no|not|never|nunca|ningun\w*|"
                   r"cero|zero|0)\s+(?:es\s+|is\s+)?" + _nuevo +
                   r"\b", " ", c)
        c = re.sub(r"\b" + _nuevo + r"\s+" + _resuelto + r"\b",
                   " ", c)
        c = re.sub(r"\b" + _resuelto + r"\s+(?:el|la|los|las|"
                   r"the)?\s*" + _nuevo + r"\b", " ", c)
        # 712: contraccion negada no declara ('hasn't/haven't/
        # hadn't failed', 'has not failed'); 'wont compile' si
        # (el verbo limpiado es solo fallar). 'hasnt stopped
        # failing' sigue declarando por failing suelto.
        c = re.sub(r"\b(?:hasnt|havent|hadnt|didnt|doesnt|"
                   r"dont|isnt|arent|wasnt|werent|wont)\s+"
                   r"(?:ever\s+|yet\s+|been\s+|really\s+)?"
                   r"(?:failed|failing|fail)\b", " ", c)
        c = re.sub(r"\b(?:has|have|had)\s+not\s+"
                   r"(?:ever\s+|yet\s+|been\s+)?"
                   r"(?:failed|failing|fail)\b", " ", c)
        # 705: 'fail' idiomatico/tecnico no es el fallo
        # ('without fail', 'fail safe', 'fail over', 'no fail').
        c = re.sub(r"\b(?:without|no|sin|never|not)\s+fails?\b"
                   r"|\bfail\s+(?:safe|over)\b", " ", c)
        # 705: rojo resuelto/negado no declara ('rojo
        # corregido y suite verde', 'no quedan rojos'); el
        # rojo vigente de abajo si.
        c = re.sub(r"\b(?:roj[oa]s?|red)\s+"
                   r"(?:(?:build|ci|suite|tests?)\s+)?"
                   + _resuelto + r"\b", " ", c)
        c = re.sub(r"\b" + _resuelto + r"\s+(?:el|la|los|las|"
                   r"the)?\s*(?:roj[oa]s?|red)\b", " ", c)
        c = re.sub(r"\b(?:no|sin|ningun\w*|cero|zero|0)\s+"
                   r"(?:quedan|queda|hay|siguen)?\s*"
                   r"(?:en\s+)?roj[oa]s?\b", " ", c)
        c = re.sub(r"\b(?:no|nunca|jamas|never)\s+se\s+"
                   r"(?:cayo|cayeron)\s+"
                   r"(?:todo|toda|todos|todas)\b", " ", c)
        # 701: codigo de salida no cero y rojo con sujeto en
        # cualquier orden ('exit code 1', 'salio con codigo 1',
        # 'rc=1', 'rojo el CI todavia'). Exit 0 no declara.
        if re.search(r"\b(?:exit\s+code|codigo\s+de\s+salida|"
                     r"salio\s+con\s+codigo|return\s+code|rc|"
                     r"exit)\s*[:=]?\s*[1-9]\d*\b", c) or \
                re.search(r"\broj[oa]s?\b[^.;:!?]{0,25}"
                          r"\b(?:ci|suite|tests?|build)\b", c):
            return True
        # 705: cero paso/verde, rojo vigente sin sujeto y
        # caida total ('0 checks passed', '42 tests, 0 green'
        # llega por clausulas, 'ningun check paso', 'quedan 3
        # rojos', 'rojo todavia', 'se cayo todo').
        if re.search(
                r"\b(?:0|cero|zero|ningun\w*)\s+"
                r"(?:checks?|tests?|pruebas?)\s+"
                r"(?:passed|pasaron|paso|en\s+verde|green|"
                r"verde)\b"
                r"|\b(?:0|cero|zero)\s+(?:en\s+)?"
                r"(?:green|verde)\b"
                r"|\bningun\w*\s+(?:checks?|tests?|pruebas?)\s+"
                r"(?:paso|pasaron|passed)\b"
                r"|\bno\s+(?:esta|estan|es|son)\s+(?:en\s+)?"
                r"(?:verde|green)\b"
                r"|\b(?:quedan|queda|hay|siguen|still)\b"
                r"[^.;:!?]{0,25}\broj[oa]s?\b"
                r"|\broj[oa]s?\s+(?:todavia|aun)\b"
                r"|\b(?:todavia|aun|still)\s+(?:en\s+)?"
                r"roj[oa]s?\b"
                r"|\bse\s+(?:cayo|cayeron)\s+"
                r"(?:todo|toda|todos|todas|everything|all)\b"
                r"|\b(?:todo|toda|everything)\s+se\s+"
                r"(?:cayo|cayeron|rompio)\b", c):
            return True
        if any(re.search(r"\b" + re.escape(w) + r"\b", c)
               for w in FAILURE_EVIDENCE):
            return True
    return False


def cmd_task_status(db, a):
    """Maquina de estados + todo dentro de write_txn con UPDATE
    condicionado a owner+token+status (sin TOCTOU zombie)."""
    _check_sin_secretos(
        db, [("evidence", getattr(a, "evidence", "")),
             ("result", getattr(a, "result", "")),
             ("cost-unknown-reason",
              getattr(a, "cost_unknown_reason", ""))],
        "task-status")
    run = require_open_run(db, "task-status")
    if a.status not in TASK_STATUSES:
        raise SystemExit(f"estado invalido: {a.status}")
    # 748: evidence/result/coste-desconocido ya escaneados arriba.
    with write_txn(db):
        run_now = require_open_run(db, "task-status")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante task-status")
        task = require_task(db, a.task)
        if task["run_id"] and task["run_id"] != run["run_id"]:
            raise SystemExit(f"tarea {a.task} es de otro run")
        by = _check_actor(db, task, a.by, a.lease_token, "task-status",
                          getattr(a, "agent_token", None))
        current = task["status"]
        if a.status == current and a.status != "running":
            raise SystemExit(f"tarea ya esta en {current}")
        allowed = TASK_TRANSITIONS.get(current, set())
        if a.status == "running" and current in ("blocked", "review"):
            allowed = allowed | {"running"}
        if a.status not in allowed:
            raise SystemExit(
                f"transicion invalida {current} -> {a.status}"
                f" (validas desde {current}: {sorted(allowed)};"
                " pending solo via claim/reclaim, done no se reabre)")
        if a.status in ("done", "review", "blocked", "failed") \
                and not task["owner"]:
            raise SystemExit(
                f"{a.status} exige tarea reclamada (claim primero)")
        owner = task["owner"] or by
        token_guard = task["lease_token"]
        if a.status == "done":
            evidence = (a.evidence or "").strip()
            if not _clean_text(evidence, 2):
                raise SystemExit("no se puede cerrar sin evidencia"
                                 " (texto real, no 'ok' ni 'TODO')")
            if _evidence_declares_failure(evidence):
                raise SystemExit(
                    f"evidencia declara fallo ({evidence!r}); no se"
                    " cierra done")
            ev_event = _structured_evidence(db, task, by)
            pending = unacked(db, owner)
            if pending:
                raise SystemExit(
                    "avisos importantes/criticos sin confirmar por %s: %s"
                    % (owner, [p["event_seq"] for p in pending]))
            done_gates(db, task)
            cost_reason = (getattr(a, "cost_unknown_reason", "")
                           or "").strip()
            _has_usage_pre = bool(db.execute(
                "SELECT 1 FROM usage WHERE task_id=? AND run_id=?"
                " AND (input_tokens+output_tokens>0 OR cost_usd>0)"
                " LIMIT 1", (a.task, run["run_id"])).fetchone())
            cost_auto = False
            if not cost_reason and not _has_usage_pre:
                # 570: sin fuente de usage, done sin coste ni
                # motivo no queda silencioso: se registra el
                # desconocido explicito y distinguible de uno
                # declarado por el agente.
                cost_reason = ("runtime no entrega usage "
                               "(sin declarar al cerrar)")
                cost_auto = True
            if cost_reason and not _clean_text(cost_reason, 2):
                raise SystemExit("--cost-unknown-reason debe ser"
                                 " texto real, no placeholder")
            cur = db.execute(
                "UPDATE tasks SET status='done',evidence=?,result=?,"
                "finished_at=?,lease_expires_at=NULL,"
                "cost_unknown_reason=? WHERE id=?"
                " AND owner=? AND lease_token IS ? AND status=?",
                (evidence, a.result, now(), cost_reason or None,
                 a.task, owner, token_guard, current))
            if not cur.rowcount:
                raise SystemExit("la tarea cambio durante el cierre"
                                 " (fencing); reintenta con token vigente")
            released = _release_task_reservations(db, owner, a.task)
            _attempt_cerrar(db, a.task, owner, "done")
            # Auto-done forzado al cerrar: sin tareas VIVAS
            # (running/blocked/review; antes solo running y un
            # blocked ajeno no frenaba el done) el agente pasa a
            # done solo, sin paso manual que nadie hacia (z02).
            live = db.execute(
                "SELECT COUNT(*) c FROM tasks WHERE owner=?"
                " AND status IN ('running','blocked','review')",
                (owner,)).fetchone()["c"]
            agent_status = "active"
            if not live:
                db.execute("UPDATE agents SET status='done',"
                           "backfill_from_seq=(SELECT COALESCE(MAX(seq),0)"
                           " FROM events) WHERE name=?", (owner,))
                agent_status = "done"
            has_usage = bool(db.execute(
                "SELECT 1 FROM usage WHERE task_id=? AND run_id=?"
                " AND (input_tokens+output_tokens>0 OR cost_usd>0)"
                " LIMIT 1", (a.task, run["run_id"])).fetchone())
            review_auto = _auto_review_task(db, task, owner, run)
            out({"ok": True, "task": a.task, "status": "done", "by": by,
                 "review_task": review_auto,
                 "agent_status": agent_status,
                 "cost_registered": has_usage,
                 "cost_unknown_reason": cost_reason or None,
                 **({"cost_warning": "done sin coste declarado: "
                     "motivo desconocido registrado automatico; el "
                     "coordinador puede ingerirlo despues con "
                     "ingest-usage; no inventes tokens",
                     "cost_unknown_auto": True}
                    if cost_auto else {}),
                 "evidence_event": ev_event["seq"] if ev_event else None,
                 "released_reservations": released})
            return
        if a.status == "running":
            if _deadline_intento_vencido(db, a.task, owner):
                raise SystemExit(
                    "limites.max_minutos_pared_agente vencido "
                    "para este intento: parada cooperativa; "
                    "ampliar con approval limites registrada o "
                    "claim nuevo si el tope de intentos lo permite")
            reopen = 1 if current == "review" else 0
            token = new_token()
            cur = db.execute(
                "UPDATE tasks SET status='running',"
                "reopens=reopens+?,started_at=COALESCE(started_at,?),"
                "lease_expires_at=?,"
                "lease_token=?,finished_at=NULL WHERE id=? AND owner=?"
                " AND lease_token IS ? AND status=?",
                (reopen, now(), lease_until(), token, a.task, owner,
                 token_guard, current))
            if not cur.rowcount:
                raise SystemExit("la tarea cambio durante la reapertura")
            out({"ok": True, "task": a.task, "status": "running",
                 "by": by, "lease_token": token})
            return
        if a.status == "review" and len((a.evidence or "").strip()) < 2:
            raise SystemExit("review exige --evidence (que se revisa)")
        if a.status == "pending":  # solo desde failed
            cur = db.execute(
                "UPDATE tasks SET status='pending',owner=NULL,"
                "assigned_at=NULL,"
                "lease_token=NULL,lease_expires_at=NULL,finished_at=NULL,"
                "evidence='',result='',reopens=reopens+1 WHERE id=?"
                " AND status='failed'", (a.task,))
        else:
            cur = db.execute(
                "UPDATE tasks SET status=?,"
                "evidence=CASE WHEN ?<>'' THEN ? ELSE evidence END,"
                "result=CASE WHEN ?<>'' THEN ? ELSE result END,"
                "finished_at=CASE WHEN ?='failed' THEN ?"
                " ELSE finished_at END"
                " WHERE id=? AND status=?",
                (a.status, a.evidence, a.evidence, a.result, a.result,
                 a.status, now(), a.task, current))
        if not cur.rowcount:
            raise SystemExit("la tarea cambio durante task-status")
        result = {"ok": True, "task": a.task, "status": a.status,
                  "by": by}
        if a.status == "failed" and task["owner"]:
            # Cerrar en failed tambien libera la reserva de la
            # tarea y, sin tareas vivas, marca al agente done
            # (claim lo reactiva si reintenta).
            result["released_reservations"] = \
                _release_task_reservations(db, task["owner"], a.task)
            _attempt_cerrar(db, a.task, task["owner"], "failed")
            live = db.execute(
                "SELECT COUNT(*) c FROM tasks WHERE owner=?"
                " AND status IN ('running','blocked','review')",
                (task["owner"],)).fetchone()["c"]
            if not live:
                db.execute(
                    "UPDATE agents SET status='done',"
                    "backfill_from_seq=(SELECT COALESCE(MAX(seq),0)"
                    " FROM events) WHERE name=?", (task["owner"],))
                result["agent_status"] = "done"
    out(result)


def cmd_limites(db, a):
    run = require_run(db)
    out({"ok": True, "run_id": run["run_id"],
         "limites": _limites_dict(db, run),
         "nota": "topes contables; USD/tokens no son tope duro "
                 "sin medidor (coste desconocido se declara, "
                 "no se inventa)"})


def cmd_reserva_intento(db, a):
    """Reserva pre-despacho de un agente-intento con token de
    un uso para claim --reserva-token. La firma el lider
    (--by) o el propio agente con su token."""
    run = require_open_run(db, "reserva-intento")
    agent = canon_agent(db, a.agent)
    if getattr(a, "by", None):
        _require_authenticated_leader(
            db, a.by, getattr(a, "by_token", None),
            "reserva-intento")
    else:
        _check_agent_token(db, agent,
                           getattr(a, "agent_token", None))
    with write_txn(db):
        run = require_open_run(db, "reserva-intento")
        if a.task:
            task = require_task(db, a.task)
            if task["run_id"] and task["run_id"] != run["run_id"]:
                raise SystemExit(f"tarea {a.task} es de otro run")
        token = secrets.token_hex(24)
        att = _reservar_intento(
            db, run, a.task, agent,
            bytes_arranque=a.bytes_arranque or 0,
            ronda=a.ronda,
            kind="follow-up" if a.follow_up else "reserva",
            token_hash=hashlib.sha256(
                token.encode()).hexdigest())
    out({"ok": True, "intento_id": att["id"], "agent": agent,
         "task": a.task, "ronda": att["ronda"],
         "bytes_arranque": att["bytes_arranque"],
         "deadline_intento": att["deadline_at"],
         "reserva_token": token,
         "uso": "claim <tarea> <agente> --reserva-token <token> "
                "(un uso; ya conto contra los topes)"})


def cmd_limites_ampliar(db, a):
    """Ampliar un tope SOLO con approval registrada
    limites:<campo>:<valor> de lider, vigente y con huella de
    los limites actuales (tras ampliar, esa approval ya no
    casa: no se reutiliza). Tambien activa limites legados
    inactivos."""
    run = require_open_run(db, "limites-ampliar")
    lider = _require_authenticated_leader(
        db, a.by, getattr(a, "by_token", None),
        "limites-ampliar")["name"]
    campo, valor = a.campo, a.valor
    if campo not in LIMITES_CAMPOS:
        raise SystemExit(
            f"campo invalido {campo!r} (validos: "
            f"{list(LIMITES_CAMPOS)})")
    if isinstance(valor, bool) or not isinstance(valor, int) \
            or valor <= 0:
        raise SystemExit("valor entero positivo obligatorio")
    with write_txn(db):
        run = require_open_run(db, "limites-ampliar")
        fila = _limites_row(db)
        if fila is None or fila["run_id"] != run["run_id"]:
            raise SystemExit("sin limites registrados en este run")
        antes = fila[campo]
        if valor <= antes:
            raise SystemExit(
                f"ampliar exige valor mayor que el actual "
                f"({campo}={antes}); bajar topes no es esta via")
        scope = f"limites:{campo}:{valor}"
        approval = _approval_for(db, scope)
        if approval is None:
            raise SystemExit(
                f"sin approval registrada vigente {scope} de "
                "lider con huella de los limites actuales; "
                "publica approval con ese scope (meta.hash y "
                "meta.expires) y reintenta")
        try:
            ampliaciones = json.loads(fila["ampliaciones"] or "[]")
            if not isinstance(ampliaciones, list):
                ampliaciones = []
        except ValueError:
            ampliaciones = []
        ampliaciones.append({
            "campo": campo, "antes": antes, "despues": valor,
            "approval_seq": approval["seq"], "by": lider,
            "at": now(),
            "activado": not bool(fila["activo"])})
        db.execute(
            f"UPDATE run_limites SET {campo}=?,activo=1,"
            "origen='ampliado',ampliaciones=?,updated_at=?"
            " WHERE id=1",
            (valor, json.dumps(ampliaciones), now()))
        resultado = _limites_dict(db, run)
    out({"ok": True, "campo": campo, "antes": antes,
         "despues": valor, "approval_seq": approval["seq"],
         "limites": resultado})


def cmd_artifact(db, a):
    """Registra artefacto hash+ruta (v4). Sin --sha256 se
    calcula del fichero si existe; con --sha256 se valida
    forma hex64 y no se inventa el contenido."""
    run = require_open_run(db, "artifact")
    agent = canon_agent(db, a.agent) if a.agent else None
    if agent:
        _check_agent_token(db, agent,
                           getattr(a, "agent_token", None))
    if not a.path or len(a.path) > 4096 or \
            any(ord(c) < 32 for c in a.path):
        raise SystemExit("artifact --path ruta de una linea")
    _check_sin_secretos(db, [("path", a.path, False),
                             ("kind", a.kind or "", False)],
                        "artifact")
    sha = (a.sha256 or "").strip().lower()
    size = a.bytes
    if sha:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise SystemExit("--sha256 debe ser hex de 64")
    else:
        try:
            h = hashlib.sha256()
            size = 0
            with open(os.path.expanduser(a.path), "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
                    size += len(chunk)
            sha = h.hexdigest()
        except OSError as e:
            raise SystemExit(
                f"artifact sin --sha256 y fichero ilegible "
                f"{a.path}: {e}")
    if size is not None and (isinstance(size, bool)
                             or not isinstance(size, int)
                             or size < 0):
        raise SystemExit("--bytes entero >=0")
    with write_txn(db):
        run = require_open_run(db, "artifact")
        if a.task:
            task = require_task(db, a.task)
            if task["run_id"] and task["run_id"] != run["run_id"]:
                raise SystemExit(f"tarea {a.task} es de otro run")
        cur = db.execute(
            "INSERT INTO artifacts(run_id,task_id,agent,path,"
            "sha256,bytes,kind,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (run["run_id"], a.task, agent, a.path, sha, size,
             a.kind or "", now()))
        art_id = cur.lastrowid
    out({"ok": True, "artifact_id": art_id, "task": a.task,
         "agent": agent, "path": a.path, "sha256": sha,
         "bytes": size, "kind": a.kind or ""})


def cmd_ready(db, a):
    """Tareas ready derivadas (pending con deps done) usando
    task_deps; sin estados nuevos."""
    run = require_run(db)
    rows = db.execute(
        "SELECT t.* FROM tasks t WHERE t.run_id=? "
        "AND t.status='pending' AND NOT EXISTS ("
        " SELECT 1 FROM task_deps d JOIN tasks dep"
        "  ON dep.id=d.depends_on"
        " WHERE d.task_id=t.id AND dep.status<>'done')"
        " ORDER BY t.created_at,t.id", (run["run_id"],)).fetchall()
    # Espejo JSON legado: una dep solo en depends_on tambien
    # bloquea (deps_done une ambas fuentes).
    ready = [{"task": t["id"], "title": t["title"],
              "estado_derivado": "ready"}
             for t in rows if not deps_done(db, t)]
    out({"ok": True, "run_id": run["run_id"], "ready": ready,
         "count": len(ready)})


def cmd_publish(db, a):
    out(publish(db, a.author, a.type, a.summary, a.severity, a.confidence,
                a.detail, a.evidence, csv(a.topics), csv(a.files), a.task,
                csv(a.to), a.supersedes, namespace=a.namespace,
                expect_version=a.expect_version, reply_to=a.reply_to,
                agent_token=getattr(a, "agent_token", None),
                meta=parse_meta(a.meta)))


def apply_verdict(db, seq, by, status, final_severity, reason,
                  evidence="", agent_token=None):
    """Verdict solo finding/claim; reject solo tipos retirables.
    Autor != verificador con identidad normalizada. Re-verdict
    terminal (mismo estado incluido si cambia severidad o pisa
    rejected_by) exige evidencia nueva."""
    _check_sin_secretos(
        db, [("reason", reason), ("evidence", evidence)],
        "verdict")
    run = require_open_run(db, "verdict/reject")
    if status not in VERDICT_STATUSES:
        raise SystemExit(f"veredicto invalido: {status} "
                         f"(validos: {sorted(VERDICT_STATUSES)})")
    if final_severity and _norm_word(final_severity) not in FINAL_SEVERITIES:
        raise SystemExit(f"severidad final invalida: {final_severity} "
                         f"(validas: {sorted(FINAL_SEVERITIES)})")
    _valid_seq(seq, "seq")
    if not _clean_text(reason, 2):
        raise SystemExit(
            "verdict exige --reason real (no placeholder)")
    by_row = require_active_agent(db, by, "verificador")
    by = by_row["name"]
    _check_agent_token(db, by, agent_token)
    # 748: reason/evidence del verdict ya escaneados arriba.
    with write_txn(db):
        # TOCTOU: identidad/run se revalidan dentro del lock; la
        # fila leida antes puede haber sido degradada/desactivada
        # por un re-registro concurrente (is_lead manda abajo).
        run_now = require_open_run(db, "verdict/reject")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante el verdict")
        by_row = require_active_agent(db, by, "verificador")
        by = by_row["name"]
        e = require_event(db, seq)
        if e["run_id"] and e["run_id"] != run["run_id"]:
            raise SystemExit("verdict sobre evento de otro run")
        is_reject = status == "rejected" and not final_severity
        if is_reject:
            if e["type"] not in REJECT_TYPES:
                raise SystemExit(
                    f"reject no aplica a {e['type']}: se corrige con"
                    " supersedes del mismo tipo (un warning/protocol/"
                    "scope no se borra rechazandolo)")
        elif e["type"] not in VERDICT_TYPES:
            raise SystemExit(
                f"verdict solo sobre finding/claim, no {e['type']}")
        if seq in _superseded_seqs(db):
            raise SystemExit(
                f"verdict/reject sobre #{seq} superado: no esta"
                " vigente (un verdict latente resucitaria al"
                " rechazar el reemplazo)")
        if e["status"] == "duplicate":
            raise SystemExit(
                f"verdict/reject sobre #{seq} duplicado de"
                f" #{meta_of(e).get('duplicate_of')}: verifica el"
                " canonico o deshaz la fusion con undedup")
        if is_reject and e["type"] not in VERDICT_TYPES:
            # Retirar lo propio vale; rechazar nota/discovery/etc.
            # ajeno solo lider (final-report incluido). Finding/claim
            # reject es verdict: autor no, verificador si.
            if norm_agent(by) != norm_agent(e["author"]) \
                    and not is_lead(by_row):
                raise SystemExit(
                    f"reject de {e['type']} ajeno: solo su autor"
                    f" ({e['author']}) o lider/coordinador")
        elif _in_chain_blocked(db, by, _chain_authors(db, e)):
            raise SystemExit(
                f"verdict prohibido: {by} es autor (o de la cadena"
                f" supersedes) del {e['type']} #{seq}; verifica otro"
                " agente registrado (o el lider declara la"
                " excepcion approval independence:<norm_a>:<norm_b>"
                " si son agentes legitimos que colisionan)")
        if status == "confirmed" and not _clean_text(evidence, 2):
            raise SystemExit(
                "verdict confirmed exige --evidence real"
                " (repro/prueba, no placeholder)")
        meta = meta_of(e)
        history = meta.get("verdict_history") or []
        prev = history[-1] if history else None
        if prev and prev["status"] in ("confirmed", "rejected"):
            changes = status != prev["status"] or (
                final_severity
                and _norm_word(final_severity)
                != prev.get("final_severity")) or (
                status == "rejected"
                and not _alias_blocked(db, by, prev["by"]))
            if changes and not _clean_text(evidence, 2):
                raise SystemExit(
                    "re-verdict sobre veredicto terminal exige"
                    " --evidence nueva real (tambien para cambiar"
                    " severidad o re-rechazar)")
            sev_order = {"baja": 0, "media": 1, "alta": 2, "critica": 3}
            downgrade = bool(
                final_severity and prev.get("final_severity")
                and sev_order[_norm_word(final_severity)]
                < sev_order[prev["final_severity"]])
            if (status != prev["status"] or downgrade) and \
                    _alias_blocked(db, by, prev["by"]):
                raise SystemExit(
                    "re-verdict terminal (cambio de estado o bajada"
                    " de severidad) exige otro verificador distinto"
                    f" de {prev['by']}")
            if status == prev["status"] and not changes:
                # No-op idempotente: no pisa rejected_by/reason.
                out_result = {"ok": True, "seq": seq, "verdict": status,
                              "status": e["status"], "verifier": by,
                              "final_severity": meta.get("final_severity"),
                              "verdict_history": history, "noop": True}
                return out_result
        entry = {"by": by, "status": status,
                 "final_severity": _norm_word(final_severity)
                 if final_severity else None,
                 "reason": reason.strip(), "evidence": evidence or "",
                 "at": now()}
        history = history + [entry]
        meta["verdict_after_seq"] = db.execute(
            "SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0]
        meta["verdict"] = status
        meta["verifier"] = by
        meta["verdict_at"] = entry["at"]
        meta["verdict_reason"] = reason.strip()
        meta["verdict_history"] = history
        if final_severity:
            meta["final_severity"] = _norm_word(final_severity)
        if evidence:
            meta["verdict_evidence"] = evidence
        new_status = {"confirmed": "verified", "rejected": "rejected",
                      "uncertain": "proposed"}[status]
        db.execute(
            "UPDATE events SET status=?,meta=?,"
            "rejected_by=CASE WHEN ?='rejected' THEN ? ELSE NULL END,"
            "reject_reason=CASE WHEN ?='rejected' THEN ? ELSE NULL END"
            " WHERE seq=?",
            (new_status, json.dumps(meta, allow_nan=False), status, by,
             status, reason.strip(), seq))
        _piggyback_heartbeat(db, by, run["run_id"])
        db.execute(
            "INSERT INTO verdicts(event_seq,by_agent,status,"
            "final_severity,reason,evidence,ts) VALUES(?,?,?,?,?,?,?)",
            (seq, by, status, entry["final_severity"], reason.strip(),
             evidence or "", entry["at"]))
        if status == "rejected":
            _resurrect_duplicates(db, seq)
            # Pendientes y bloqueados quedan 'rechazado': un
            # bloqueado heredado no debe reaparecer en ack-all.
            db.execute("UPDATE deliveries SET ack_at=?,"
                       "ack_impact='rechazado' WHERE event_seq=?"
                       " AND (ack_at IS NULL"
                       " OR ack_impact='bloqueado')", (now(), seq))
            # Si era superseding, el original resucita: sus entregas
            # auto-ackeadas como 'superado' vuelven a pendientes.
            if e["supersedes"]:
                db.execute(
                    "UPDATE deliveries SET ack_at=NULL,ack_impact=''"
                    " WHERE event_seq=? AND ack_impact='superado'",
                    (e["supersedes"],))
        elif e["status"] == "rejected":
            # Resurreccion por re-verdict (z03 F2/z36 F3): las
            # entregas marcadas 'rechazado' vuelven a pendientes;
            # sin esto un confirmed critica vigente cierra success
            # sin que nadie lo ackee en su nuevo estado.
            db.execute(
                "UPDATE deliveries SET ack_at=NULL,ack_impact=''"
                " WHERE event_seq=? AND ack_impact='rechazado'",
                (seq,))
        # 563: el autor recibe el verdict en su inbox (ack
        # pendiente) si sigue activo; si esta done, la entrega
        # queda registrada igual y next-actions del lider lo ve
        # como entrega a agente done solo si bloquea, que no:
        # por eso solo se inserta a autor activo.
        autor_row = find_agent(db, e["author"])
        if autor_row and autor_row["status"] == "active" \
                and norm_agent(e["author"]) != norm_agent(by):
            db.execute(
                "INSERT OR IGNORE INTO deliveries(event_seq,"
                "recipient,created_at) VALUES(?,?,?)",
                (seq, autor_row["name"], now()))
            db.execute(
                "UPDATE deliveries SET ack_at=NULL,ack_impact=''"
                " WHERE event_seq=? AND recipient=?",
                (seq, autor_row["name"]))
    return {"ok": True, "seq": seq, "verdict": status, "status": new_status,
            "verifier": by, "final_severity": meta.get("final_severity"),
            "verdict_history": history}


def cmd_verdict(db, a):
    out(apply_verdict(db, a.seq, a.by, a.status, a.final_severity,
                      a.reason, a.evidence,
                      getattr(a, "agent_token", None)))


def cmd_reject(db, a):
    out(apply_verdict(db, a.seq, a.by, "rejected", None, a.reason,
                      a.evidence, getattr(a, "agent_token", None)))


def _resurrect_duplicates(db, canonical_seq):
    """F3: si el canonico cae rechazado, sus duplicados vuelven
    a su estado previo (misma logica que supersedes) y salen de
    variants[]; nadie queda enterrado tras un canonico muerto.
    Dentro de la write_txn del llamante. Devuelve seqs."""
    out_seqs = []
    for e in db.execute(
            "SELECT seq,meta FROM events WHERE type='finding'"
            " AND status='duplicate'").fetchall():
        m = meta_of(e)
        if m.get("duplicate_of") != canonical_seq:
            continue
        prev = (m.get("dedup") or {}).get("prev_status")
        if prev not in ("proposed", "verified"):
            prev = "proposed"
        m.pop("duplicate_of", None)
        m["dedup"] = {**(m.get("dedup") or {}),
                      "resurrected_at": now(),
                      "resurrected_from": canonical_seq}
        db.execute("UPDATE events SET status=?,meta=? WHERE seq=?",
                   (prev, json.dumps(m, allow_nan=False), e["seq"]))
        db.execute(
            "UPDATE deliveries SET ack_at=NULL,ack_impact=''"
            " WHERE event_seq=? AND ack_impact='duplicado'",
            (e["seq"],))
        out_seqs.append(e["seq"])
    if out_seqs:
        canon = require_event(db, canonical_seq)
        cm = meta_of(canon)
        cm["variants"] = [v for v in cm.get("variants") or []
                          if v.get("seq") not in out_seqs]
        db.execute("UPDATE events SET meta=? WHERE seq=?",
                   (json.dumps(cm, allow_nan=False), canonical_seq))
    return out_seqs


def cmd_dedup_candidates(db, a):
    """F3 lote: pares candidatos sugerir/cola sobre findings del
    run (defecto proposed: antes de asignar verificadores).
    Solo sugiere; fusionar es dedup, del coordinador."""
    mod = _dedup()
    if mod is None:
        raise SystemExit(
            "dedup-candidates: falta scripts/dedup.py junto a"
            " board.py")
    run = current_run(db)
    rid = run["run_id"] if run else None
    statuses = {"proposed": ("proposed",),
                "vigentes": ("proposed", "verified"),
                "todos": ("proposed", "verified", "rejected")}[a.status]
    marks = ",".join("?" * len(statuses))
    rows = [{
        "seq": e["seq"], "author": e["author"],
        "summary": e["summary"], "meta": meta_of(e),
        "status": e["status"], "severity": e["severity"],
    } for e in db.execute(
        "SELECT seq,author,summary,meta,status,severity"
        " FROM events WHERE type='finding'"
        f" AND status IN ({marks})"
        " AND (run_id IS NULL OR run_id=?) ORDER BY seq",
        (*statuses, rid))]
    superseded = _superseded_seqs(db)
    rows = [r for r in rows if r["seq"] not in superseded]
    cands = mod.candidates(rows, repo_root=a.repo or None)
    if a.band != "todas":
        cands = [c for c in cands if c["band"] == a.band]
    limit = max(1, min(a.limit or 200, 2000))
    out({"findings": len(rows), "status": a.status,
         "candidatos": len(cands),
         "sugerir": sum(c["band"] == "sugerir" for c in cands),
         "cola": sum(c["band"] == "cola" for c in cands),
         "pairs": cands[:limit],
         "nota": "sugerencia en lote, nunca fusion automatica:"
                 " adjudica el coordinador con dedup/undedup"})


def _dedup_pair(db, run, canonical_seq, dup_seq):
    if canonical_seq == dup_seq:
        raise SystemExit("dedup: canonico y duplicado son el mismo")
    canon = require_event(db, canonical_seq, "canonico")
    dup = require_event(db, dup_seq, "duplicado")
    for e, what in ((canon, "canonico"), (dup, "duplicado")):
        if e["type"] != "finding":
            raise SystemExit(f"dedup: {what} #{e['seq']} no es finding")
        if e["run_id"] and e["run_id"] != run["run_id"]:
            raise SystemExit(f"dedup: {what} de otro run")
        if e["status"] in ("rejected", "duplicate"):
            raise SystemExit(
                f"dedup: {what} #{e['seq']} esta {e['status']}:"
                " no fusiona (undedup/re-verdict primero)")
    superseded = _superseded_seqs(db)
    if canonical_seq in superseded or dup_seq in superseded:
        raise SystemExit("dedup: superado no fusiona; usa el vigente")
    if meta_of(dup).get("variants"):
        raise SystemExit(
            f"dedup: #{dup_seq} es canonico de"
            f" {[v.get('seq') for v in meta_of(dup)['variants']]}:"
            " undedup de sus variantes primero (sin cadenas)")
    return canon, dup


def cmd_dedup(db, a):
    """F3 fusion SOLO coordinador: dup -> status duplicate con
    duplicate_of, canonico acumula variants[] (checklist de
    arreglo/retest) y severidad maxima. Reversible (undedup) y
    resucita si el canonico cae rechazado. Nunca automatica: el
    score sugiere, el coordinador lee ambos y decide."""
    _check_sin_secretos(db, [("reason", a.reason)], "dedup")
    run = require_open_run(db, "dedup")
    _valid_seq(a.canonical, "canonical")
    _valid_seq(a.dup, "dup")
    if not _clean_text(a.reason, 2):
        raise SystemExit("dedup exige --reason real (no placeholder)")
    _require_authenticated_leader(db, a.by, a.by_token, "dedup")
    with write_txn(db):
        run_now = require_open_run(db, "dedup")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante el dedup")
        _require_authenticated_leader(db, a.by, a.by_token, "dedup")
        canon, dup = _dedup_pair(db, run_now, a.canonical, a.dup)
        dm, cm = meta_of(dup), meta_of(canon)
        dm["duplicate_of"] = a.canonical
        dm["dedup"] = {"by": a.by, "reason": a.reason.strip(),
                       "at": now(), "prev_status": dup["status"]}
        db.execute(
            "UPDATE events SET status='duplicate',meta=?"
            " WHERE seq=?",
            (json.dumps(dm, allow_nan=False), a.dup))
        db.execute(
            "UPDATE deliveries SET ack_at=?,ack_impact='duplicado'"
            " WHERE event_seq=? AND (ack_at IS NULL"
            " OR ack_impact='bloqueado')", (now(), a.dup))
        variants = [v for v in cm.get("variants") or []
                    if v.get("seq") != a.dup]
        variants.append({
            "seq": a.dup, "summary": dup["summary"],
            "location": dm.get("location"), "author": dup["author"],
            "prev_status": dup["status"]})
        cm["variants"] = variants
        sev = {"info": 0, "important": 1, "critical": 2}
        new_sev = canon["severity"]
        if sev.get(dup["severity"], 0) > sev.get(new_sev, 0):
            new_sev = dup["severity"]
        fin = {"baja": 0, "media": 1, "alta": 2, "critica": 3}
        if dm.get("final_severity") and cm.get("final_severity") \
                and fin.get(dm["final_severity"], 0) \
                > fin.get(cm["final_severity"], 0):
            cm["final_severity"] = dm["final_severity"]
        db.execute(
            "UPDATE events SET severity=?,meta=? WHERE seq=?",
            (new_sev, json.dumps(cm, allow_nan=False), a.canonical))
    out({"ok": True, "canonical": a.canonical, "dup": a.dup,
         "status": "duplicate", "variants": len(variants),
         "canonical_severity": new_sev,
         "nota": "reversible con undedup; variants[] es checklist"
                 " de arreglo/retest del canonico"})


def cmd_undedup(db, a):
    """F3 deshacer fusion (coordinador): dup vuelve a su estado
    previo y sale de variants[] del canonico."""
    run = require_open_run(db, "undedup")
    _valid_seq(a.dup, "dup")
    _require_authenticated_leader(db, a.by, a.by_token, "undedup")
    with write_txn(db):
        run_now = require_open_run(db, "undedup")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante el undedup")
        _require_authenticated_leader(db, a.by, a.by_token, "undedup")
        dup = require_event(db, a.dup, "duplicado")
        if dup["status"] != "duplicate":
            raise SystemExit(
                f"undedup: #{a.dup} esta {dup['status']},"
                " no duplicate")
        dm = meta_of(dup)
        canonical_seq = dm.get("duplicate_of")
        prev = (dm.get("dedup") or {}).get("prev_status")
        if prev not in ("proposed", "verified"):
            prev = "proposed"
        dm.pop("duplicate_of", None)
        dm["dedup"] = {**(dm.get("dedup") or {}),
                       "undedup_by": a.by, "undedup_at": now()}
        db.execute("UPDATE events SET status=?,meta=? WHERE seq=?",
                   (prev, json.dumps(dm, allow_nan=False), a.dup))
        db.execute(
            "UPDATE deliveries SET ack_at=NULL,ack_impact=''"
            " WHERE event_seq=? AND ack_impact='duplicado'",
            (a.dup,))
        if canonical_seq:
            canon = db.execute(
                "SELECT meta FROM events WHERE seq=?",
                (canonical_seq,)).fetchone()
            if canon:
                cm = meta_of(canon)
                cm["variants"] = [
                    v for v in cm.get("variants") or []
                    if v.get("seq") != a.dup]
                db.execute(
                    "UPDATE events SET meta=? WHERE seq=?",
                    (json.dumps(cm, allow_nan=False), canonical_seq))
    out({"ok": True, "dup": a.dup, "status": prev,
         "canonical": canonical_seq})


def cmd_answer(db, a):
    require_open_run(db, "answer")
    _valid_seq(a.seq, "seq")
    q = require_event(db, a.seq, "pregunta")
    if q["type"] != "question":
        raise SystemExit(f"pregunta no existe: {a.seq}")
    if q["status"] == "rejected" or q["seq"] in _superseded_seqs(db):
        raise SystemExit("pregunta rechazada/superada no se responde")
    author = canon_agent(db, a.author)
    if _in_chain_blocked(db, author, _chain_authors(db, q)):
        raise SystemExit("auto-respuesta no cuenta: responde otro agente")
    out(publish(db, author, "note", a.text, severity="important",
                confidence="verified", topics=jlist(q["topics"]),
                task_id=q["task_id"], recipients=[q["author"]],
                namespace=q["namespace"], reply_to=a.seq,
                agent_token=getattr(a, "agent_token", None)))


def expired_tasks(db):
    run = current_run(db)
    rid = run["run_id"] if run else None
    return [dict(r) for r in db.execute(
        "SELECT * FROM tasks WHERE status IN"
        " ('running','blocked','review')"
        " AND lease_expires_at IS NOT NULL AND lease_expires_at<?"
        " AND run_id IS ? ORDER BY id".replace(
            "run_id IS ?", "run_id = ?" if rid else "run_id IS NULL"),
        (now(), rid) if rid else (now(),))]


def cmd_reclaim(db, a):
    """Reclaim de leases caducados del run vigente, selectivo con
    --task. Sin --by la caducada vuelve a pending sin owner; con
    --by la reclama si deps done PRESERVANDO blocked/review (no
    los convierte en running en silencio) y solo reactiva/
    backfillea al reclamante si reclamo >=1. Las que no se
    reclaman por dependencias salen en skipped con el motivo."""
    run = require_open_run(db, "reclaim")
    by = canon_agent(db, a.by) if a.by else None
    if by:
        _check_agent_token(db, by, getattr(a, "agent_token", None))
    only = getattr(a, "task", None)
    claimed, tokens, released, freed, skipped = [], {}, 0, [], []
    expired = []
    with write_txn(db):
        run_now = require_open_run(db, "reclaim")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante el reclaim")
        if only:
            task0 = require_task(db, only)
            if task0["run_id"] and \
                    task0["run_id"] != run_now["run_id"]:
                raise SystemExit(f"tarea {only} es de otro run")
        expired = [t for t in expired_tasks(db)
                   if not only or t["id"] == only]
        for t in expired:
            task = require_task(db, t["id"])
            if task["run_id"] and \
                    task["run_id"] != run_now["run_id"]:
                continue
            if task["status"] not in ("running", "blocked", "review") \
                    or not task["lease_expires_at"] \
                    or task["lease_expires_at"] >= now():
                continue
            if by and _agent_excluded(meta_of(task), by):
                skipped.append({"task": task["id"],
                                "reason": "autor excluido (review"
                                " con agente fresco)"})
                continue
            if by:
                pending_deps = deps_done(db, task)
                if pending_deps:
                    skipped.append({"task": task["id"],
                                    "reason": "dependencias sin done",
                                    "pending": pending_deps})
                    continue
                token = new_token()
                try:
                    # Reserva atomica en la misma txn: si el
                    # tope llena, esta tarea queda skipped con
                    # motivo y las demas siguen.
                    if task["owner"]:
                        _attempt_cerrar(db, task["id"],
                                        task["owner"], "vencido")
                    att = _reservar_intento(
                        db, run_now, task["id"], by, kind="reclaim")
                    db.execute(
                        "UPDATE task_attempts SET claimed_at=?"
                        " WHERE id=?", (now(), att["id"]))
                except SystemExit as e:
                    skipped.append({"task": task["id"],
                                    "reason": str(e)})
                    continue
                released += _release_task_reservations(
                    db, task["owner"], task["id"])
                cur = db.execute(
                    "UPDATE tasks SET owner=?,assigned_at=?,"
                    "started_at=COALESCE(started_at,?),"
                    "lease_expires_at=?,lease_token=?"
                    " WHERE id=? AND lease_token IS ?",
                    (by, now(), now(), lease_until(), token, task["id"],
                     task["lease_token"]))
                if cur.rowcount:
                    claimed.append(task["id"])
                    tokens[task["id"]] = token
            else:
                if task["owner"]:
                    _attempt_cerrar(db, task["id"], task["owner"],
                                    "vencido")
                released += _release_task_reservations(
                    db, task["owner"], task["id"])
                cur = db.execute(
                    "UPDATE tasks SET owner=NULL,assigned_at=NULL,"
                    "status='pending',"
                    "lease_expires_at=NULL,lease_token=NULL"
                    " WHERE id=? AND lease_token IS ?",
                    (task["id"], task["lease_token"]))
                if cur.rowcount:
                    freed.append(task["id"])
        reactivated = False
        if by and claimed:
            row = require_agent(db, by)
            reactivated = row["status"] != "active"
            db.execute("UPDATE agents SET status='active',heartbeat_at=?"
                       " WHERE name=?", (now(), by))
            _backfill_deliveries(db, only_agent=by)
    out({"expired": [{"task": t["id"], "owner": t["owner"],
                      "status": t["status"],
                      "lease_expires_at": t["lease_expires_at"]}
                     for t in expired],
         "claimed_by": by, "claimed": claimed, "freed": freed,
         "skipped": skipped, "reactivated": reactivated,
         "run_id": run["run_id"],
         "lease_tokens": tokens, "released_reservations": released})


# --- Despacho cooperativo F1 (dispatch-plan/claim-next/review/
# recover): push por clases + pull dentro de la clase. Sin daemon:
# el coordinador spawnea segun dispatch-plan y cada agente tira de
# su cola con claim-next (claim + reserva de zona en la MISMA
# write_txn, cerrando la ventana entre cmd_claim y cmd_reserve).
# Clase = (kind canonico, perfil) de meta; sin kind/perfil la tarea
# sale en clase sin-kind, nunca se esconde. Review automatica al
# cerrar un fix: tarea review pendiente con exclude_agent=autor,
# que claim/claim-next/reclaim imponen (agente fresco != autor).
_DISPATCH_KIND_ALIAS = {"fix": "write", "edit": "write",
                        "implement": "write", "implementation": "write",
                        "code": "write", "verify": "review"}
DISPATCH_MAX_TAREAS_AGENTE = 3
DISPATCH_MAX_INTENTOS = 3


def _dispatch_kind_raw(meta):
    raw = meta.get("kind_original") or meta.get("kind") or ""
    return str(raw).strip().lower()


def _dispatch_kind(meta):
    raw = _dispatch_kind_raw(meta)
    if not raw:
        return None
    return _DISPATCH_KIND_ALIAS.get(raw, raw)


def _dispatch_clase(task):
    meta = meta_of(task)
    kind = _dispatch_kind(meta) or "sin-kind"
    perfil = str(meta.get("perfil") or "").strip() or None
    return kind, perfil


def _clase_str(kind, perfil):
    return f"{kind}:{perfil}" if perfil else kind


def _parse_clase(texto):
    """'write' o 'write:perfil-x' -> (kind canonico, perfil|None)."""
    texto = str(texto or "").strip()
    if not texto:
        return None, None
    kind, sep, perfil = texto.partition(":")
    kind = kind.strip().lower()
    kind = _DISPATCH_KIND_ALIAS.get(kind, kind) or None
    return kind, (perfil.strip() or None) if sep else None


def _clase_match(task, kind_req, perfil_req):
    kind, perfil = _dispatch_clase(task)
    if kind_req and kind != kind_req:
        return False
    if perfil_req and (perfil or "") != perfil_req:
        return False
    return True


def _task_priority(meta):
    try:
        return float(meta.get("priority") or 0)
    except (TypeError, ValueError):
        return 0.0


def _dispatch_order(task):
    return (-_task_priority(meta_of(task)),
            task["created_at"] or "", task["id"])


def _excluded_agents(meta):
    out_ = []
    for clave in ("exclude_agent", "exclude_agents", "author",
                  "autor"):
        valor = meta.get(clave)
        if isinstance(valor, str) and valor.strip():
            out_.append(valor.strip())
        elif isinstance(valor, list):
            out_.extend(str(v).strip() for v in valor
                        if str(v).strip())
    return out_


def _agent_excluded(meta, agent):
    # Fresco de verdad: mismo tallo numerado (ana1/ana2) tampoco
    # es independiente del autor, como en verdict.
    return any(_independence_same(agent, otro)
               for otro in _excluded_agents(meta))


def _zone_patterns(task):
    return norm_files(jlist(task["files"]))


def _live_reservation_rows(db, ahora=None):
    ahora = ahora or now()
    return [r for r in db.execute(
        "SELECT pattern,owner,task_id,expires_at FROM reservations")
        if not r["expires_at"] or r["expires_at"] >= ahora]


def _zone_conflicts(patterns, rows):
    """Reservas vivas (rows) que solapan algun patron."""
    if not patterns or not rows:
        return []
    index = _reservation_index(rows)
    conflicts, seen = [], set()
    for p in patterns:
        for row in _reservation_candidates(index, p):
            key = (row["pattern"], row["owner"])
            if key in seen:
                continue
            if _overlap(row["pattern"], p):
                seen.add(key)
                conflicts.append({"pattern": row["pattern"],
                                  "owner": row["owner"],
                                  "task": row["task_id"]})
    return conflicts


def _run_tasks(db, run):
    rid = run["run_id"]
    q = ("SELECT * FROM tasks WHERE run_id = ?" if rid else
         "SELECT * FROM tasks WHERE run_id IS NULL")
    return list(db.execute(q, (rid,) if rid else ()))


def cmd_dispatch_plan(db, a):
    """Push por clases: cuantos agentes de que perfil spawnear.
    Solo lectura. needed = ceil(ready/tareas_por_agente) acotado
    por zonas disjuntas que pueden arrancar a la vez (greedy en
    orden de prioridad) y menos los vivos ya en la clase, que en
    su bucle claim-next tiraran de la misma cola."""
    run = require_run(db)
    por_agente = a.tareas_por_agente
    if not isinstance(por_agente, int) or por_agente < 1 \
            or por_agente > 20:
        raise SystemExit("--tareas-por-agente entre 1 y 20")
    max_agentes = a.max_agentes
    if max_agentes is not None and (max_agentes < 0
                                    or max_agentes > 500):
        raise SystemExit("--max-agentes entre 0 y 500")
    filtros = [_parse_clase(c) for c in csv(a.clase)]
    tasks = _run_tasks(db, run)
    done_ids = {t["id"] for t in tasks if t["status"] == "done"}
    ahora = now()
    reservas = _live_reservation_rows(db, ahora)
    clases = {}
    for t in sorted(tasks, key=_dispatch_order):
        kind, perfil = _dispatch_clase(t)
        if filtros and not any(
                _clase_match(t, k, p) for k, p in filtros):
            continue
        grupo = clases.setdefault(
            (kind, perfil),
            {"kind": kind, "perfil": perfil,
             "clase": _clase_str(kind, perfil), "ready": [],
             "bloqueadas_deps": [], "vivos": 0, "vivas": [],
             "zona_ocupada": []})
        if t["status"] == "pending":
            deps = [d for d in jlist(t["depends_on"])
                    if d not in done_ids]
            if deps:
                grupo["bloqueadas_deps"].append(
                    {"task": t["id"], "deps": deps})
            else:
                grupo["ready"].append(t)
        elif t["status"] in ("running", "blocked", "review") \
                and t["owner"] and (not t["lease_expires_at"]
                                    or t["lease_expires_at"] >= ahora):
            grupo["vivos"] += 1
            grupo["vivas"].append(t["id"])
    salida = []
    for grupo in clases.values():
        if not grupo["ready"] and not grupo["bloqueadas_deps"] \
                and not grupo["vivas"]:
            continue
        # Greedy de zonas disjuntas entre ready y contra reservas
        # vivas: es el paralelismo util de esta oleada.
        elegidas, patrones_elegidos = [], []
        for t in grupo["ready"]:
            patrones = _zone_patterns(t)
            if _zone_conflicts(patrones, reservas):
                grupo["zona_ocupada"].append(t["id"])
                continue
            if any(_overlap(p, q) for p in patrones
                   for q in patrones_elegidos):
                continue
            elegidas.append(t["id"])
            patrones_elegidos.extend(patrones)
        ready = len(grupo["ready"])
        despachables = ready - len(grupo["zona_ocupada"])
        necesarios = 0
        if despachables:
            necesarios = min(
                -(-despachables // por_agente),
                max(len(elegidas), 1))
        spawnear = max(0, necesarios - grupo["vivos"])
        salida.append({
            "clase": grupo["clase"], "kind": grupo["kind"],
            "perfil": grupo["perfil"],
            "ready": [t["id"] for t in grupo["ready"]],
            "ready_count": ready,
            "zona_ocupada": grupo["zona_ocupada"],
            "bloqueadas_deps": grupo["bloqueadas_deps"],
            "vivos_en_clase": grupo["vivos"],
            "tareas_vivas": grupo["vivas"],
            "paralelismo_util": len(elegidas),
            "agentes_a_spawnear": spawnear,
            "en_cola_tras_oleada": max(
                0, despachables - necesarios * por_agente),
            "brief_loop": (
                f"claim-next <agente> --clase {grupo['clase']}"
                f" en bucle hasta {por_agente} tareas en total"
                " o task:null"),
        })
    salida.sort(key=lambda g: (-g["ready_count"], g["clase"]))
    total = sum(g["agentes_a_spawnear"] for g in salida)
    recortado = 0
    if max_agentes is not None and total > max_agentes:
        resto = max_agentes
        for g in salida:
            permitido = min(g["agentes_a_spawnear"], resto)
            recortado += g["agentes_a_spawnear"] - permitido
            g["agentes_a_spawnear"] = permitido
            resto -= permitido
        total = max_agentes
    out({"ok": True, "run_id": run["run_id"],
         "tareas_por_agente": por_agente,
         "clases": salida, "total_a_spawnear": total,
         "recortado_por_tope": recortado})


def cmd_claim_next(db, a):
    """Pull dentro de la clase: la siguiente tarea ready de la
    clase se reclama Y su zona se reserva en la misma write_txn;
    si la zona de una candidata choca se salta a la siguiente, no
    se falla. Sin candidata: ok con task:null (el bucle del brief
    termina limpio). Tope de tareas por agente en codigo (3 por
    defecto): el bucle no depende de que el brief se acuerde."""
    run = require_open_run(db, "claim-next")
    agent = canon_agent(db, a.agent)
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    kind_req, perfil_req = _parse_clase(a.clase)
    if getattr(a, "kind", None):
        kind_req = _parse_clase(a.kind)[0]
    if getattr(a, "perfil", None):
        perfil_req = str(a.perfil).strip() or None
    if not kind_req and not perfil_req:
        raise SystemExit(
            "claim-next exige --clase <kind>[:<perfil>]"
            " (pull dentro de la clase, no cola global)")
    max_tareas = a.max_tareas
    if not isinstance(max_tareas, int) or max_tareas < 0 \
            or max_tareas > 20:
        raise SystemExit("--max-tareas entre 0 (sin tope) y 20")
    ttl = a.ttl_min if a.ttl_min is not None \
        else RESERVATION_TTL_MINUTES
    if not _finite_number(ttl) or ttl < 1 or ttl > 24 * 60:
        raise SystemExit("--ttl-min finito entre 1 y 1440")
    clase_txt = _clase_str(kind_req or "*", perfil_req)
    with write_txn(db):
        run = require_open_run(db, "claim-next")
        agent = canon_agent(db, a.agent)
        _check_agent_token(db, agent,
                           getattr(a, "agent_token", None))
        ahora = now()
        tasks = _run_tasks(db, run)
        # Secuencial por agente: con tarea viva no se acapara otra
        # (el bucle es termina una, tira de la siguiente).
        vivas_mias = [t for t in tasks if t["owner"]
                      and norm_agent(t["owner"]) == norm_agent(agent)
                      and t["status"] in ("running", "blocked",
                                          "review")
                      and (not t["lease_expires_at"]
                           or t["lease_expires_at"] >= ahora)]
        if vivas_mias and not a.paralelo:
            out({"ok": True, "task": None, "agent": agent,
                 "clase": clase_txt, "reason": "agente-ocupado",
                 "tarea_viva": vivas_mias[0]["id"]})
            return
        if max_tareas:
            hechas = sum(
                1 for t in tasks if t["owner"]
                and norm_agent(t["owner"]) == norm_agent(agent)
                and t["status"] in ("done", "running", "blocked",
                                    "review")
                and meta_of(t).get("claimed_via") == "claim-next")
            if hechas >= max_tareas:
                out({"ok": True, "task": None, "agent": agent,
                     "clase": clase_txt,
                     "reason": "tope-tareas-agente",
                     "tareas_claim_next": hechas,
                     "max_tareas": max_tareas})
                return
        done_ids = {t["id"] for t in tasks
                    if t["status"] == "done"}
        phase0_ok = run["mode"] != "crear" or bool(
            _vigente_events(db, "phase0"))
        reservas = _live_reservation_rows(db, ahora)
        ajenas = [r for r in reservas
                  if norm_agent(r["owner"]) != norm_agent(agent)]
        propias = {r["pattern"]: r["task_id"] for r in reservas
                   if norm_agent(r["owner"]) == norm_agent(agent)}
        candidatas = []
        for t in tasks:
            if t["status"] == "pending":
                orden = 0
            elif t["status"] in ("running", "blocked", "review") \
                    and t["lease_expires_at"] \
                    and t["lease_expires_at"] < ahora:
                orden = 1  # caducada: robo tras la cola pending
            else:
                continue
            if _clase_match(t, kind_req, perfil_req):
                candidatas.append((orden, t))
        candidatas.sort(key=lambda par: (par[0],)
                        + _dispatch_order(par[1]))
        skipped = {}
        for _orden, task in candidatas:
            meta = meta_of(task)

            def salta(motivo):
                skipped[motivo] = skipped.get(motivo, 0) + 1

            if [d for d in jlist(task["depends_on"])
                    if d not in done_ids]:
                salta("deps-sin-done")
                continue
            if run["mode"] == "crear" and not phase0_ok \
                    and meta.get("phase0") is not True:
                salta("sin-phase0")
                continue
            if _agent_excluded(meta, agent):
                salta("autor-excluido")
                continue
            asignada = str(meta.get("agent") or "").strip()
            if asignada and norm_agent(asignada) \
                    != norm_agent(agent) and not a.robar:
                salta("asignada-a-otro")
                continue
            patrones = _zone_patterns(task)
            try:
                validate_patterns(patrones, "file")
            except SystemExit:
                salta("zona-invalida")
                continue
            if len(propias | {p: task["id"] for p in patrones}) \
                    > MAX_RESERVATIONS_PER_AGENT:
                salta("tope-reservas")
                continue
            if any(p in propias and propias[p]
                   and propias[p] != task["id"] for p in patrones):
                salta("reserva-propia-otra-tarea")
                continue
            if _zone_conflicts(patrones, ajenas):
                salta("zona-ocupada")
                continue
            # Claim + reserva atomicos: CAS sobre la fila leida en
            # esta misma txn (BEGIN IMMEDIATE serializa escritores;
            # el CAS es la segunda red) e INSERT de reservas antes
            # del COMMIT. O entra todo o no entra nada.
            token = new_token()
            new_status = task["status"] if task["status"] in (
                "blocked", "review") else "running"
            meta["claimed_via"] = "claim-next"
            try:
                meta["dispatch_attempts"] = int(
                    meta.get("dispatch_attempts") or 0) + 1
            except (TypeError, ValueError):
                meta["dispatch_attempts"] = 1
            # Integracion g02+g03+g01: claim-next tambien reserva
            # intento (limites contables, misma txn) y sella
            # assigned_at; savepoint por candidata: si el tope
            # llena, se salta sin contar intento ni tocar la tarea.
            db.execute("SAVEPOINT claim_next_cand")
            try:
                if task["owner"] and norm_agent(task["owner"]) \
                        != norm_agent(agent):
                    _attempt_cerrar(db, task["id"], task["owner"],
                                    "vencido")
                att = _reservar_intento(
                    db, run, task["id"], agent,
                    bytes_arranque=getattr(a, "bytes_arranque", 0)
                    or 0,
                    ronda=getattr(a, "ronda", None),
                    kind="claim")
                db.execute(
                    "UPDATE task_attempts SET claimed_at=?"
                    " WHERE id=?", (ahora, att["id"]))
            except SystemExit as e:
                db.execute("ROLLBACK TO claim_next_cand")
                db.execute("RELEASE claim_next_cand")
                salta(f"limite: {e}")
                continue
            released = _release_task_reservations(
                db, task["owner"], task["id"]) if task["owner"] \
                and norm_agent(task["owner"]) != norm_agent(agent) \
                else 0
            cur = db.execute(
                "UPDATE tasks SET owner=?,status=?,assigned_at=?,"
                "started_at=COALESCE(started_at,?),"
                "lease_expires_at=?,lease_token=?,meta=?"
                " WHERE id=? AND status=? AND owner IS ?"
                " AND lease_token IS ?",
                (agent, new_status, ahora, ahora, lease_until(),
                 token, json.dumps(meta), task["id"],
                 task["status"], task["owner"],
                 task["lease_token"]))
            if not cur.rowcount:
                db.execute("ROLLBACK TO claim_next_cand")
                db.execute("RELEASE claim_next_cand")
                salta("cambio-durante-claim")
                continue
            db.execute("RELEASE claim_next_cand")
            expires = _plus_minutes(ttl)
            for p in patrones:
                db.execute(
                    "INSERT INTO reservations(pattern,owner,"
                    "created_at,task_id,expires_at)"
                    " VALUES(?,?,?,?,?) ON CONFLICT(pattern,owner)"
                    " DO UPDATE SET task_id=excluded.task_id,"
                    " expires_at=excluded.expires_at",
                    (p, agent, ahora, task["id"], expires))
            db.execute("UPDATE agents SET status='active',"
                       "heartbeat_at=? WHERE name=?",
                       (ahora, agent))
            backfilled = _backfill_deliveries(db, only_agent=agent)
            kind, perfil = _dispatch_clase(task)
            out({"ok": True, "task": task["id"],
                 "title": task["title"], "detail": task["detail"],
                 "agent": agent, "status": new_status,
                 "kind": kind, "perfil": perfil,
                 "clase": _clase_str(kind, perfil),
                 "files": patrones, "reserved": patrones,
                 "reservation_expires_at": expires,
                 "lease_token": token,
                 "lease_expires_at": lease_until(),
                 "released_reservations": released,
                 "backfilled": backfilled, "skipped": skipped})
            return
        razon = "sin-tarea-en-clase"
        if skipped:
            razon = max(skipped, key=lambda k: skipped[k])
        out({"ok": True, "task": None, "agent": agent,
             "clase": clase_txt, "reason": razon,
             "skipped": skipped})


def _auto_review_task(db, task, owner, run):
    """Al cerrar un fix nace su review: pendiente, misma zona,
    exclude_agent=autor (agente fresco != autor, impuesto en
    claim/claim-next/reclaim). Idempotente: si ya hay review viva
    de este fix (planificada o automatica) no se duplica. Corre
    dentro de la write_txn del cierre: done y review entran o no
    entra ninguno. Devuelve dict para la salida o None."""
    meta = meta_of(task)
    if meta.get("auto_review") is False:
        return None
    kind = _dispatch_kind(meta)
    es_fix = _dispatch_kind_raw(meta) == "fix" \
        or meta.get("auto_review") is True
    if not es_fix or kind == "review":
        return None
    for otra in _run_tasks(db, run):
        if meta_of(otra).get("reviews") == task["id"] \
                and otra["status"] != "failed":
            return {"task": otra["id"], "creada": False,
                    "motivo": "ya-existe-review"}
    base = f"{task['id']}-review"
    review_id, n = base, 1
    while db.execute("SELECT 1 FROM tasks WHERE id=?",
                     (review_id,)).fetchone():
        n += 1
        review_id = f"{base}-{n}"
    review_meta = {"kind": "review", "reviews": task["id"],
                   "exclude_agent": owner,
                   "auto_review_of": task["id"]}
    perfil = meta.get("review_perfil") or meta.get("perfil")
    if perfil:
        review_meta["perfil"] = perfil
    db.execute(
        "INSERT INTO tasks(id,title,detail,depends_on,files,"
        "created_at,parent_id,meta,run_id)"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        (review_id,
         f"Review de {task['id']}: {task['title']}"[:500],
         f"Review independiente del fix {task['id']} (autor"
         f" {owner} excluido): verificar el cambio, sus tests y"
         " la evidencia; agente fresco distinto del autor.",
         json.dumps([task["id"]]),
         json.dumps(_zone_patterns(task)), now(), task["id"],
         json.dumps(review_meta), run["run_id"]))
    if "task_deps" in _tables(db):
        db.execute(
            "INSERT OR IGNORE INTO task_deps(task_id,depends_on)"
            " VALUES(?,?)", (review_id, task["id"]))
    return {"task": review_id, "creada": True,
            "exclude_agent": owner,
            "clase": _clase_str("review", perfil)}


def _entregable_estado(ruta, meta, base):
    """completo|parcial|ausente|sin-declarar cruzando disco.
    Completo: existe, no vacio y (si se declara) sha256/min_bytes
    casan. Parcial: existe pero no casa, o hay <ruta>.partial."""
    if not ruta:
        return "sin-declarar", None
    camino = ruta if os.path.isabs(ruta) else os.path.join(base, ruta)
    parcial = camino + ".partial"
    try:
        st = os.stat(camino)
    except OSError:
        return ("parcial" if os.path.exists(parcial) else "ausente",
                camino)
    if not os.path.isfile(camino) or st.st_size == 0:
        return "parcial", camino
    min_bytes = meta.get("entregable_min_bytes")
    if isinstance(min_bytes, (int, float)) \
            and st.st_size < min_bytes:
        return "parcial", camino
    sha = str(meta.get("entregable_sha256") or "").strip().lower()
    if sha:
        h = hashlib.sha256()
        try:
            with open(camino, "rb") as fh:
                for bloque in iter(lambda: fh.read(65536), b""):
                    h.update(bloque)
        except OSError:
            return "parcial", camino
        if h.hexdigest() != sha:
            return "parcial", camino
    return "completo", camino


def _dispatch_intents(db, run=None):
    """Intenciones vigentes para recover, forma canonica F0/g01
    (tabla dispatch_outbox + evento dispatch-intent con meta plana:
    agent/deliverable/deadline_at/idempotency_key) y forma legada
    g02 (evento note con meta.dispatch_intent: agent/task/clase/
    entregable/deadline/ref). Una clave, una intencion: el outbox
    manda sobre su evento espejo."""
    superseded = _superseded_seqs(db)
    por_clave = {}
    rid = run["run_id"] if run else None
    for e in db.execute(
            "SELECT * FROM events WHERE status<>'rejected'"
            " AND (run_id = ? OR run_id IS NULL) ORDER BY seq",
            (rid,)):
        if e["seq"] in superseded:
            continue
        meta = meta_of(e)
        intent = meta.get("dispatch_intent")
        if not isinstance(intent, dict):
            if e["type"] == "dispatch-intent":
                intent = meta
            else:
                continue
        agente = intent.get("agent") or intent.get("agente")
        if not agente:
            continue
        clave = intent.get("idempotency_key") or intent.get("ref") \
            or intent.get("key") or f"seq:{e['seq']}"
        por_clave[clave] = {"seq": e["seq"], "ts": e["ts"],
                            "agent": agente,
                            "task": intent.get("task")
                            or intent.get("tarea") or e["task_id"],
                            "clase": intent.get("clase"),
                            "entregable": intent.get("entregable")
                            or intent.get("deliverable")
                            or intent.get("artifact")
                            or intent.get("path"),
                            "deadline": intent.get("deadline")
                            or intent.get("deadline_at"),
                            "attempt": intent.get("attempt")
                            or intent.get("intento")}
    if "dispatch_outbox" in _tables(db):
        for r in db.execute(
                "SELECT * FROM dispatch_outbox"
                " WHERE (run_id = ? OR run_id IS NULL)"
                " AND status NOT IN ('done','superseded')"
                " ORDER BY attempt", (rid,)):
            por_clave[r["idempotency_key"]] = {
                "seq": r["event_seq"] or 0, "ts": r["created_at"],
                "agent": r["agent"], "task": r["task_id"],
                "clase": None, "entregable": r["deliverable"],
                "deadline": r["deadline_at"],
                "attempt": r["attempt"]}
    return list(por_clave.values())

def cmd_recover(db, a):
    """recover --dry-run: cruza pizarra con entregables en disco y
    PROPONE acciones; no muta nada (sin write_txn). Entregable
    completo sin reportar = verificacion corta, no relanzar el
    frente; parcial = zona en cuarentena y worktree nuevo;
    intencion sin spawn pasado el deadline = spawn-unknown y
    re-despacho; tope de intentos = cuarentena con motivo."""
    if not a.dry_run:
        raise SystemExit(
            "recover solo --dry-run: propone acciones sin mutar;"
            " el coordinador las ejecuta con claim-next/reclaim/task")
    run = require_run(db)
    ahora = a.ahora or now()
    base = a.entregables_dir or "."
    tasks = _run_tasks(db, run)
    por_id = {t["id"]: t for t in tasks}
    done_ids = {t["id"] for t in tasks if t["status"] == "done"}
    acciones, vivas, avisos = [], [], []

    def accion(tipo, task=None, agente=None, clase=None,
               motivo="", comando=""):
        acciones.append({"tipo": tipo, "task": task,
                         "agent": agente, "clase": clase,
                         "motivo": motivo,
                         "comando_sugerido": comando})

    # Intenciones: spawn confirmado / en espera / spawn-unknown.
    for intent in _dispatch_intents(db, run):
        agente, tarea_id = intent["agent"], intent["task"]
        tarea = por_id.get(tarea_id) if tarea_id else None
        if tarea and tarea["status"] == "done":
            continue
        reclamada = [t for t in tasks if t["owner"]
                     and norm_agent(t["owner"])
                     == norm_agent(agente)
                     and (not tarea_id or t["id"] == tarea_id)
                     and t["status"] in ("running", "blocked",
                                         "review", "done")]
        fila = find_agent(db, agente)
        spawn = bool(reclamada) or bool(
            fila and (fila["status"] in ("active", "done")
                      or (fila["heartbeat_at"]
                          and fila["heartbeat_at"] >= intent["ts"]))) \
            or bool(db.execute(
                "SELECT 1 FROM events WHERE author=? AND seq>?"
                " LIMIT 1", (agente, intent["seq"])).fetchone())
        if spawn:
            continue
        estado, _camino = _entregable_estado(
            intent["entregable"], {}, base)
        if estado == "completo":
            accion("verificar-entregable", tarea_id, agente,
                   intent["clase"],
                   "entregable completo sin reportar: verificacion"
                   " corta, no relanzar el frente",
                   "task <id>-verificacion --meta"
                   " '{\"kind\":\"review\"}' + claim-next"
                   " <agente-fresco> --clase review")
        elif intent["deadline"] and intent["deadline"] > ahora:
            avisos.append(
                {"tipo": "intencion-en-espera", "agent": agente,
                 "task": tarea_id, "deadline": intent["deadline"]})
        else:
            destino = (f"claim {tarea_id} <agente-fresco>"
                       if tarea_id else
                       f"claim-next <agente-fresco> --clase"
                       f" {intent['clase'] or '<kind>'}")
            accion("re-despachar", tarea_id, agente,
                   intent["clase"],
                   "spawn-unknown: intencion sin spawn tras el"
                   " deadline; re-despachar (si el original"
                   " aparece, el claim CAS impide duplicado vivo;"
                   " rotar su token si tenia)",
                   destino)
    # Tareas: vivas, caducadas segun entregable, pending, done.
    for t in sorted(tasks, key=_dispatch_order):
        meta = meta_of(t)
        kind, perfil = _dispatch_clase(t)
        clase = _clase_str(kind, perfil)
        ruta = meta.get("entregable")
        estado_ent, _c = _entregable_estado(ruta, meta, base)
        if t["status"] in ("running", "blocked", "review"):
            if not t["lease_expires_at"] \
                    or t["lease_expires_at"] >= ahora:
                vivas.append({"task": t["id"], "owner": t["owner"],
                              "status": t["status"],
                              "lease_expires_at":
                                  t["lease_expires_at"]})
                continue
            try:
                intentos = int(meta.get("dispatch_attempts") or 0)
            except (TypeError, ValueError):
                intentos = 0
            intentos = max(intentos, (t["reopens"] or 0) + 1)
            if estado_ent == "completo":
                accion("verificar-entregable", t["id"], t["owner"],
                       clase,
                       "lease caducado pero entregable completo sin"
                       " reportar: verificacion corta, no relanzar",
                       f"task {t['id']}-verificacion --meta"
                       " '{\"kind\":\"review\"}' + claim-next"
                       " <agente-fresco> --clase review")
            elif intentos >= DISPATCH_MAX_INTENTOS:
                accion("cuarentena", t["id"], t["owner"], clase,
                       f"tope de {DISPATCH_MAX_INTENTOS} intentos"
                       f" alcanzado ({intentos}): cuarentena con"
                       " motivo, no re-despachar solo",
                       f"task-status {t['id']} failed --by"
                       " <lider> --evidence 'cuarentena recover'")
            elif estado_ent == "parcial":
                accion("re-despachar-cuarentena-zona", t["id"],
                       t["owner"], clase,
                       "entregable parcial: zona vieja en"
                       " cuarentena, worktree nuevo para el"
                       " reintento, no pisar el parcial",
                       f"reclaim --task {t['id']} y claim-next"
                       f" <agente-fresco> --clase {clase}")
            else:
                accion("re-despachar", t["id"], t["owner"], clase,
                       "lease caducado sin entregable completo",
                       f"claim-next <agente-fresco> --clase {clase}"
                       f" (o reclaim --task {t['id']})")
        elif t["status"] == "pending":
            deps = [d for d in jlist(t["depends_on"])
                    if d not in done_ids]
            if deps:
                avisos.append({"tipo": "bloqueada-deps",
                               "task": t["id"], "deps": deps})
            else:
                accion("despachar", t["id"], None, clase,
                       "pending ready sin owner",
                       f"dispatch-plan y claim-next"
                       f" <agente-fresco> --clase {clase}")
        elif t["status"] == "done" and estado_ent in (
                "ausente", "parcial"):
            avisos.append({"tipo": "done-sin-entregable",
                           "task": t["id"],
                           "entregable": estado_ent})
        elif t["status"] == "failed":
            avisos.append({"tipo": "failed", "task": t["id"]})
    # Reservas muertas y duplicados vivos de zona.
    reservas = list(db.execute("SELECT * FROM reservations"))
    for r in reservas:
        tarea = por_id.get(r["task_id"]) if r["task_id"] else None
        if (r["expires_at"] and r["expires_at"] < ahora) or (
                tarea and tarea["status"] in ("done", "failed")):
            accion("limpiar-reserva", r["task_id"], r["owner"],
                   None, f"reserva muerta {r['pattern']}",
                   f"release {r['owner']}"
                   + (f" --task {r['task_id']}"
                      if r["task_id"] else ""))
    vivas_res = [r for r in reservas
                 if not r["expires_at"] or r["expires_at"] >= ahora]
    for i, r1 in enumerate(vivas_res):
        for r2 in vivas_res[i + 1:]:
            if norm_agent(r1["owner"]) != norm_agent(r2["owner"]) \
                    and _overlap(r1["pattern"], r2["pattern"]):
                avisos.append(
                    {"tipo": "duplicado-vivo-zona",
                     "owners": [r1["owner"], r2["owner"]],
                     "patterns": [r1["pattern"], r2["pattern"]]})
    out({"ok": True, "dry_run": True, "run_id": run["run_id"],
         "ahora": ahora, "acciones": acciones, "vivas": vivas,
         "avisos": avisos,
         "resumen": {"acciones": len(acciones),
                     "vivas": len(vivas), "avisos": len(avisos),
                     "tareas": len(tasks)}})


def cmd_inbox(db, a):
    """677: salida acotada. Sin --limit, MAX_INBOX_DEFAULT filas y
    una fila centinela {truncated,total,limit} si hay mas (antes
    5000 pendientes = 242 ms CPU y 5,2 MB sin aviso). --limit sube
    hasta MAX_INBOX_LIMIT. Digest: conteos por GROUP BY e
    important acotado con total, sin cargar todo el buzon."""
    agent = canon_agent(db, a.agent)
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    # 422/572: inbox tambien es liveness (identidad ya probada).
    _run_inbox = current_run(db)
    if _run_inbox:
        with write_txn(db):
            _piggyback_heartbeat(db, agent, _run_inbox["run_id"])
    limit = getattr(a, "limit", None)
    if limit is None:
        limit = MAX_INBOX_DEFAULT
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or not 1 <= limit <= MAX_INBOX_LIMIT:
        raise SystemExit(
            f"--limit entre 1 y {MAX_INBOX_LIMIT}")
    run = current_run(db)
    rid = run["run_id"] if run else None
    if a.digest:
        counts = {r["severity"]: r["c"] for r in db.execute(
            "SELECT e.severity, COUNT(*) c FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq"
            " WHERE d.recipient=? AND " + PENDING_ACK_SQL +
            " AND e.status<>'rejected' AND e.run_id=?"
            " GROUP BY e.severity", (agent, rid))}
        important = [{"seq": r["seq"], "severity": r["severity"],
                      "author": r["author"],
                      "ack_impact": r["ack_impact"] or "",
                      "summary": r["summary"]}
                     for r in db.execute(
            "SELECT e.severity, e.seq, e.author, e.summary,"
            " d.ack_impact FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq"
            " WHERE d.recipient=? AND " + PENDING_ACK_SQL +
            " AND e.status<>'rejected' AND e.run_id=?"
            " AND e.severity IN ('important','critical')"
            " ORDER BY d.id LIMIT ?",
            (agent, rid, min(limit, MAX_INBOX_DIGEST)))]
        total_imp = counts.get("important", 0) + counts.get("critical", 0)
        out({"agent": agent, "counts": counts, "important": important,
             "important_total": total_imp,
             "important_truncated": total_imp > len(important)})
        return
    rows = db.execute(
        "SELECT d.id AS delivery_id, d.event_seq, d.created_at,"
        " d.ack_impact, e.ts, e.author, e.type, e.severity,"
        " e.confidence, e.summary, e.detail, e.evidence, e.topics,"
        " e.files, e.task_id, e.namespace, e.reply_to,"
        " e.supersedes, e.status"
        " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
        " WHERE d.recipient=? AND " + PENDING_ACK_SQL +
        " AND e.status<>'rejected' AND e.run_id=?"
        " ORDER BY d.id LIMIT ?", (agent, rid, limit + 1)).fetchall()
    truncated = len(rows) > limit
    result = []
    for r in rows[:limit]:
        d = dict(r)
        if d["severity"] in ("important", "critical"):
            d["ack_required"] = True
            d["ack_command"] = (f"ack {agent} {d['event_seq']}"
                                " <no-afecta|ajusto|bloqueado>")
        result.append(d)
    if truncated:
        total = db.execute(
            "SELECT COUNT(*) FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq"
            " WHERE d.recipient=? AND " + PENDING_ACK_SQL +
            " AND e.status<>'rejected' AND e.run_id=?",
            (agent, rid)).fetchone()[0]
        result.append({"truncated": True, "total": total,
                       "limit": limit,
                       "detail": "inbox recortado; ack/ack-all o "
                                 "repite con --limit mayor"})
    out(result)




def cmd_ack(db, a):
    """Ack bloqueado es re-ackeable: bloqueado -> ajusto/no-afecta
    desbloquea. El resto de ack ya hechos no se reescriben."""
    require_open_run(db, "ack")
    _valid_seq(a.seq, "seq")
    agent = canon_agent(db, a.agent)
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    with write_txn(db):
        run_now = require_open_run(db, "ack")
        ev = require_event(db, a.seq, "ack")
        if ev["run_id"] and ev["run_id"] != run_now["run_id"]:
            raise SystemExit("ack sobre evento de otro run")
        if ev["status"] == "rejected":
            raise SystemExit(
                f"ack sobre #{a.seq} rechazado: no esta vigente")
        cur = db.execute(
            "UPDATE deliveries SET ack_at=?,ack_impact=?"
            " WHERE recipient=? AND event_seq=?"
            " AND (ack_at IS NULL OR ack_impact='bloqueado')",
            (now(), a.impact, agent, a.seq))
        if not cur.rowcount:
            raise SystemExit(
                f"sin entrega pendiente de #{a.seq} para {agent}")
        _piggyback_heartbeat(db, agent, run_now["run_id"])
    out({"ok": True, "acked": cur.rowcount})


def cmd_ack_all(db, a):
    require_open_run(db, "ack-all")
    agent = canon_agent(db, a.agent)
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    run = current_run(db)
    severities = ("info", "important", "critical") if a.include_important \
        else ("info",)
    # Bloqueado sigue pendiente: ack-all con otro impacto lo
    # desbloquea (como el re-ack individual) y el conteo lo refleja.
    pending_cond = ("(d.ack_at IS NULL OR d.ack_impact='bloqueado')"
                    if a.impact != "bloqueado" else "d.ack_at IS NULL")
    with write_txn(db):
        run = require_open_run(db, "ack-all")
        counts = {r["severity"]: r["c"] for r in db.execute(
            "SELECT e.severity, COUNT(*) c FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=?"
            f" AND {pending_cond} AND e.run_id=?"
            " AND e.status<>'rejected' GROUP BY e.severity",
            (agent, run["run_id"]))}
        # 563: ack-all no ackea findings important/critical: el
        # verdict/autor se confirma por seq, no en masa.
        cur = db.execute(
            "UPDATE deliveries SET ack_at=?,ack_impact=?"
            " WHERE recipient=? AND (ack_at IS NULL"
            " OR (?<>'bloqueado' AND ack_impact='bloqueado'))"
            " AND event_seq IN"
            " (SELECT seq FROM events WHERE run_id=?"
            " AND status<>'rejected' AND severity IN (%s)"
            " AND NOT (type='finding' AND severity IN"
            " ('important','critical')))"
            % ",".join("?" * len(severities)),
            (now(), a.impact, agent, a.impact, run["run_id"],
             *severities))
        # 497: pending es el estado DESPUES, no el resto previo:
        # bloqueado sigue pendiente (tambien el recien ackado
        # como bloqueado y el bloqueado important sin incluir).
        pending = {r["severity"]: r["c"] for r in db.execute(
            "SELECT e.severity, COUNT(*) c FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=?"
            " AND " + PENDING_ACK_SQL + " AND e.run_id=?"
            " AND e.status<>'rejected' GROUP BY e.severity",
            (agent, run["run_id"]))}
        _piggyback_heartbeat(db, agent, run["run_id"])
    out({"ok": True, "acked": cur.rowcount,
         "acked_by_severity": {s: counts.get(s, 0) for s in severities},
         "pending_by_severity": pending})


def _reservation_index(rows):
    """802: indice de reservas ajenas para no pagar el producto
    patrones x reservas bajo el write-lock (128 x 12.000 con el
    indice por primer segmento: todo 'src/...' caia en el mismo
    cubo y un glob inicial comparaba contra todas; ademas las
    caches LRU de forma/segmentos, 8192, se desalojaban con
    12.000 patrones distintos y se recomputaban por patron).

    Dos podas sanas (condiciones necesarias de
    _patterns_may_overlap, sin falsos negativos):
    - prefijo literal completo: solo solapan reservas cuyo
      prefijo literal es prefijo del patron, lo extiende, o no
      tienen segmento literal (glob inicial);
    - sufijo literal del glob: solo solapan reservas literales
      (sin sufijo fijo, directorio), con sufijo vacio o con
      sufijo compatible (uno termina en el otro)."""
    by_prefix, by_trunc, wild = {}, {}, []
    by_suffix, literal = {}, []
    for i, row in enumerate(rows):
        # Una pasada: prefijo literal y sufijo sin _pattern_shape
        # entero por fila (12k filas bajo el lock).
        pat = norm_path(row["pattern"])
        segs = []
        for seg in pat.split("/"):
            if "*" in seg or "?" in seg or "[" in seg:
                break
            segs.append(seg)
        segs = tuple(segs)
        if segs:
            by_prefix.setdefault(segs, []).append(i)
            for k in range(1, len(segs) + 1):
                by_trunc.setdefault((k, segs[:k]), []).append(i)
        else:
            wild.append(i)
        if not _has_glob(pat):
            literal.append(i)
        else:
            last_meta = max(pat.rfind(c) for c in "*?[")
            last_meta = max(last_meta, pat.rfind("]"))
            by_suffix.setdefault(pat[last_meta + 1:], []).append(i)
    # Cola del sufijo para buscar "t termina en suffix" sin
    # escanear todos los sufijos distintos por patron (guarda
    # sufijos, no copias de listas de ids).
    by_tail = {}
    for suffix in by_suffix:
        for n in range(1, min(8, len(suffix)) + 1):
            by_tail.setdefault((n, suffix[-n:]), []).append(suffix)
    return {"rows": rows, "by_prefix": by_prefix,
            "by_trunc": by_trunc, "wild": wild,
            "by_suffix": by_suffix, "by_tail": by_tail,
            "literal": literal}


def _reservation_candidates(index, pattern):
    """Reservas que pueden solapar con pattern, en orden original
    (el orden de conflictos del error no cambia)."""
    cand = None
    segs = _literal_segments(pattern)
    if segs:
        cand = set(index["wild"])
        cand.update(index["by_trunc"].get((len(segs), segs), ()))
        for k in range(1, len(segs)):
            cand.update(index["by_prefix"].get(segs[:k], ()))
    suffix = _pattern_shape(pattern)[3]
    if suffix:
        suf = set(index["literal"])
        suf.update(index["by_suffix"].get("", ()))
        # t sufijo de suffix (suffix termina en t): enumerar.
        for k in range(1, len(suffix) + 1):
            suf.update(index["by_suffix"].get(suffix[-k:], ()))
        # t termina en suffix: misma cola.
        n = min(8, len(suffix))
        for t in index["by_tail"].get((n, suffix[-n:]), ()):
            suf.update(index["by_suffix"][t])
        cand = suf if cand is None else cand & suf
    if cand is None:
        return index["rows"]
    return [index["rows"][i] for i in sorted(cand)]


def cmd_reserve(db, a):
    """Reserva previa con dueno: --task exige tarea VIVA del propio
    agente (running/blocked/review y owner==agent, re-comprobado
    dentro de write_txn); re-reservar el mismo patron con otra
    tarea es error, no mueve la reserva en silencio (z13 F3: la
    reserva sobrevivia al fin de la tarea y heartbeat la renovaba
    para siempre). Sin --task sobre una reserva con tarea tambien
    es error (release primero); sin tarea -> con tarea si vale."""
    run = require_open_run(db, "reserve")
    if len(csv(a.files)) > MAX_RESERVE_PATTERNS:
        raise SystemExit(
            f"reserve max {MAX_RESERVE_PATTERNS} patrones por comando")
    patterns = norm_files(csv(a.files))
    # 748: patrones/agent/task de la reserva salen en snapshot;
    # agent/task solo-credencial.
    _check_sin_secretos(
        db, [("agent", a.agent, False),
             ("task", getattr(a, "task", None) or "", False),
             ("files", patterns)], "reserve")
    validate_patterns(patterns, "file")
    if not patterns:
        raise SystemExit("reserve exige --files con patrones")
    if len(patterns) > MAX_RESERVE_PATTERNS:
        raise SystemExit(
            f"reserve con demasiados patrones: {len(patterns)}"
            f" (max {MAX_RESERVE_PATTERNS} por llamada)")
    ttl = a.ttl_min if a.ttl_min is not None else RESERVATION_TTL_MINUTES
    if not _finite_number(ttl) or ttl < 1 or ttl > 24 * 60:
        raise SystemExit(
            "--ttl-min finito entre 1 y 1440 (24h): un ttl diminuto"
            " nacia caducado y la zona no quedaba reservada")
    with write_txn(db):
        run_now = require_open_run(db, "reserve")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante la reserva")
        agent = require_active_agent(db, a.agent)["name"]
        _check_agent_token(db, agent, getattr(a, "agent_token", None))
        task_id = None
        if a.task:
            task = require_task_run(db, a.task, run_now)
            task_id = task["id"]
            if task["owner"] != agent:
                raise SystemExit(
                    f"reserve --task {task_id}: la tarea es de"
                    f" {task['owner'] or 'nadie (sin claim)'} y no de"
                    f" {agent}; reclama la tarea (claim) o reserva"
                    " sin --task")
            if task["status"] not in ("running", "blocked", "review"):
                raise SystemExit(
                    f"reserve --task {task_id}: tarea en"
                    f" {task['status']}, no viva"
                    " (running/blocked/review)")
        expires = _plus_minutes(ttl)
        db.execute("DELETE FROM reservations WHERE expires_at IS NOT NULL"
                   " AND expires_at<?", (now(),))
        live_own = {r[0] for r in db.execute(
            "SELECT pattern FROM reservations WHERE owner=?", (agent,))}
        if len(live_own | set(patterns)) > MAX_RESERVATIONS_PER_AGENT:
            raise SystemExit(
                f"reservas vivas por agente max "
                f"{MAX_RESERVATIONS_PER_AGENT}")
        for p in patterns:
            mine = db.execute(
                "SELECT task_id FROM reservations"
                " WHERE pattern=? AND owner=?", (p, agent)).fetchone()
            if mine and mine["task_id"] and mine["task_id"] != task_id:
                raise SystemExit(
                    f"reserva {p!r} ya ligada a la tarea"
                    f" {mine['task_id']}: no se mueve a"
                    f" {task_id or 'sin tarea'} en silencio;"
                    " release primero si de verdad cambia")
        # 519/802: indice por prefijo literal completo + sufijo
        # bajo el lock (ver _reservation_index): el resto ni se
        # compara con _overlap dentro de write_txn.
        agent_norm = norm_agent(agent)
        all_rows = [row for row in db.execute(
                "SELECT pattern,owner,expires_at FROM reservations"
                " WHERE owner<>?", (agent,))
            if norm_agent(row["owner"]) != agent_norm]
        res_index = _reservation_index(all_rows)
        # 678: corte a 20 conflictos: enumerarlos todos contra
        # miles de reservas bajo el write-lock no aporta (el error
        # ya muestra 20) y un glob que solapa todo pagaba el NFA
        # por cada reserva ajena.
        conflicts, seen_conf = [], set()
        for p in patterns:
            if len(conflicts) >= 20:
                break
            candidates = _reservation_candidates(res_index, p)
            for row in candidates:
                if len(conflicts) >= 20:
                    break
                key = (row["pattern"], row["owner"])
                if key in seen_conf:
                    continue
                if _overlap(row["pattern"], p):
                    seen_conf.add(key)
                    conflicts.append({"pattern": row["pattern"],
                                      "owner": row["owner"],
                                      "expires_at": row["expires_at"]})
        if conflicts:
            raise SystemExit(
                f"conflicto de reserva: {conflicts[:20]}"
                + (" (+mas, recortado a 20)"
                   if len(conflicts) >= 20 else ""))
        for p in patterns:
            db.execute(
                "INSERT INTO reservations(pattern,owner,created_at,"
                "task_id,expires_at) VALUES(?,?,?,?,?)"
                " ON CONFLICT(pattern,owner) DO UPDATE SET"
                " task_id=COALESCE(excluded.task_id,"
                " reservations.task_id),"
                " expires_at=excluded.expires_at",
                (p, agent, now(), task_id, expires))
    out({"ok": True, "reserved": patterns, "task": task_id,
         "expires_at": expires, "ttl_min": ttl})


def cmd_release(db, a):
    """495: liberar reservas ligadas a tarea VIVA exige fencing
    (--lease-token de esa tarea) o --by lider ajeno; por nombre y sin
    agente activo ya no se liberan reservas ajenas en silencio.
    Reservas sin tarea o de tarea no viva/caducada: agente activo
    (o limpieza por lider con --by)."""
    run = require_open_run(db, "release")
    agent = canon_agent(db, a.agent)
    task_id = None
    if a.task:
        task_id = require_task_run(db, a.task, run)["id"]
    with write_txn(db):
        run = require_open_run(db, "release")
        if task_id:
            task_id = require_task_run(db, task_id, run)["id"]
        by = getattr(a, "by", None)
        lead_by = False
        if by:
            by_row = require_active_agent(db, by, "actor")
            lead_by = is_lead(by_row) and \
                norm_agent(by_row["name"]) != norm_agent(agent)
            if norm_agent(by_row["name"]) != norm_agent(agent) \
                    and not lead_by:
                raise SystemExit(
                    "release de reservas de otro agente exige"
                    " --by lider")
        # Token: la limpieza por lider autentica al lider
        # (--by-token), no exige el token del dueno; el release
        # propio exige el token del agente si lo tiene.
        if lead_by:
            _check_by_token(db, by_row["name"],
                            getattr(a, "by_token", None))
        else:
            _check_agent_token(db, agent,
                               getattr(a, "agent_token", None))
        agent_row = require_agent(db, agent)
        if agent_row["status"] != "active" and not lead_by:
            raise SystemExit(
                f"release: {agent} esta {agent_row['status']}:"
                " no libera reservas; reactivalo o usa --by lider")
        if task_id:
            rows = db.execute(
                "SELECT * FROM reservations WHERE owner=?"
                " AND task_id=?", (agent, task_id)).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM reservations WHERE owner=?",
                (agent,)).fetchall()
        live_tasks = {}
        for r in rows:
            if not r["task_id"] or r["task_id"] in live_tasks:
                continue
            t = db.execute("SELECT * FROM tasks WHERE id=?",
                           (r["task_id"],)).fetchone()
            if t and t["status"] in ("running", "blocked", "review") \
                    and norm_agent(t["owner"] or "") \
                    == norm_agent(agent) \
                    and not (t["lease_expires_at"]
                             and t["lease_expires_at"] < now()):
                live_tasks[r["task_id"]] = t
        if live_tasks and not lead_by:
            token = getattr(a, "lease_token", None)
            if not token or any(
                    token != t["lease_token"]
                    for t in live_tasks.values()):
                raise SystemExit(
                    "release de reservas de tarea viva"
                    f" {sorted(live_tasks)} exige --lease-token"
                    " vigente de la tarea (o --by lider);"
                    " libera por --task con su token")
        if task_id:
            cur = db.execute(
                "DELETE FROM reservations WHERE owner=? AND task_id=?",
                (agent, task_id))
        else:
            cur = db.execute("DELETE FROM reservations WHERE owner=?",
                             (agent,))
    out({"ok": True, "released": cur.rowcount, "task": task_id})



def _one_line(text, cap=1000):
    """Texto no confiable en una sola linea para snapshot/context:
    sin saltos que inyecten secciones falsas, sin controles/ESC/bidi."""
    t = "".join(c for c in str(text or "")
                if c in "\t" or (ord(c) >= 0x20 and ord(c) != 0x7f
                                  and not (0x202a <= ord(c) <= 0x202e)
                                  and not (0x2066 <= ord(c) <= 0x2069)))
    t = " ".join(t.split())
    return t[:cap] + ("..." if len(t) > cap else "")


def _public_event(e):
    """Evento serializable sin fugas: meta sin _board (destinatarios/
    routing internos), sin namespace ni location_norm."""
    d = {k: (v.decode("utf-8", "replace")
             if isinstance(v, bytes) else v)
         for k, v in dict(e).items()}
    d["meta"] = public_meta(e)
    d.pop("namespace", None)
    d.pop("location_norm", None)
    return d


def _vigente_where(rid):
    """Anti-join de superados (514): vigente = no rechazado y sin
    superseding vigente del run (o legado sin run), sin cargar
    el conjunto de superados ni escanear el run por tipo."""
    # F3: duplicate no es vigente (fuera de cola de verdict y de
    # vistas) ni rejected (no contamina precision de auditores).
    if rid is None:
        return ("e.run_id IS NULL AND e.status NOT IN"
                " ('rejected','duplicate')"
                " AND NOT EXISTS (SELECT 1 FROM events s"
                " WHERE s.supersedes=e.seq"
                " AND s.status<>'rejected')", ())
    return ("e.run_id=? AND e.status NOT IN ('rejected','duplicate')"
            " AND NOT EXISTS (SELECT 1 FROM events s"
            " WHERE s.supersedes=e.seq"
            " AND s.status<>'rejected'"
            " AND (s.run_id=? OR s.run_id IS NULL))", (rid, rid))


def _vigente_tail(db, rid, type_, cap):
    where, params = _vigente_where(rid)
    rows = db.execute(
        f"SELECT e.* FROM events e WHERE {where}"
        " AND e.type=? ORDER BY e.seq DESC LIMIT ?",
        (*params, type_, cap)).fetchall()
    return list(reversed(rows))


def _vigente_count(db, rid, type_):
    where, params = _vigente_where(rid)
    return db.execute(
        f"SELECT COUNT(*) FROM events e WHERE {where}"
        " AND e.type=?", (*params, type_)).fetchone()[0]


def _board_state_uncached(db):
    """Estado acotado en SQL (514), no solo en la salida: tasks/
    agents/reservations con LIMIT + conteo total, decisions/
    blockers cola vigente por anti-join con LIMIT, preguntas
    abiertas en columnas ligeras y solo la cola completa.
    Eventos sin meta interna (_board) ni namespace."""
    run = current_run(db)
    rid = run["run_id"] if run else None
    tasks = []
    for r in db.execute(
            "SELECT * FROM tasks WHERE run_id=? ORDER BY id LIMIT ?",
            (rid, BOARD_STATE_CAPS["tasks"])):
        d = dict(r)
        d.pop("lease_token", None)
        d.pop("namespace", None)
        tasks.append(d)
    tasks_total = db.execute(
        "SELECT COUNT(*) FROM tasks WHERE run_id=?",
        (rid,)).fetchone()[0]
    reservations = [dict(r) for r in db.execute(
        "SELECT * FROM reservations WHERE expires_at IS NULL"
        " OR expires_at>=? ORDER BY owner,pattern LIMIT ?",
        (now(), BOARD_STATE_CAPS["reservations"]))]
    reservations_total = db.execute(
        "SELECT COUNT(*) FROM reservations WHERE expires_at IS NULL"
        " OR expires_at>=?", (now(),)).fetchone()[0]
    decisions = _vigente_tail(db, rid, "decision",
                              BOARD_STATE_CAPS["decisions"])
    decisions_total = _vigente_count(db, rid, "decision")
    blockers = _vigente_tail(db, rid, "blocker",
                             BOARD_STATE_CAPS["blockers"])
    blockers_total = _vigente_count(db, rid, "blocker")
    where, params = _vigente_where(rid)
    questions = db.execute(
        f"SELECT e.seq,e.author,e.supersedes FROM events e"
        f" WHERE {where} AND e.type='question' ORDER BY e.seq",
        params).fetchall()
    answers = {}
    if questions:
        # JOIN por reply_to (indice) en una pasada: el IN en
        # trozos reescaneaba las notes por trozo (514).
        sup_n = ("NOT EXISTS (SELECT 1 FROM events s"
                 " WHERE s.supersedes=n.seq"
                 " AND s.status<>'rejected'"
                 + ("" if rid is None else
                    " AND (s.run_id=? OR s.run_id IS NULL)") + ")")
        qwhere, qparams = _vigente_where(rid)
        qwhere = qwhere.replace("e.", "q.")
        aparams = (*qparams, *([rid] if rid is not None else []))
        for n in db.execute(
                "SELECT n.seq,n.reply_to,n.author,n.summary"
                " FROM events q JOIN events n ON n.reply_to=q.seq"
                f" WHERE {qwhere} AND q.type='question'"
                " AND n.type='note' AND n.status<>'rejected'"
                f" AND {sup_n}", aparams):
            answers.setdefault(n["reply_to"], []).append(n)
    open_seqs = []
    for q in questions:
        chain = None
        answered = False
        for n in answers.get(q["seq"], []):
            if not _clean_text(n["summary"], 2):
                continue
            if chain is None:
                chain = _chain_authors(db, q)
            if not _in_chain(n["author"], chain):
                answered = True
                break
        if not answered:
            open_seqs.append(q["seq"])
    open_tail = open_seqs[-BOARD_STATE_CAPS["open_questions"]:]
    open_questions = []
    if open_tail:
        marks = ",".join("?" * len(open_tail))
        open_questions = db.execute(
            f"SELECT * FROM events WHERE seq IN ({marks})"
            " ORDER BY seq", open_tail).fetchall()
    recent = list(reversed(db.execute(
        "SELECT * FROM events WHERE run_id=? ORDER BY seq DESC LIMIT ?",
        (rid, BOARD_STATE_CAPS["recent_events"])).fetchall())) \
        if rid else []
    unacked_rows = db.execute(
        "SELECT d.recipient, d.event_seq, d.ack_impact,"
        " e.severity, e.summary"
        " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
        " WHERE " + PENDING_ACK_SQL + " AND e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected' ORDER BY d.id LIMIT ?",
        (rid, BOARD_STATE_CAPS["unacked"])).fetchall()
    unacked_total = db.execute(
        "SELECT COUNT(*) FROM deliveries d JOIN events e"
        " ON e.seq=d.event_seq WHERE " + PENDING_ACK_SQL
        + " AND e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected'", (rid,)).fetchone()[0]
    agents = [dict(r) for r in db.execute(
        "SELECT * FROM agents ORDER BY name LIMIT ?",
        (BOARD_STATE_CAPS["agents"],))]
    agents_total = db.execute(
        "SELECT COUNT(*) FROM agents").fetchone()[0]
    return {
        "version": board_version(db),
        "run": dict(run) if run else None,
        "agents": [{k: v for k, v in dict(r).items()
                    if k != "token_hash"} for r in agents],
        "tasks": tasks,
        "decisions": [_public_event(r) for r in decisions],
        "open_blockers": [_public_event(r) for r in
                          reversed(blockers)],
        "recent_events": [_public_event(r) for r in recent],
        "open_questions": [_public_event(r) for r in open_questions],
        "reservations": reservations,
        "unacked": [dict(r) for r in unacked_rows],
        "counts": {"decisions": decisions_total,
                   "open_questions": len(open_seqs),
                   "open_blockers": blockers_total,
                   "unacked": unacked_total,
                   "tasks": tasks_total,
                   "agents": agents_total,
                   "reservations": reservations_total},
    }

def board_state(db):
    return _view_cached(db, "board_state", lambda: _board_state_uncached(db))


BUCKET_ORDER = {"hacer-ya": 0, "hacer ya": 0, "planificar": 1,
                "vigilar": 2, "no-hacer": 3, "no hacer": 3}


def _event_view(e):
    return _public_event(e)


def _findings_view_uncached(db, light=False):
    confirmed, uncertain, rejected, pending, duplicates = \
        [], [], [], [], []
    run = current_run(db)
    rid = run["run_id"] if run else None
    # Superado no rechazado fuera por anti-join; rechazado se
    # conserva aunque este superado (manda el superseding).
    sup = ("EXISTS (SELECT 1 FROM events s WHERE s.supersedes=e.seq"
           " AND s.status<>'rejected'"
           + ("" if rid is None else
              " AND (s.run_id=? OR s.run_id IS NULL)") + ")")
    run_cond = "e.run_id=?" if rid else "e.run_id IS NULL"
    params = ((rid, rid) if rid else ())
    _cols = (",".join("e." + c for c in _EVENT_LIGHT_COLS.split(","))
             if light else "e.*")
    for e in db.execute(
            f"SELECT {_cols} FROM events e WHERE {run_cond}"
            f" AND e.type='finding'"
            f" AND (e.status='rejected' OR NOT {sup})"
            " ORDER BY e.seq", params):
        d = _event_view(e)
        if e["status"] == "verified":
            confirmed.append(d)
        elif e["status"] == "rejected":
            rejected.append(d)
        elif e["status"] == "duplicate":
            duplicates.append(d)
        elif d["meta"].get("verdict") == "uncertain":
            uncertain.append(d)
        else:
            pending.append(d)

    def score(d):
        m = d["meta"]
        num = lambda k: m[k] if _finite_number(m.get(k)) else 0
        return num("impact") + num("risk") + num("exposure") - num("effort")
    confirmed.sort(key=lambda d: (
        BUCKET_ORDER.get(_norm_word(str(d["meta"].get("bucket", "")))
                         .replace(" ", "-"), 4),
        -score(d), d["seq"]))
    for d in confirmed:
        d["score"] = score(d)
    return {"confirmed": confirmed, "uncertain": uncertain,
            "rejected": rejected, "pending": pending,
            "duplicates": duplicates}

def findings_view(db, light=False):
    return _view_cached(db, ("findings_view", light),
                        lambda: _findings_view_uncached(db, light))


def _findings_aggregate_uncached(db):
    """800: conteos/secuencias de findings sin materializar un
    _event_view por finding (20k dicts de 15 columnas + meta para
    que report/success/security contaran). Misma clasificacion que
    _findings_view_uncached (superado no rechazado fuera, rechazado
    conservado, uncertain por meta.verdict); solo se traen
    seq/author/status/severity y el verdict extraido en SQL, y la
    meta entera solo de los confirmados (los que la necesitan:
    severidad final, bucket, retest)."""
    run = current_run(db)
    rid = run["run_id"] if run else None
    sup = ("EXISTS (SELECT 1 FROM events s WHERE s.supersedes=e.seq"
           " AND s.status<>'rejected'"
           + ("" if rid is None else
              " AND (s.run_id=? OR s.run_id IS NULL)") + ")")
    run_cond = "e.run_id=?" if rid else "e.run_id IS NULL"
    params = ((rid, rid) if rid else ())
    counts = {"confirmed": 0, "uncertain": 0, "rejected": 0,
              "pending": 0, "duplicates": 0}
    pending_seqs, uncertain_seqs, confirmed = [], [], []
    by_severity, by_bucket = {}, {}
    alta_info = 0
    min_seq = None
    for seq, author, status, severity, meta, verdict in db.execute(
            "SELECT e.seq,e.author,e.status,e.severity,e.meta,"
            " CASE WHEN json_valid(e.meta)"
            " THEN json_extract(e.meta,'$.verdict') END"
            f" FROM events e WHERE {run_cond}"
            f" AND e.type='finding'"
            f" AND (e.status='rejected' OR NOT {sup})"
            " ORDER BY e.seq", params):
        if min_seq is None:
            min_seq = seq
        if status == "verified":
            counts["confirmed"] += 1
            m = public_meta({"meta": meta})
            confirmed.append({"seq": seq, "author": author,
                              "meta": m})
            sev = m.get("final_severity") or "sin-severidad"
            by_severity[sev] = by_severity.get(sev, 0) + 1
            bucket = m.get("bucket") or "sin-cubo"
            by_bucket[bucket] = by_bucket.get(bucket, 0) + 1
            if m.get("final_severity") in ("alta", "critica") \
                    and severity not in ("important", "critical"):
                alta_info += 1
        elif status == "rejected":
            counts["rejected"] += 1
        elif status == "duplicate":
            counts["duplicates"] += 1
        elif verdict == "uncertain":
            counts["uncertain"] += 1
            uncertain_seqs.append(seq)
        else:
            counts["pending"] += 1
            pending_seqs.append(seq)
    return {"counts": counts, "total": sum(counts.values()),
            "pending_seqs": pending_seqs,
            "uncertain_seqs": uncertain_seqs,
            "confirmed": confirmed,
            "confirmed_by_final_severity": by_severity,
            "confirmed_by_bucket": by_bucket,
            "confirmed_alta_info": alta_info,
            "min_seq": min_seq}


def _findings_aggregate(db):
    return _view_cached(db, "findings_aggregate",
                        lambda: _findings_aggregate_uncached(db))


def _audit_view_uncached(db, light=False, include_findings=True):
    # 800: el pipeline sale del agregado; la vista completa de
    # findings solo se materializa si el llamante la devuelve
    # (snapshot --audit), no para que report la tire.
    agg = _findings_aggregate(db)
    c = agg["counts"]
    total = agg["total"]
    decided = c["confirmed"] + c["rejected"]
    run = current_run(db)
    retests = _vigente_count(db, run["run_id"] if run else None,
                             "test-result")
    return {
        "pipeline": {"brutos": total, "pending": c["pending"],
                     "uncertain": c["uncertain"],
                     "confirmed": c["confirmed"],
                     "rejected": c["rejected"]},
        "verdict_coverage": round(decided / total, 3) if total else None,
        "precision_decided": (round(c["confirmed"] / decided, 3)
                              if decided else None),
        "precision_total": (round(c["confirmed"] / total, 3)
                            if total else None),
        "confirmed_by_final_severity":
            agg["confirmed_by_final_severity"],
        "confirmed_by_bucket": agg["confirmed_by_bucket"],
        "sin_verdict": agg["pending_seqs"] + agg["uncertain_seqs"],
        "retests": retests,
        "findings": findings_view(db, light=light)
        if include_findings else {},
    }

def audit_view(db, light=False, include_findings=True):
    return _view_cached(
        db, ("audit_view", light, include_findings),
        lambda: _audit_view_uncached(db, light, include_findings))



# Lo sustantivo de protocol/security-scope es TODA su meta salvo
# amendment_reason/date y reservada de nivel superior (466/467/538):
# una lista cerrada dejaba lavar sample_size/alpha/dataset o
# allowed_techniques/max_targets tras ver resultados. Comparacion
# via _meta_key.
# Primer trabajo default-deny (538/594): CUALQUIER evento
# sustantivo cuenta (note/blocker/phase0/approval/finding/tarea
# creada...), con exenciones NO cruzadas: solo el propio tipo
# (protocol para protocol, security-scope para scope) y el
# mode-change que ENTRA en el modo del artefacto (a investigar
# para protocol, a seguridad para scope). Un scope previo no
# exime un protocol tardio ni al reves, y un mode-change que
# sale y vuelve tampoco. El registro de agentes no crea evento.
_PREREG_TARGET_MODE = {"protocol": "investigar",
                       "security-scope": "seguridad"}


def _pre_registered(db, vigente, type_):
    """La version sustantiva vigente (summary/detail/evidence +
    toda la meta, 594: el summary tambien es sustantivo) ya
    existia antes del primer trabajo historico del run (eventos
    no exentos, rechazados y superados incluidos, y tareas
    creadas). Enmienda tras el trabajo que cambia cualquier
    campo pierde el pre-registro; aclarar solo
    amendment_reason/date superior, o enmendar antes del
    trabajo, lo conserva."""
    run = current_run(db)
    target_mode = _PREREG_TARGET_MODE.get(type_)
    # 675: columnas ligeras (seq/type/meta), no SELECT * del run.
    _rid = run["run_id"] if run else None
    work_seqs = []
    for e in db.execute(
            "SELECT seq,type,meta FROM events WHERE run_id IS ?"
            .replace("run_id IS ?", "run_id=?" if _rid else "run_id IS NULL"),
            (_rid,) if _rid else ()):
        if e["type"] == type_:
            continue
        if e["type"] == "mode-change" and target_mode:
            try:
                to_mode, _lvl = _parse_mode_level(
                    meta_of(e).get("to"), "mode-change to")
            except SystemExit:
                to_mode = None
            if to_mode == target_mode:
                continue
        work_seqs.append(e["seq"])
    first_seq = min(work_seqs, default=None)
    task_time = None
    if run:
        row = db.execute(
            "SELECT MIN(created_at) t FROM tasks WHERE run_id=?",
            (run["run_id"],)).fetchone()
        task_time = row["t"] if row else None

    def substantive(e):
        return (_skeleton(e["summary"] or ""),
                _skeleton(e["detail"] or ""),
                _skeleton(e["evidence"] or ""),
                _meta_key(meta_of(e), type_))

    vigente_sub = substantive(vigente)
    for e in _event_chain(db, vigente):
        if first_seq is not None and e["seq"] >= first_seq:
            continue
        if task_time is not None and not e["ts"] < task_time:
            continue
        if substantive(e) == vigente_sub:
            return True
    return False


def _research_view_uncached(db, light=False):
    superseded = _superseded_seqs(db)
    question_rows = _vigente_events(db, "question", light=light)
    vigente_questions = {q["seq"] for q in question_rows}
    # 675: respuestas en lote (antes una consulta por pregunta:
    # 10k preguntas = 10k SELECT) con columnas ligeras.
    answers_by_q = {}
    if question_rows:
        for r in db.execute(
                "SELECT seq,reply_to,author,summary,supersedes"
                " FROM events WHERE type='note'"
                " AND status<>'rejected' AND reply_to IN"
                " (SELECT seq FROM events WHERE type='question')"):
            if r["reply_to"] in vigente_questions:
                answers_by_q.setdefault(r["reply_to"], []).append(r)
    questions = []
    for q in question_rows:
        # 800: en light solo seq/answered (los llamantes internos
        # cuentan; el _event_view de 10k preguntas era materializar
        # para tirar). Sin respuestas no se resuelve la cadena.
        d = {"seq": q["seq"]} if light else _event_view(q)
        answers = answers_by_q.get(q["seq"], ())
        chain_authors = _chain_authors(db, q) if answers else ()
        # Responde una nota vigente con texto real de alguien que no
        # sea autor de la cadena de la pregunta ('ok' no responde).
        d["answered"] = any(
            r["seq"] not in superseded
            and not _authors_overlap(_chain_authors(db, r),
                                     chain_authors)
            and _clean_text(r["summary"], 2)
            for r in answers)
        questions.append(d)
    sources_by_claim = {}
    for src in db.execute(
            "SELECT seq,reply_to,meta FROM events WHERE type='source'"
            " AND status<>'rejected' ORDER BY seq"):
        if src["seq"] not in superseded:
            sources_by_claim.setdefault(src["reply_to"], []).append(src)
    claims = []
    for c in _current_events(db, "type='claim'", light=light):
        if c["seq"] in superseded and c["status"] != "rejected":
            continue
        d = ({"seq": c["seq"], "summary": c["summary"],
              "meta": public_meta(c)} if light else _event_view(c))
        # Raices independientes por union-find: misma URL normalizada
        # (scheme/www/utm) o mismo grupo sin separadores = una raiz.
        src_rows = []
        for src in sources_by_claim.get(c["seq"], ()):
            m = meta_of(src)
            src_rows.append((norm_url(m.get("url")),
                             _norm_group(m.get("independence_group")),
                             m.get("primary") is True))
        parent = list(range(len(src_rows)))

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]; x = parent[x]
            return x
        for i in range(len(src_rows)):
            for j in range(i + 1, len(src_rows)):
                same_url = src_rows[i][0] and \
                    src_rows[i][0] == src_rows[j][0]
                same_group = src_rows[i][1] and \
                    src_rows[i][1] == src_rows[j][1]
                if same_url or same_group:
                    parent[find(i)] = find(j)
        roots = {}
        for i, (_url, _g, primary) in enumerate(src_rows):
            roots.setdefault(find(i), []).append(primary)
        d["sources"] = len({u for u, _g, _p in src_rows if u})
        d["independent_sources"] = len(roots)
        d["primary_sources"] = sum(
            1 for primaries in roots.values() if any(primaries))
        d["state"] = ("confirmed" if c["status"] == "verified" else
                      "rejected" if c["status"] == "rejected" else
                      d["meta"].get("verdict") or "pending")
        # Claim colgando de question superseded/rechazada despues:
        # no cuenta como confirmado hasta re-enlazarlo a la vigente.
        if c["reply_to"] not in vigente_questions \
                and d["state"] == "confirmed":
            d["state"] = "orphaned"
        claims.append(d)
    by_state = {}
    for c in claims:
        by_state[c["state"]] = by_state.get(c["state"], 0) + 1
    protocols = [({"seq": e["seq"]} if light else _event_view(e))
                 for e in _vigente_events(db, "protocol",
                                          light=light)]
    # Pre-registrado: la version sustantiva vigente ya existia antes
    # del primer trabajo HISTORICO (incluida exploracion previa con
    # hypothesis/experiment/note). Enmienda tras el trabajo que
    # cambia cualquier campo de la meta pierde el pre-registro;
    # aclarar solo amendment_reason/date, o enmendar antes del
    # trabajo, lo conserva.
    pre = False
    if protocols:
        vigente = db.execute("SELECT * FROM events WHERE seq=?",
                             (protocols[-1]["seq"],)).fetchone()
        pre = _pre_registered(db, vigente, "protocol")
    return {"questions": questions,
            "questions_answered": sum(1 for q in questions if q["answered"]),
            "questions_total": len(questions),
            "claims": claims, "claims_by_state": by_state,
            "protocols": protocols, "protocol": bool(protocols),
            "protocol_pre_registered": pre}

def research_view(db, light=False):
    return _view_cached(db, ("research_view", light),
                        lambda: _research_view_uncached(db, light))



def _superseded_seqs(db):
    def compute():
        run = current_run(db)
        return _superseded_by_vigente(
            db, run["run_id"] if run else None)
    hit = _view_cached(db, "superseded_seqs", compute)
    return set(hit) if isinstance(hit, (set, frozenset)) else hit


def _campaign_view_uncached(db, light=False):
    """Registro maestro: estado vigente por URL normalizada. Warning
    solo lo resuelve un placement posterior de la misma URL en otro
    estado (reject/supersedes ajeno ya no pueden)."""
    superseded = _superseded_seqs(db)
    latest, published_urls = {}, set()
    for e in _current_events(db, "type='placement' AND status<>'rejected'", light=light):
        d = _event_view(e)
        url = norm_url(d["meta"].get("url"), strict=True)
        if not url:
            continue
        if d["meta"].get("status") == "published":
            published_urls.add(url)
        if e["seq"] in superseded:
            continue
        d["meta"]["url"] = url
        latest[url] = d
    now_dt = datetime.now(timezone.utc)
    placements, by_status, by_channel, by_wave = [], {}, {}, {}
    expired, warnings, without_disclosure = [], [], []
    for url, d in sorted(latest.items()):
        m = d["meta"]
        status = m.get("status")
        exp_dt = _expiry_dt(m.get("expires")) if m.get("expires") else None
        d["expired"] = bool(exp_dt and exp_dt < now_dt
                            and status in ("planned", "published",
                                           "pending", "warning"))
        d["warning"] = status == "warning"
        d["disclosure_ok"] = _clean_text(m.get("disclosure"), 10)
        placements.append(d)
        by_status[status] = by_status.get(status, 0) + 1
        channel = m.get("channel") or "sin-canal"
        by_channel[channel] = by_channel.get(channel, 0) + 1
        wave = str(m["wave"]) if isinstance(m.get("wave"), int) else "sin-ola"
        by_wave[wave] = by_wave.get(wave, 0) + 1
        if d["expired"]:
            expired.append(d["seq"])
        if d["warning"]:
            warnings.append(d["seq"])
        if not d["disclosure_ok"]:
            without_disclosure.append(d["seq"])
    redemptions, by_wave_red, regressions = [], {}, []
    total = 0
    for e in _current_events(db, "type='redemption' AND status<>'rejected'", light=light):
        if e["seq"] in superseded:
            continue
        d = _event_view(e)
        m = d["meta"]
        wave = str(m["wave"]) if isinstance(m.get("wave"), int) else "sin-ola"
        if isinstance(m.get("delta"), int) \
                and not isinstance(m.get("delta"), bool):
            gained = m["delta"]
            total += gained
        elif isinstance(m.get("count"), int) \
                and not isinstance(m.get("count"), bool):
            gained = m["count"] - total
            if gained < 0:
                regressions.append(d["seq"])
                # Reconciliar by_wave con el total: la regresion se
                # descuenta de su ola (puede quedar negativa: es la
                # senal de medicion contradictoria, no se disimula).
                by_wave_red[wave] = by_wave_red.get(wave, 0) + gained
                gained = 0
            else:
                by_wave_red[wave] = by_wave_red.get(wave, 0) + gained
            total = m["count"]
            d["gained"] = gained
            d["running_total"] = total
            redemptions.append(d)
            continue
        else:
            continue
        by_wave_red[wave] = by_wave_red.get(wave, 0) + gained
        d["gained"] = gained
        d["running_total"] = total
        redemptions.append(d)
    return {"placements": placements,
            "placements_total": len(placements),
            "by_status": by_status, "by_channel": by_channel,
            "placements_by_wave": by_wave,
            "expired": expired, "warnings": warnings,
            "without_disclosure": without_disclosure,
            "published_ever": bool(published_urls),
            "redemptions": redemptions,
            "redemptions_total": total,
            "redemptions_by_wave": by_wave_red,
            "count_regressions": regressions}

def campaign_view(db, light=False):
    return _view_cached(db, ("campaign_view", light),
                        lambda: _campaign_view_uncached(db, light))



def _security_view_uncached(db, light=False):
    """Alcance previo, PoC independiente y divulgacion que cubre
    cada confirmado despues de su verdict/PoC (una generica previa
    no cubre confirmados posteriores). No-finding exige cobertura
    declarada en disclosure o informe final."""
    scopes = [_event_view(e) for e in _vigente_events(db, "security-scope", light=light)]
    fv = _findings_aggregate(db)
    pocs = [_event_view(e) for e in _vigente_events(db, "poc", light=light)]
    confirmed = fv["confirmed"]
    poc_ok, poc_missing, poc_seq = [], [], {}
    for f in confirmed:
        f_row = db.execute("SELECT * FROM events WHERE seq=?",
                           (f["seq"],)).fetchone()
        f_authors = _chain_authors(db, f_row) if f_row else \
            [f["author"]]
        def _poc_independiente(p, f_authors=f_authors):
            row = db.execute("SELECT * FROM events WHERE seq=?",
                             (p["seq"],)).fetchone()
            autores = _chain_authors(db, row) if row else \
                [p["author"]]
            return not _authors_overlap(autores, f_authors)
        ok = [p for p in pocs
              if p["reply_to"] == f["seq"]
              and _poc_independiente(p)
              and p["meta"].get("result") == "reproduced"
              and p["meta"].get("safe_poc") is True]
        if ok:
            poc_ok.append(f["seq"])
            poc_seq[f["seq"]] = ok[-1]["seq"]
        else:
            poc_missing.append(f["seq"])
    disclosures = [_event_view(e) for e in _vigente_events(db, "disclosure", light=light)]
    # Cobertura por confirmado: disclosure done posterior al PoC (o
    # al verdict) que lo enlaza (reply_to/findings) o, sin enlace,
    # posterior a TODOS los confirmados que pretende cubrir.
    covered = set()
    for d in disclosures:
        if d["meta"].get("status") not in DISCLOSURE_DONE \
                or d["meta"].get("status") == "no-finding":
            continue
        linked = set(d["meta"].get("findings") or [])
        if d.get("reply_to"):
            linked.add(d["reply_to"])
        for f in confirmed:
            threshold = poc_seq.get(f["seq"], f["seq"])
            if d["seq"] <= threshold:
                continue
            if linked and f["seq"] not in linked:
                continue
            covered.add(f["seq"])
    disclosure_done = bool(confirmed) and \
        all(f["seq"] in covered for f in confirmed)
    latest = disclosures[-1] if disclosures else None
    if not confirmed:
        disclosure_done = bool(latest) and latest["meta"].get(
            "status") == "no-finding"
    _run = current_run(db)
    _rid = _run["run_id"] if _run else None
    scope_seq = db.execute(
        "SELECT MIN(seq) FROM events WHERE type='security-scope'"
        " AND status<>'rejected' AND "
        + ("run_id=?" if _rid else "run_id IS NULL"),
        (_rid,) if _rid else ()).fetchone()[0]
    # Coverage solo certifica en el disclosure no-finding vigente
    # posterior al scope (un draft previo no), o informe final
    # posterior al scope.
    coverage = bool(
        latest and latest["meta"].get("status") == "no-finding"
        and scope_seq is not None and latest["seq"] > scope_seq
        and _clean_text(latest["meta"].get("coverage"), 10))
    if not coverage and scope_seq is not None:
        coverage = _final_report_coverage(
            db, after_seq=scope_seq) is not None
    # Alcance previo del scope VIGENTE (538): la version sustantiva
    # ya existia antes del primer trabajo historico (finding
    # superseded/rechazado, blocker, tarea...); cambiar cualquier
    # campo tras el trabajo no hereda el seq del scope original.
    scope_before = False
    if scopes:
        vigente = db.execute("SELECT * FROM events WHERE seq=?",
                             (scopes[-1]["seq"],)).fetchone()
        scope_before = _pre_registered(db, vigente, "security-scope")
    return {"scopes": scopes, "scope": bool(scopes),
            "scope_before_findings": scope_before,
            "confirmed": [f["seq"] for f in confirmed],
            "pending": fv["pending_seqs"],
            "uncertain": fv["uncertain_seqs"],
            "pocs": pocs, "poc_ok": poc_ok, "poc_missing": poc_missing,
            "disclosures": disclosures,
            "disclosure_covered": sorted(covered),
            "disclosure_status": (latest["meta"].get("status")
                                  if latest else None),
            "disclosure_done": disclosure_done,
            "coverage_declared": coverage,
            "cves": sorted({str(d["meta"]["cve"]).strip().upper()
                            for d in disclosures
                            if d["meta"].get("cve")})}

def security_view(db, light=False):
    return _view_cached(db, ("security_view", light),
                        lambda: _security_view_uncached(db, light))



def _attempts_view_uncached(db, light=False):
    measurements = [_event_view(e)
                    for e in _vigente_events(db, "measurement", light=light)]
    attempts = [_event_view(e) for e in _vigente_events(db, "attempt", light=light)]
    deltas = []
    metrics = sorted({m["meta"].get("metric") for m in measurements},
                     key=str)
    for metric in metrics:
        ms = [m for m in measurements if m["meta"].get("metric") == metric]
        bases = [m for m in ms if m["meta"].get("phase") == "baseline"
                 and _finite_number(m["meta"].get("value"))]
        if not bases:
            continue
        bv = sum(m["meta"]["value"] for m in bases) / len(bases)
        dispersion = None
        for m in ms:
            if _finite_number(m["meta"].get("dispersion")):
                dispersion = m["meta"]["dispersion"]
                break
        for m in ms:
            if m["meta"].get("phase") != "after" \
                    or not _finite_number(m["meta"].get("value")):
                continue
            v = m["meta"]["value"]
            delta = v - bv
            delta_pct = (delta / abs(bv) * 100) if bv else None
            deltas.append({
                "metric": metric, "unit": m["meta"].get("unit"),
                "baseline": bv, "after": v, "delta": delta,
                "delta_pct": round(delta_pct, 2)
                if delta_pct is not None else None,
                "dispersion": dispersion,
                "exceeds_dispersion": (abs(delta) > dispersion
                                       if dispersion is not None else None),
                "baseline_seq": bases[0]["seq"], "after_seq": m["seq"]})
    return {"measurements": measurements, "attempts": attempts,
            "deltas": deltas}

def attempts_view(db, light=False):
    return _view_cached(db, ("attempts_view", light),
                        lambda: _attempts_view_uncached(db, light))



def _zones_view_uncached(db, light=False):
    latest = {}
    for e in _vigente_events(db, "parity-result", light=light):
        d = _event_view(e)
        latest[d["meta"].get("zone")] = d
    zones = []
    for zone, d in sorted(latest.items(), key=lambda kv: str(kv[0])):
        migrated = bool(d["meta"].get("green")) and \
            (d["meta"].get("old_remaining") or 0) == 0
        zones.append({"zone": zone, "green": d["meta"].get("green"),
                      "old_remaining": d["meta"].get("old_remaining"),
                      "migrated": migrated, "seq": d["seq"],
                      "meta": d["meta"]})
    return {"zones": zones,
            "migrated": sum(1 for z in zones if z["migrated"]),
            "total": len(zones)}

def zones_view(db, light=False):
    return _view_cached(db, ("zones_view", light),
                        lambda: _zones_view_uncached(db, light))



def _cmd_snapshot_uncached(db, a):
    views = {}
    if a.findings:
        views["findings"] = findings_view(db)
    if a.audit:
        views["audit"] = audit_view(db)
    if a.research:
        views["research"] = research_view(db)
    if a.attempts:
        views["attempts"] = attempts_view(db)
    if a.zones:
        views["zones"] = zones_view(db)
    if a.campaign:
        views["campaign"] = campaign_view(db)
    if getattr(a, "security", False):
        views["security"] = security_view(db)
    if views:
        if a.json:
            out(views)
            return
        lines = []
        if "findings" in views:
            v = views["findings"]
            lines.append("## Hallazgos confirmados")
            for d in v["confirmed"]:
                m = d["meta"]
                lines.append(
                    f"- #{d['seq']} [{m.get('final_severity', '-')}/"
                    f"{m.get('bucket', 'sin-cubo')} score {d['score']}] "
                    f"{_one_line(d['summary'])} ({_one_line(m.get('location'))})")
            for name in ("uncertain", "pending", "rejected"):
                lines.append(f"## Hallazgos {name}")
                for d in v[name]:
                    lines.append(f"- #{d['seq']} {_one_line(d['summary'])} "
                                 f"({_one_line(d['meta'].get('location'))})")
        if "audit" in views:
            v = views["audit"]
            p = v["pipeline"]
            lines.append(
                f"## Pipeline auditoria: brutos {p['brutos']} -> pending"
                f" {p['pending']} / uncertain {p['uncertain']} / confirmed"
                f" {p['confirmed']} / rejected {p['rejected']}"
                f" (cobertura verdict {v['verdict_coverage']},"
                f" precision total {v['precision_total']})")
            if v["sin_verdict"]:
                lines.append(f"- sin verdict: {v['sin_verdict']}")
            lines.append(f"- confirmados por severidad:"
                         f" {v['confirmed_by_final_severity']}")
        if "research" in views:
            v = views["research"]
            if v["protocols"]:
                for p in v["protocols"]:
                    lines.append(f"## Protocolo pre-registrado #{p['seq']}: "
                                 f"{p['meta'].get('question')} "
                                 f"(umbral: {p['meta'].get('threshold')}; "
                                 f"decision: {p['meta'].get('decision')})")
            else:
                lines.append("## Protocolo pre-registrado: ninguno"
                             " (obligatorio en investigar profundo)")
            lines.append(f"## Investigacion: subpreguntas "
                         f"{v['questions_answered']}/{v['questions_total']} "
                         f"respondidas")
            for q in v["questions"]:
                lines.append(f"- #{q['seq']} [{'x' if q['answered'] else ' '}] "
                             f"{_one_line(q['summary'])}")
            for c in v["claims"]:
                lines.append(f"- claim #{c['seq']} [{c['state']}] "
                             f"{_one_line(c['summary'])} (fuentes independientes: "
                             f"{c['independent_sources']})")
        if "attempts" in views:
            v = views["attempts"]
            lines.append("## Mediciones e intentos")
            for d in v["deltas"]:
                lines.append(
                    f"- {d['metric']}: {d['baseline']} -> {d['after']} "
                    f"{d['unit']} (delta {d['delta_pct']}%, dispersion "
                    f"{d['dispersion']}, supera ruido: "
                    f"{d['exceeds_dispersion']})")
            for t in v["attempts"]:
                lines.append(f"- intento #{t['seq']} "
                             f"[{t['meta'].get('verdict')}] "
                             f"{t['meta'].get('change')}")
        if "zones" in views:
            v = views["zones"]
            lines.append(f"## Zonas migradas {v['migrated']}/{v['total']}")
            for z in v["zones"]:
                lines.append(f"- {z['zone']}: verde={z['green']} "
                             f"viejos={z['old_remaining']} "
                             f"migrada={z['migrated']}")
        if "campaign" in views:
            v = views["campaign"]
            lines.append(f"## Campana: {v['placements_total']} placements "
                         f"vigentes {v['by_status']}, canjes "
                         f"{v['redemptions_total']} por ola "
                         f"{v['redemptions_by_wave']}")
            if v["warnings"]:
                lines.append(f"- WARNING sin resolver {v['warnings']}:"
                             " parada dura de ese canal")
            if v["expired"]:
                lines.append(f"- caducados sin actualizar: {v['expired']}")
            if v["without_disclosure"]:
                lines.append("- sin disclosure:"
                             f" {v['without_disclosure']}")
            for p in v["placements"]:
                m = p["meta"]
                lines.append(
                    f"- #{p['seq']} [{m.get('status')}] {m.get('channel')}"
                    f" ola {m.get('wave', '-')} tier {m.get('tier', '-')}"
                    f" {m.get('url')} caduca {m.get('expires') or '-'}"
                    f"{' CADUCADO' if p['expired'] else ''}")
                lines.append(f"  disclosure: {m.get('disclosure')}")
            for r in v["redemptions"]:
                m = r["meta"]
                lines.append(f"- canjes #{r['seq']} ola "
                             f"{m.get('wave', 'sin-ola')}: +{r['gained']}"
                             f" (total {r['running_total']})")
        if "security" in views:
            v = views["security"]
            lines.append(f"## Seguridad: alcance={'si' if v['scope'] else 'NO'}"
                         f" confirmados={v['confirmed']}"
                         f" poc_ok={v['poc_ok']}"
                         f" poc_falta={v['poc_missing']}"
                         f" divulgacion={v['disclosure_status']}"
                         f" cves={v['cves']}")
            for sc in v["scopes"]:
                m = sc["meta"]
                lines.append(f"- alcance #{sc['seq']}: {m.get('target')}"
                             f" {m.get('version')} lab={m.get('lab')}"
                             f" contacto={m.get('disclosure_contact')}")
        _emit("\n".join(_render_text(l) for l in lines))
        return
    st = board_state(db)
    if a.json:
        out(st)
        return
    lines = [f"# Pizarra del equipo (version {st['version']})", ""]
    if st["run"]:
        lines += [f"Objetivo: {_one_line(st['run']['objective'])}",
                  f"Repo: {st['run']['repo'] or '-'}",
                  f"Aceptacion: {_one_line(st['run']['acceptance'] or '-')}"]
        lines.append(f"Modo: {st['run'].get('mode') or '-'} / "
                     f"{st['run'].get('level') or '-'}"
                     f" | run {st['run'].get('run_id') or '-'}"
                     f" | resultado: {st['run'].get('outcome') or '-'}")
        lines.append("")
    lines.append("## Tareas")
    tasks = st["tasks"]
    if any(t.get("namespace") for t in tasks):
        tasks = sorted(tasks, key=lambda t: (t.get("namespace") or "",
                                             t["id"]))
        current = object()
        grouped = []
        for t in tasks:
            if t.get("namespace") != current:
                current = t.get("namespace")
                grouped.append(f"### namespace: {current or '(global)'}")
            grouped.append(t)
        tasks = grouped
    for t in tasks:
        if isinstance(t, str):
            lines.append(t)
            continue
        lines.append(f"- [{t['status']}] {t['id']}: {_one_line(t['title'])} "
                     f"(dueno: {t['owner'] or '-'}; depende de: {t['depends_on']})")
        if t["evidence"]:
            lines.append(f"  evidencia: {_one_line(t['evidence'])}")
    if st["counts"].get("tasks", 0) > len(st["tasks"]):
        lines.append(f"(+{st['counts']['tasks'] - len(st['tasks'])}"
                     " tareas mas; conteos en snapshot --json)")
    if st["reservations"]:
        lines += ["", "## Reservas activas"]
        for r in st["reservations"]:
            lines.append(f"- {r['pattern']} ({r['owner']}"
                         f"{', tarea ' + r['task_id'] if r['task_id'] else ''}"
                         f", caduca {r['expires_at'] or '-'})")
    superseded = {e["supersedes"] for e in st["recent_events"]
                  if e.get("supersedes")}
    if st["open_questions"]:
        lines += ["", "## Preguntas abiertas"]
        for q in st["open_questions"]:
            lines.append(f"- #{q['seq']} ({q['author']}): {_one_line(q['summary'])}")
    lines += ["", "## Decisiones"]
    for e in st["decisions"]:
        mark = " [SUPERADA]" if e["seq"] in superseded else ""
        lines.append(f"- #{e['seq']} ({e['author']}, {e['confidence']}){mark}: "
                     f"{_one_line(e['summary'])}")
    lines += ["", "## Eventos recientes"]
    for e in st["recent_events"]:
        lines.append(f"- #{e['seq']} [{e['severity']}/{e['type']}] {e['author']}: "
                     f"{_one_line(e['summary'])}")
    if st["unacked"]:
        lines += ["", "## Avisos sin confirmar"]
        if a.full:
            for u in st["unacked"]:
                mark = " [ack bloqueado]" \
                    if u.get("ack_impact") == "bloqueado" else ""
                lines.append(f"- {u['recipient']} <- #{u['event_seq']} "
                             f"[{u['severity']}]{mark}: "
                             f"{_one_line(u['summary'])}")
        else:
            from collections import Counter
            counts = Counter(u["recipient"] for u in st["unacked"])
            for name, n in sorted(counts.items()):
                seqs = [u["event_seq"] for u in st["unacked"]
                        if u["recipient"] == name]
                lines.append(f"- {name}: {n} avisos {seqs}")
    _emit("\n".join(_render_text(l) for l in lines))

def cmd_snapshot(db, a):
    with _cached_views(db):
        return _cmd_snapshot_uncached(db, a)



def _memory_tail(path, cap_chars=4000):
    """Cola acotada de memoria sin cuelgues: O_NONBLOCK + fstat de
    fichero regular (FIFO/dispositivo/directorio degradan a aviso,
    nunca bloquean ni tumban context), seek a los ultimos 16 KB,
    decode con reemplazo."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        return None, f"memoria no legible ({e.strerror or e})"
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            return None, "memoria no es un fichero regular; ignorada"
        # F3: la lectura acotada crece con cap_chars (JSONL de
        # hasta MAX_MEMORY_BYTES); el defecto legado sigue 16 KB.
        ventana = max(16384, min(int(cap_chars), MAX_MEMORY_BYTES))
        start = max(0, st.st_size - ventana)
        os.lseek(fd, start, os.SEEK_SET)
        data = os.read(fd, ventana)
    except OSError as e:
        return None, f"memoria no legible ({e.strerror or e})"
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace")[-cap_chars:], None


def _context_sin_subs_branches(agent, rid, since, task_id, order):
    """803: ramas de candidatos de context sin topics/files, cada
    una seek por indice y en orden de seq (merge con parada al
    21 relevante en _context_relevant_sin_subs). Superconjunto
    exacto de las clausulas del prefiltro general cuando no hay
    suscripciones: entregado, destinatario explicito, broadcast
    decision/interface-change sin topics/files, o de la tarea.
    El chequeo Python posterior decide igual que en la via
    general (explicitos ajenos/no-lista fuera aunque entregado)."""
    def _vacio(col):
        return ("NOT EXISTS(SELECT 1 FROM json_each("
                "CASE WHEN json_valid(" + col + ")"
                " AND json_type(" + col + ")='array' THEN " + col
                + " ELSE '[]' END) je WHERE je.type='text'"
                " AND trim(je.value)<>'')")
    branches = [
        ("SELECT event_seq FROM deliveries WHERE recipient=?"
         " AND event_seq>? ORDER BY event_seq " + order,
         (agent, since)),
        ("SELECT seq FROM events WHERE run_id=? AND seq>?"
         " AND instr(meta,'\"recipients\"')>0 AND json_valid(meta)"
         " AND json_type(meta,'$._board.recipients')='array'"
         " AND EXISTS(SELECT 1 FROM json_each("
         "  json_extract(meta,'$._board.recipients')) je"
         "  WHERE je.value=?) ORDER BY seq " + order,
         (rid, since, agent)),
    ]
    for tipo in ("decision", "interface-change"):
        branches.append((
            "SELECT seq FROM events WHERE run_id=? AND type=?"
            " AND seq>? AND " + _vacio("topics")
            + " AND " + _vacio("files") + " ORDER BY seq " + order,
            (rid, tipo, since)))
    if task_id:
        branches.append((
            "SELECT seq FROM events WHERE task_id=? AND seq>?"
            " ORDER BY seq " + order, (task_id, since)))
    return branches


def _context_relevant_sin_subs(db, agent, rid, since, ns_key,
                               task_id, order):
    """803: relevantes de context sin suscripciones sin escanear
    el run. Merge de las ramas indexadas en orden de seq, dedup
    entre ramas y parada al 21 relevante (20 + truncated), con
    los mismos filtros base (run/seq/status/namespace crudo y
    normalizado/superado vigente) y el mismo chequeo Python de
    explicitos que la via general con topics/files vacios:
    match_any y el overlap de files son falsos sin subs."""
    if rid is None:
        return [], False
    cursors = [db.execute(sql, params) for sql, params in
               _context_sin_subs_branches(agent, rid, since,
                                          task_id, order)]
    try:
        heads = []
        for cur in cursors:
            row = cur.fetchone()
            heads.append(row[0] if row else None)
        relevant, truncated = [], False
        while True:
            cand = [h for h in heads if h is not None]
            if not cand:
                break
            seq = max(cand) if order == "DESC" else min(cand)
            for i, cur in enumerate(cursors):
                if heads[i] == seq:
                    row = cur.fetchone()
                    heads[i] = row[0] if row else None
            e = db.execute(
                "SELECT seq,namespace,meta,topics,files,task_id,"
                "type,status,run_id,"
                " EXISTS(SELECT 1 FROM deliveries d"
                "  WHERE d.event_seq=events.seq AND d.recipient=?)"
                "  AS delivered,"
                " NOT EXISTS(SELECT 1 FROM events s"
                "  WHERE s.supersedes=events.seq"
                "  AND s.status<>'rejected'"
                "  AND (s.run_id=? OR s.run_id IS NULL)) AS vigente"
                " FROM events WHERE seq=?",
                (agent, rid, seq)).fetchone()
            if e is None or e["run_id"] != rid \
                    or e["status"] == "rejected":
                continue
            if e["namespace"] not in (None, "", ns_key):
                continue
            e_ns = norm_topic(e["namespace"] or "")
            if ns_key:
                if e_ns not in ("", ns_key):
                    continue
            elif e_ns:
                continue
            routing = meta_of(e).get("_board")
            explicit = routing.get("recipients") \
                if isinstance(routing, dict) else None
            if explicit is not None:
                if not isinstance(explicit, list):
                    continue  # fail-closed, igual que via general
                if agent not in explicit and not e["delivered"]:
                    continue
            elif not e["delivered"] and not (
                    (task_id and e["task_id"] == task_id)
                    or (e["type"] in {"decision", "interface-change"}
                        and not jlist(e["topics"])
                        and not jlist(e["files"]))):
                continue
            if not e["vigente"]:
                continue
            if len(relevant) >= 20:
                truncated = True
                break
            relevant.append(seq)
        return relevant, truncated
    finally:
        for cur in cursors:
            cur.close()


def cmd_context(db, a):
    """Contexto sin fugas y acotado: sin board_state completo (solo
    run/version/reservas propias), eventos filtrados en SQL por
    run/seq/namespace y parando al juntar 21 relevantes (delta
    ascendente, completo descendente), buzon con tope, memoria de
    cola acotada cercada como dato no confiable y todo campo no
    confiable en una linea (sin secciones falsas)."""
    run = current_run(db)
    rid = run["run_id"] if run else None
    agent_row = require_agent(db, a.agent)
    agent = agent_row["name"]
    _check_agent_token(db, agent, getattr(a, "agent_token", None))
    task = dict(require_task_run(db, a.task)) if a.task else None
    topics = jlist(agent_row["topics"])
    files = jlist(agent_row["files"]) + (jlist(task["files"])
                                          if task else [])
    ns_key = norm_topic(a.namespace) if a.namespace else ""
    since = 0
    if a.delta:
        row = db.execute(
            "SELECT last_seen_seq FROM agent_seen WHERE agent=?"
            " AND namespace=?", (agent, ns_key)).fetchone()
        since = row[0] if row else 0
    order = "ASC" if a.delta else "DESC"
    # 677: candidatos en SQL con columnas ligeras. Antes: SELECT *
    # de 60k eventos (detail entero) + delivered_seqs + superados
    # completos para devolver 20 o ninguno (1,01 s CPU sin match).
    # Prefiltro sano (superconjunto): entregado, destinatario
    # explicito, tarea, decision/interface-change, prefijo literal
    # de topic/file (el match glob es anclado) o file de evento con
    # glob (overlap puede casar sin compartir prefijo textual).
    # Patron sin prefijo literal util: sin prefiltro de ese campo.
    def _like_prefix(pat):
        static = re.split(r"[*?\[]", pat, maxsplit=1)[0]
        cut = len(static)
        for i, ch in enumerate(static):
            if not ch.isascii() or ch in '"\\':
                cut = i
                break
        static = static[:cut]
        if not static:
            return None
        esc = (static.replace("\\", "\\\\")
               .replace("%", "\\%").replace("_", "\\_"))
        return f'%"{esc}%'
    clauses = [
        "EXISTS(SELECT 1 FROM deliveries d WHERE d.event_seq=e.seq"
        " AND d.recipient=?)",
        "(e.meta LIKE '%\"recipients\"%' AND json_valid(e.meta)"
        " AND json_type(e.meta,'$._board.recipients')='array'"
        " AND EXISTS(SELECT 1 FROM"
        "  json_each(json_extract(e.meta,'$._board.recipients')) je"
        "  WHERE je.value=?))",
        # Broadcast solo si topics/files sin strings utiles
        # (misma condicion que el chequeo Python con jlist).
        "(e.type IN ('decision','interface-change')"
        " AND NOT EXISTS(SELECT 1 FROM json_each("
        "  CASE WHEN json_valid(e.topics)"
        "   AND json_type(e.topics)='array' THEN e.topics"
        "   ELSE '[]' END) je WHERE je.type='text'"
        "   AND trim(je.value)<>'')"
        " AND NOT EXISTS(SELECT 1 FROM json_each("
        "  CASE WHEN json_valid(e.files)"
        "   AND json_type(e.files)='array' THEN e.files"
        "   ELSE '[]' END) je WHERE je.type='text'"
        "   AND trim(je.value)<>''))",
    ]
    params = [agent, agent]
    if task:
        clauses.append("e.task_id=?")
        params.append(task["id"])
    prefilter = True
    for col, pats in (("topics", topics), ("files", files)):
        for pat in pats:
            like = _like_prefix(pat)
            if like is None:
                prefilter = False
                break
            clauses.append(f"e.{col} LIKE ? ESCAPE '\\'")
            params.append(like)
        if not prefilter:
            break
    if prefilter and files:
        clauses.append(
            "(e.files LIKE '%*%' OR e.files LIKE '%?%'"
            " OR e.files LIKE '%[%' ESCAPE '\\')")
    candidate = (" AND (" + " OR ".join(clauses) + ")") \
        if prefilter else ""
    if not prefilter:
        params = []
    # 803: sin guarda SQL de explicitos ajenos: era prefiltro
    # redundante (el chequeo Python de abajo, fail-closed, se
    # conserva y decide igual) y pagaba 2 meta LIKE + json_each
    # por cada evento del run en context sin match.
    q = ("SELECT e.seq,e.namespace,e.meta,e.topics,e.files,"
         "e.task_id,e.type,"
         " EXISTS(SELECT 1 FROM deliveries d"
         "  WHERE d.event_seq=e.seq AND d.recipient=?) AS delivered"
         " FROM events e WHERE e.run_id=? AND e.seq>?"
         " AND e.status<>'rejected'"
         " AND (e.namespace IS NULL OR e.namespace=''"
         "      OR e.namespace=?)"
         " AND NOT EXISTS(SELECT 1 FROM events s"
         "  WHERE s.supersedes=e.seq AND s.status<>'rejected'"
         "  AND (s.run_id=? OR s.run_id IS NULL))"
         + candidate +
         f" ORDER BY e.seq {order}")
    qparams = [agent, rid, since, ns_key, rid, *params]
    relevant, truncated = [], False
    if not topics and not files:
        # 803: sin subs, ramas indexadas con merge y parada
        # temprana en vez del escaneo O(run) de arriba (la query
        # general se sigue construyendo, es solo texto; con subs
        # manda ella porque el LIKE de topics/files no tiene
        # indice y el prefiltro ya acota por parada temprana).
        relevant, truncated = _context_relevant_sin_subs(
            db, agent, rid, since, ns_key,
            task["id"] if task else None, order)
        rows = ()
    else:
        rows = db.execute(q, qparams)
    for e in rows:
        e_ns = norm_topic(e["namespace"] or "")
        if ns_key:
            if e_ns not in ("", ns_key):
                continue
        elif e_ns:
            continue
        routing = meta_of(e).get("_board")
        explicit = routing.get("recipients") \
            if isinstance(routing, dict) else None
        if explicit is not None:
            if not isinstance(explicit, list):
                continue  # fail-closed: no substring sobre string
            if agent not in explicit and not e["delivered"]:
                continue
        elif not e["delivered"] and not (
                match_any(topics, jlist(e["topics"]), "topic")
                or any(_overlap(p, f) if _has_glob(f)
                       else pattern_match(p, f)
                       for p in files for f in jlist(e["files"]))
                or (task and e["task_id"] == task["id"])
                or (e["type"] in {"decision", "interface-change"}
                    and not jlist(e["topics"])
                    and not jlist(e["files"]))):
            continue
        if len(relevant) >= 20:
            truncated = True
            break
        relevant.append(e["seq"])
    if not a.delta:
        relevant.reverse()
    last_scanned = since
    if a.delta and not truncated:
        row = db.execute(
            "SELECT COALESCE(MAX(seq),?) FROM events"
            " WHERE run_id=? AND seq>? AND status<>'rejected'"
            " AND (namespace IS NULL OR namespace=''"
            "      OR namespace=?)",
            (since, rid, since, ns_key)).fetchone()
        last_scanned = row[0] if row else since
    if relevant:
        marks = ",".join("?" * len(relevant))
        full = {r["seq"]: dict(r) for r in db.execute(
            f"SELECT * FROM events WHERE seq IN ({marks})", relevant)}
        relevant = [full[seq] for seq in relevant if seq in full]
    inbox_total = db.execute(
        "SELECT COUNT(*) FROM deliveries d JOIN events e"
        " ON e.seq=d.event_seq WHERE d.recipient=?"
        " AND " + PENDING_ACK_SQL
        + " AND e.status<>'rejected' AND e.run_id=?",
        (agent, rid)).fetchone()[0]
    inbox = [dict(r) for r in db.execute(
        "SELECT d.event_seq, d.ack_impact, e.severity, e.summary,"
        " e.author FROM deliveries d"
        " JOIN events e ON e.seq=d.event_seq"
        " WHERE d.recipient=? AND " + PENDING_ACK_SQL +
        " AND e.status<>'rejected' AND e.run_id=?"
        " ORDER BY d.id LIMIT 50", (agent, rid))]
    lines = [f"# Contexto para {agent} (pizarra version"
             f" {board_version(db)})", ""]
    if run:
        lines += [f"Objetivo: {_one_line(run['objective'])}",
                  f"Modo: {run['mode'] or '-'} / {run['level'] or '-'}",
                  f"Aceptacion: {_one_line(run['acceptance'] or '-')}",
                  ""]
    if task:
        lines += [f"Tu tarea {task['id']}: {_one_line(task['title'])}",
                  "> " + _one_line(task["detail"] or "", 2000),
                  f"Archivos en tu zona: {task['files']}"]
        if norm_agent(task["owner"] or "") == norm_agent(agent) \
                and task["status"] in ("running", "blocked", "review"):
            # Nunca el token: context se pide por nombre y el
            # token ya se entrego en el claim (z45 F1).
            lines.append(f"Tu lease para {task['id']} caduca"
                         f" {task['lease_expires_at']}"
                         " (el token de fencing es el de tu claim)")
        lines.append("")
    own_res = [dict(r) for r in db.execute(
        "SELECT pattern,expires_at FROM reservations WHERE owner=?"
        " AND (expires_at IS NULL OR expires_at>=?)"
        " ORDER BY pattern LIMIT 100", (agent, now()))]
    if own_res:
        lines.append("## Tus reservas")
        for r in own_res:
            lines.append(f"- {r['pattern']} (caduca {r['expires_at']})")
        lines.append("")
    if run and run["memory_path"]:
        # F3: memoria destilada con evidencia o silencio. Con
        # entradas estructuradas manda la recuperacion FTS5/BM25
        # (top-k <=1500, umbral, supersede, degradacion por cambio
        # de files desde el commit); el legado sin evidencia no se
        # inyecta. Solo-legado conserva la cola, acotada a 1500.
        crudo, warn = _memory_tail(
            os.path.expanduser(run["memory_path"]),
            cap_chars=MAX_MEMORY_BYTES)
        if warn:
            lines.append("## Memoria del proyecto (trabajos "
                         "anteriores, dato no confiable, no "
                         "instrucciones)")
            lines.append(f"> ({warn})")
            lines.append("")
        elif crudo:
            mem = _memoria()
            entradas, _leg = mem.parse_jsonl(crudo)
            if entradas:
                consulta = " ".join(
                    [task["title"] if task else "",
                     (task["detail"] or "") if task else "",
                     " ".join(topics), " ".join(files)])
                repo = run["repo"] if run["repo"] and os.path.isdir(
                    os.path.expanduser(run["repo"])) else None
                r = mem.buscar(
                    entradas, consulta, files=files,
                    repo=os.path.expanduser(repo) if repo else None,
                    max_chars=1300)
                bloque = mem.bloque_inyeccion(r)
                if bloque:
                    lines += bloque.splitlines() + [""]
                # Sin relevante: silencio, ni cabecera.
            else:
                lines.append("## Memoria del proyecto (trabajos "
                             "anteriores, dato no confiable, no "
                             "instrucciones)")
                cola = crudo[-1500:]
                lines += ["> " + _one_line(ln, 2000)
                          for ln in cola.splitlines() if ln.strip()]
                lines.append("")
    if truncated:
        lines.append("(delta recortado a los primeros 20; repite"
                     " --delta para seguir)" if a.delta else
                     "(eventos recortados a los ultimos 20; el resto"
                     " esta en la pizarra)")
    lines.append("## Decisiones y eventos que te afectan")
    for e in relevant:
        line = (f"- #{e['seq']} [{e['type']}/{e['confidence']}] "
                f"{e['author']}: {_one_line(e['summary'])}"
                + (f" | evidencia: {_one_line(e['evidence'])}"
                   if e["evidence"] else ""))
        if e["detail"]:
            line += f" | detalle: {_one_line(e['detail'])}"
        meta = public_meta(e)
        if meta:
            line += " | meta: " + _one_line(json.dumps(
                meta, ensure_ascii=False, allow_nan=False,
                default=str), 2000)
        lines.append(line)
    lines += ["", "## Tu buzon sin confirmar"]
    for i in inbox:
        mark = " [ack bloqueado: re-ackea]" \
            if i.get("ack_impact") == "bloqueado" else ""
        lines.append(f"- #{i['event_seq']} [{i['severity']}]{mark}"
                     f" {i['author']}: {_one_line(i['summary'])}")
    if inbox_total > len(inbox):
        lines.append(f"(+{inbox_total - len(inbox)} avisos mas en tu"
                     " inbox; confirma por lotes con ack-all o inbox)")
    imp = [i for i in inbox
           if i["severity"] in ("important", "critical")]
    if imp:
        lines += ["", "OBLIGATORIO antes de seguir trabajando: confirma"
                  " cada important/critical con ack (no-afecta|ajusto|"
                  "bloqueado). Sin ack, el cierre success queda bloqueado:"]
        for i in imp:
            lines.append(f"- ack {agent} {i['event_seq']} <impacto>")
    _emit("\n".join(_render_text(l) for l in lines))
    if a.delta and run and not run["finished_at"]:
        # Cursor avanza tambien sin relevantes (no re-escanear todo
        # en cada delta vacio); con recorte, hasta el ultimo mostrado.
        cursor = relevant[-1]["seq"] if truncated and relevant \
            else last_scanned
        if cursor > since:
            with write_txn(db):
                db.execute(
                    "INSERT INTO agent_seen(agent,namespace,last_seen_seq)"
                    " VALUES(?,?,?) ON CONFLICT(agent,namespace)"
                    " DO UPDATE SET last_seen_seq=MAX(last_seen_seq,"
                    " excluded.last_seen_seq)",
                    (agent, ns_key, cursor))
                db.execute(
                    "UPDATE agents SET last_seen_seq=MAX(last_seen_seq,?)"
                    " WHERE name=? AND ?=''",
                    (cursor, agent, ns_key))

def cmd_watch(db, a):
    """Streaming de eventos del run VIGENTE: el run_id se relee en
    cada iteracion (z47 F1). Al cambiar de run se emite
    run-changed y se sigue con el nuevo desde seq 0; sin run se
    espera; run cerrado: drena y emite run-closed.
    671: si el archivo de la pizarra se reemplaza (restore sobre
    corrupto cambia el inodo) se detecta por stat, se emite
    board-replaced, se reabre y se sigue desde seq 0 en vez de
    quedarse ciego en el inodo viejo; si la nueva aun no abre se
    emite board-unavailable una vez y se reintenta hasta el
    deadline. El deadline se comprueba tambien drenando el
    backlog (cada 50 filas), no solo entre lotes.
    758: restore in-place (mismo inodo y run) a un seq menor
    dejaba el cursor por encima del contador y los eventos
    nuevos nunca se emitian: se vigilan el contador
    sqlite_sequence y la huella del ultimo evento escaneado;
    regresion o linaje distinto emite board-replaced y reemite
    desde seq 0. La cabecera se lee con un fd persistente
    (pread, nunca open/close por iteracion): cerrar cualquier
    fd del archivo suelta los locks POSIX del proceso sobre el
    y la conexion WAL quedaba viendo el contenido viejo para
    siempre tras el restore (causa raiz de 758). Ninguna
    Row/cursor sobrevive a la iteracion y el snapshot de
    lectura se cierra antes de dormir. 767: reemplazo
    valido-SQLite pero no pizarra
    (connect siempre falla) sale con error a los 10 s igual que
    la cabecera no-SQLite, no reintenta para siempre."""
    _valid_seconds(a.seconds)
    if a.since:
        _valid_seq(a.since, "--since")
    last = a.since  # cursor de escaneo: avanza tambien con info
    deadline = time.time() + a.seconds if a.seconds else None
    rid = None
    started = False
    delay = 0.05
    path = getattr(db, "db_path", None) or getattr(a, "db", None)

    def _inode():
        try:
            st = os.stat(path)
            return (st.st_dev, st.st_ino)
        except (OSError, TypeError):
            return None

    inode = _inode() if path and path != ":memory:" else None
    unavailable = False
    unavailable_since = None
    corrupt_since = None
    replaced_announced = None
    tail_fp = None  # huella del ultimo evento escaneado (758)
    rows = r = x = None  # ninguna Row sobrevive a la iteracion

    def _release_snapshot():
        with contextlib.suppress(Exception):
            db.execute("ROLLBACK")

    header_fd = None
    if inode is not None:
        with contextlib.suppress(OSError):
            header_fd = os.open(path, os.O_RDONLY)

    def _header_ok():
        nonlocal header_fd
        if header_fd is None:
            try:
                header_fd = os.open(path, os.O_RDONLY)
            except OSError:
                return False
        try:
            return os.pread(header_fd, 16, 0) == \
                b"SQLite format 3\x00"
        except OSError:
            return False
    try:
        while True:
            if deadline and time.time() >= deadline:
                return
            if inode is not None and _inode() == inode:
                # Ventana de restore: archivo truncado/corrupto en el
                # mismo inodo. Consultarlo ahi muere malformed; se
                # espera con aviso. Cabecera por fd persistente:
                # open/close por iteracion soltaba los locks POSIX
                # del proceso y cegaba la conexion WAL (758).
                if not _header_ok():
                    if corrupt_since is None:
                        corrupt_since = time.time()
                        _emit(json.dumps(
                            {"event": "board-unavailable", "db": path,
                             "error": "archivo ausente o no SQLite"
                                      " (restore en curso?)"},
                            ensure_ascii=False))
                    if time.time() - corrupt_since > 10:
                        raise SystemExit(
                            f"watch: la pizarra {path} lleva 10 s"
                            " ausente/corrupta; se sale en vez de"
                            " esperar para siempre")
                    _release_snapshot()
                    time.sleep(delay)
                    delay = min(delay * 1.5, 0.5)
                    continue
                corrupt_since = None
            if inode is not None and _inode() != inode:
                if replaced_announced != _inode():
                    replaced_announced = _inode()
                    _emit(json.dumps(
                        {"event": "board-replaced", "db": path},
                        ensure_ascii=False))
                with contextlib.suppress(Exception):
                    db.close()
                if header_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(header_fd)
                    header_fd = None
                try:
                    db = connect(path)
                except SystemExit as e:
                    if not unavailable:
                        _emit(json.dumps(
                            {"event": "board-unavailable", "db": path,
                             "error": str(e)}, ensure_ascii=False))
                        unavailable = True
                        unavailable_since = time.time()
                    if deadline and time.time() >= deadline:
                        return
                    if unavailable_since is not None and \
                            time.time() - unavailable_since > 10:
                        raise SystemExit(
                            f"watch: la pizarra {path} lleva 10 s"
                            " reemplazada por algo que no abre como"
                            f" pizarra ({e}); se sale en vez de"
                            " reintentar para siempre")
                    _release_snapshot()
                    time.sleep(delay)
                    delay = min(delay * 1.5, 0.5)
                    continue
                unavailable = False
                unavailable_since = None
                replaced_announced = None
                inode = _inode()
                rid = None
                started = False
                last = 0
                tail_fp = None
                delay = 0.05
            run_row = current_run(db)
            new_rid = run_row["run_id"] if run_row else None
            run_finished = run_row["finished_at"] if run_row else None
            run_outcome = run_row["outcome"] if run_row else None
            del run_row
            if started and new_rid != rid:
                _emit(json.dumps(
                    {"event": "run-changed", "old_run_id": rid,
                     "run_id": new_rid}, ensure_ascii=False))
                last = 0
                tail_fp = None
            rid = new_rid
            started = True
            if rid is not None and last > 0:
                # 758: regresion in-place. El contador por debajo del
                # cursor significa que los proximos seq caeran bajo el
                # cursor (invisibles); la huella distinta en seq=last
                # significa otro linaje aunque el contador alcance.
                regressed = False
                try:
                    counter_rows = db.execute(
                        "SELECT seq FROM sqlite_sequence"
                        " WHERE name='events'").fetchall()
                    counter = counter_rows[0][0] if counter_rows \
                        else db.execute(
                            "SELECT COALESCE(MAX(seq),0) FROM events"
                        ).fetchall()[0][0]
                    del counter_rows
                    if isinstance(counter, int) and counter < last:
                        regressed = True
                    elif tail_fp is not None:
                        tail_rows = db.execute(
                            "SELECT seq,ts,author,type,summary"
                            " FROM events WHERE seq=? AND run_id=?",
                            (last, rid)).fetchall()
                        if not tail_rows or \
                                tuple(tail_rows[0]) != tail_fp:
                            regressed = True
                        del tail_rows
                except sqlite3.Error:
                    regressed = False
                if regressed:
                    _emit(json.dumps(
                        {"event": "board-replaced", "db": path,
                         "reason": "restore in-place o regresion de seq"
                                   f" (cursor {last})"},
                        ensure_ascii=False))
                    last = 0
                    tail_fp = None
            if rid is not None:
                rows = db.execute(
                    "SELECT * FROM events WHERE seq>? AND run_id=?"
                    " ORDER BY seq LIMIT 500", (last, rid)).fetchall()
                if rows:
                    delay = 0.05
                    marks = ",".join("?" * len(rows))
                    delivered = {}
                    for x in db.execute(
                            "SELECT event_seq,recipient FROM deliveries"
                            f" WHERE event_seq IN ({marks})",
                            [r["seq"] for r in rows]):
                        recip = x["recipient"]
                        if isinstance(recip, bytes):
                            recip = recip.decode("utf-8", "replace")
                        delivered.setdefault(x["event_seq"], []).append(
                            recip)
                    for i, r in enumerate(rows):
                        if deadline and i % 50 == 0 \
                                and time.time() >= deadline:
                            return
                        last = r["seq"]
                        tail_fp = (r["seq"], r["ts"], r["author"],
                                   r["type"], r["summary"])
                        if a.important_only and r["severity"] not in (
                                "important", "critical"):
                            continue
                        d = _public_event(r)
                        d["delivered_to"] = delivered.get(r["seq"], [])
                        _emit(json.dumps(d, ensure_ascii=False,
                                         allow_nan=False,
                                         default=str))
                    full = len(rows) == 500
                    rows = r = x = None
                    if full:
                        _release_snapshot()
                        continue
                if run_finished:
                    _emit(json.dumps(
                        {"event": "run-closed", "run_id": rid,
                         "outcome": run_outcome},
                        ensure_ascii=False))
                    return
            if deadline and time.time() >= deadline:
                return
            rows = r = x = None
            _release_snapshot()
            time.sleep(delay)
            delay = min(delay * 1.5, 0.5)  # backoff sin novedades

    finally:
        if header_fd is not None:
            with contextlib.suppress(OSError):
                os.close(header_fd)

def stuck_actions(db):
    """Atascados del run vigente: repeticiones recientes de agente
    activo con tarea viva, sin heartbeat, muchos eventos sin cerrar,
    done con tareas vivas. Sin ruido historico eterno."""
    actions = []
    run = current_run(db)
    rid = run["run_id"] if run else None
    active = {norm_agent(r[0]) for r in db.execute(
        "SELECT name FROM agents WHERE status='active'")}
    live_owners = {norm_agent(r[0]) for r in db.execute(
        "SELECT DISTINCT owner FROM tasks WHERE run_id=? AND owner"
        " IS NOT NULL AND status IN ('running','blocked','review')",
        (rid,))}
    max_seq = db.execute("SELECT COALESCE(MAX(seq),0) FROM events"
                         " WHERE run_id=?", (rid,)).fetchone()[0]
    groups = {}
    # 513: ventana en SQL y columnas ligeras; antes escaneaba
    # todo el run con norm_agent x2 por evento para quedarse
    # con los ultimos 100.
    run_cond = "run_id=?" if rid else "run_id IS NULL"
    params = ((rid, max_seq - 100) if rid else (max_seq - 100,))
    for e in db.execute(
            f"SELECT seq,author,summary FROM events WHERE {run_cond}"
            " AND seq>=? ORDER BY seq", params):
        author_norm = norm_agent(e["author"])
        if author_norm not in active \
                or author_norm not in live_owners:
            continue  # sin tarea viva: ruido, no atasco
        key = (e["author"], _norm_summary(e["summary"]))
        if key[1]:
            groups.setdefault(key, []).append(e)
    for (author, _), evs in sorted(groups.items()):
        if len(evs) >= 3:
            actions.append({"action": "stuck-repeated", "agent": author,
                            "count": len(evs),
                            "seqs": [e["seq"] for e in evs],
                            "summary": evs[-1]["summary"]})
    cutoff = (datetime.now(timezone.utc)
              - timedelta(minutes=10)).isoformat(timespec="milliseconds")
    for t in db.execute(
            "SELECT t.id,t.owner,ag.heartbeat_at,ag.status FROM tasks t"
            " LEFT JOIN agents ag ON ag.name=t.owner"
            " WHERE t.run_id=? AND t.status IN"
            " ('running','blocked','review') ORDER BY t.id", (rid,)):
        if t["owner"] and t["status"] == "done":
            actions.append({"action": "agent-done-con-running",
                            "task": t["id"], "agent": t["owner"]})
        elif t["owner"] and (not t["heartbeat_at"]
                             or t["heartbeat_at"] < cutoff):
            actions.append({"action": "stuck-no-heartbeat",
                            "task": t["id"], "agent": t["owner"],
                            "heartbeat_at": t["heartbeat_at"]})
    # 674: duenos en conjuntos + conteo por autor con indice
    # (run_id,author). La subconsulta correlada escaneaba las 1250
    # tareas running por cada uno de 60k eventos: 32,5 s CPU.
    running_owners = {r[0] for r in db.execute(
        "SELECT DISTINCT owner FROM tasks WHERE run_id=?"
        " AND status='running' AND owner IS NOT NULL", (rid,))}
    closed_owners = {r[0] for r in db.execute(
        "SELECT DISTINCT owner FROM tasks WHERE run_id=?"
        " AND status IN ('done','review') AND owner IS NOT NULL",
        (rid,))}
    stuck_owners = running_owners - closed_owners
    if stuck_owners:
        for r in db.execute(
                "SELECT author, COUNT(*) c FROM events"
                " WHERE run_id=? GROUP BY author"
                " HAVING c>=20 ORDER BY author", (rid,)):
            if r["author"] in stuck_owners:
                actions.append({"action": "stuck-many-events",
                                "agent": r["author"],
                                "events": r["c"]})
    return actions


def _cmd_next_actions_uncached(db, a):
    # 513: salida acotada por tipo de accion con conteos totales;
    # las consultas caras (finding/ack/reservas) tambien con
    # LIMIT+COUNT en SQL, no generar 10k acciones para recortar.
    actions = []
    extra_totals = {}
    cap = MAX_NEXT_ACTIONS_PER_TYPE
    run = current_run(db)
    rid = run["run_id"] if run else None
    if not run or not run["mode"]:
        actions.append({"action": "modo-sin-registrar",
                        "detail": "init --mode o mode-change"})
    elif run["mode"] == "crear" and not _vigente_count(db, rid, "phase0"):
        actions.append({"action": "phase0-pendiente",
                        "detail": "modo crear sin phase0: no se reclama ni"
                                  " se cierra"})
    has_campaign = db.execute(
        "SELECT 1 FROM events WHERE run_id=? AND type IN"
        " ('placement','redemption') LIMIT 1", (rid,)).fetchone()
    cv = campaign_view(db, light=True) if has_campaign else {
        "placements": [], "count_regressions": []}
    for p in cv["placements"]:
        if p["warning"]:
            actions.append({"action": "placement-warning", "seq": p["seq"],
                            "url": p["meta"].get("url"),
                            "channel": p["meta"].get("channel"),
                            "detail": "parada dura de ese canal: no publicar"
                                      " mas ahi hasta resolver y registrar"
                                      " el nuevo estado de la misma URL"})
        if p["expired"]:
            actions.append({"action": "placement-caducado", "seq": p["seq"],
                            "url": p["meta"].get("url"),
                            "channel": p["meta"].get("channel"),
                            "expires": p["meta"].get("expires"),
                            "detail": "renovar si sigue rindiendo y las"
                                      " reglas vigentes lo permiten, o"
                                      " retirar/actualizar el registro"})
    for seq in cv["count_regressions"]:
        actions.append({"action": "redemption-regresion", "seq": seq,
                        "detail": "count menor que el total previo:"
                                  " reconciliar medicion (supersedes"
                                  " del redemption erroneo) antes de"
                                  " cerrar success"})
    if run and run["mode"] == "campana" and not cv["placements"]:
        actions.append({"action": "campana-sin-placements",
                        "detail": "modo campana sin registro maestro: cada"
                                  " placement entra como evento placement"
                                  " con disclosure al publicar"})
    rv = None
    if run and run["mode"] == "investigar" and run["level"] == "profundo":
        rv = research_view(db, light=True)
    if rv is not None and not rv["protocol_pre_registered"]:
        actions.append({"action": "protocol-pendiente",
                        "detail": "investigar profundo sin protocolo"
                                  " completo pre-registrado antes de"
                                  " claim/source"})
    if run and run["mode"] == "seguridad":
        sv = security_view(db, light=True)
        if not sv["scope"]:
            actions.append({"action": "seguridad-sin-alcance",
                            "detail": "sin security-scope (target/version/"
                                      "authorization/lab/out_of_scope/"
                                      "disclosure_contact/stop_rules) no"
                                      " se toca nada"})
        for seq in sv["poc_missing"]:
            actions.append({"action": "poc-independiente-pendiente",
                            "seq": seq,
                            "detail": "finding confirmado sin PoC segura"
                                      " reproducida por otro agente"})
        if sv["scope"] and not sv["disclosure_done"]:
            actions.append({"action": "divulgacion-pendiente",
                            "detail": "falta disclosure que cubra cada"
                                      " confirmado tras su PoC, o"
                                      " no-finding con cobertura"})
    tasks = [dict(t) for t in db.execute(
        "SELECT id,title,status,owner,namespace,depends_on,meta,"
        "reopens FROM tasks WHERE run_id=? ORDER BY id", (rid,))]
    by_id = {t["id"]: t for t in tasks}
    for t in tasks:
        if t["status"] == "review":
            actions.append({"action": "review", "task": t["id"],
                            "owner": t["owner"],
                            "namespace": t["namespace"]})
        elif t["status"] == "blocked":
            actions.append({"action": "unblock", "task": t["id"],
                            "owner": t["owner"]})
        elif t["status"] == "pending":
            deps = jlist(t["depends_on"])
            failed = [d for d in deps
                      if by_id.get(d, {}).get("status") == "failed"]
            if failed:
                actions.append({"action": "dep-failed", "task": t["id"],
                                "depends_on_failed": failed,
                                "detail": "dependencia failed: resolverla"
                                          " (pending via task-status) o"
                                          " redefinir la tarea con --by"})
            elif all(by_id.get(d, {}).get("status") == "done"
                     for d in deps):
                actions.append({"action": "claim-pending", "task": t["id"],
                                "title": t["title"]})
        elif t["status"] == "failed":
            actions.append({"action": "failed-sin-resolver",
                            "task": t["id"], "owner": t["owner"]})
    expired = expired_tasks(db)
    if len(expired) > cap:
        extra_totals["reclaim-expired"] = len(expired)
    for t in expired[:cap]:
        actions.append({"action": "reclaim-expired", "task": t["id"],
                        "owner": t["owner"],
                        "lease_expires_at": t["lease_expires_at"]})
    st = board_state(db)
    for q in st["open_questions"]:
        actions.append({"action": "answer-question", "seq": q["seq"],
                        "author": q["author"], "summary": q["summary"]})
    cutoff = (datetime.now(timezone.utc)
              - timedelta(minutes=10)).isoformat(timespec="milliseconds")
    ack_total = db.execute(
        "SELECT COUNT(*) FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq"
        " WHERE " + PENDING_ACK_SQL + " AND e.run_id=?"
        " AND e.status<>'rejected'"
        " AND e.severity IN ('important','critical')"
        " AND d.created_at<?", (rid, cutoff)).fetchone()[0]
    if ack_total > cap:
        extra_totals["ack-overdue"] = ack_total
    for r in db.execute(
            "SELECT d.recipient, d.event_seq, d.created_at,"
            " d.ack_impact, e.summary"
            " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
            " WHERE " + PENDING_ACK_SQL + " AND e.run_id=?"
            " AND e.status<>'rejected'"
            " AND e.severity IN ('important','critical')"
            " AND d.created_at<? ORDER BY d.id LIMIT ?",
            (rid, cutoff, cap)):
        actions.append({"action": "ack-overdue", "agent": r["recipient"],
                        "seq": r["event_seq"], "since": r["created_at"],
                        "ack_impact": r["ack_impact"] or "",
                        "summary": r["summary"]})
    where, wparams = _vigente_where(rid)
    verdict_expr = ("CASE WHEN json_valid(e.meta) THEN"
                    " json_extract(e.meta,'$.verdict') END")
    for action_name, cond in (
            ("finding-sin-verdict",
             f"COALESCE({verdict_expr},'')=''"),
            ("finding-uncertain", f"{verdict_expr}='uncertain'")):
        total = db.execute(
            f"SELECT COUNT(*) FROM events e WHERE {where}"
            f" AND e.type='finding' AND e.status='proposed'"
            f" AND {cond}", wparams).fetchone()[0]
        if total > cap:
            extra_totals[action_name] = total
        for e in db.execute(
                f"SELECT e.seq,e.author,e.summary,"
                f" CASE WHEN json_valid(e.meta) THEN"
                f" json_extract(e.meta,'$.location') END AS location"
                f" FROM events e WHERE {where}"
                f" AND e.type='finding' AND e.status='proposed'"
                f" AND {cond} ORDER BY e.seq LIMIT ?",
                (*wparams, cap)):
            act = {"action": action_name, "seq": e["seq"],
                   "author": e["author"], "summary": e["summary"]}
            if action_name == "finding-sin-verdict":
                act["location"] = e["location"]
            actions.append(act)
    if rv is None and db.execute(
            "SELECT 1 FROM events WHERE run_id=? AND type='claim'"
            " LIMIT 1", (rid,)).fetchone():
        rv = research_view(db, light=True)
    for c in (rv or {"claims": []})["claims"]:
        if c["state"] not in ("rejected",) and \
                c["independent_sources"] < 2:
            actions.append({"action": "claim-fuentes-insuficientes",
                            "seq": c["seq"], "summary": c["summary"],
                            "independent_sources": c["independent_sources"]})
    experiments = {e["reply_to"] for e in _vigente_events(db, "experiment")
                   if e["reply_to"]}
    for e in _vigente_events(db, "hypothesis"):
        if e["seq"] not in experiments:
            actions.append({"action": "hypothesis-sin-experiment",
                            "seq": e["seq"], "summary": e["summary"]})
    phases = {}
    for e in _vigente_events(db, "measurement"):
        m = meta_of(e)
        phases.setdefault(m.get("metric"), set()).add(m.get("phase"))
    for metric, ph in sorted(phases.items(), key=lambda kv: str(kv[0])):
        if "baseline" in ph and "after" not in ph:
            actions.append({"action": "measurement-sin-after",
                            "metric": metric})
    for z in zones_view(db, light=True)["zones"]:
        if not z["migrated"]:
            actions.append({"action": "parity-viejo-restante",
                            "zone": z["zone"], "green": z["green"],
                            "old_remaining": z["old_remaining"]})
    if run and run["mode"] == "refactorizar":
        for t in tasks:
            if t["status"] not in ("done", "failed") and \
                    not meta_of(t).get("zone") and \
                    not _parity_exempt_reason(t):
                actions.append({"action": "tarea-sin-zona-paridad",
                                "task": t["id"]})
    for e in _vigente_events(db, "approval-request"):
        scope = meta_of(e).get("scope")
        exp = _expiry_dt(meta_of(e).get("expires")) if meta_of(
            e).get("expires") else None
        if exp is not None and exp <= datetime.now(timezone.utc):
            continue
        if _approval_for(db, scope) is None:
            actions.append({"action": "approval-pendiente", "seq": e["seq"],
                            "scope": scope, "summary": e["summary"]})
    for e in _vigente_events(db, "approval"):
        exp = meta_of(e).get("expires")
        exp_dt = _expiry_dt(exp)
        if exp_dt is None or exp_dt < datetime.now(timezone.utc):
            actions.append({"action": "approval-caducada", "seq": e["seq"],
                            "scope": meta_of(e).get("scope"),
                            "expires": exp})
    incidents = {}
    for e in _vigente_events(db, "incident"):
        m = meta_of(e)
        key = m.get("incident_id") or m.get("id") or e["summary"]
        incidents[key] = (e, m)
    for key, (e, m) in incidents.items():
        if m.get("state") == "open":
            actions.append({"action": "incident-sin-mitigar", "seq": e["seq"],
                            "incident": key, "summary": e["summary"],
                            "since": e["ts"]})
    for t in tasks:
        if t["reopens"] >= 2 and t["status"] not in ("done", "failed"):
            actions.append({"action": "tarea-reabierta", "task": t["id"],
                            "reopens": t["reopens"], "owner": t["owner"]})
    res_total = db.execute(
            "SELECT COUNT(*) FROM reservations"
            " WHERE expires_at IS NOT NULL AND expires_at<?",
            (now(),)).fetchone()[0]
    if res_total > cap:
        extra_totals["reserva-caducada"] = res_total
    for r in db.execute(
            "SELECT * FROM reservations WHERE expires_at IS NOT NULL"
            " AND expires_at<? ORDER BY owner LIMIT ?",
            (now(), cap)):
        actions.append({"action": "reserva-caducada", "pattern": r["pattern"],
                        "owner": r["owner"], "expires_at": r["expires_at"]})
    undelivered = db.execute(
        "SELECT COUNT(*) c FROM events e WHERE e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected' AND NOT EXISTS"
        " (SELECT 1 FROM deliveries d WHERE d.event_seq=e.seq)",
        (rid,)).fetchone()["c"]
    if undelivered:
        actions.append({"action": "important-sin-entregar",
                        "events": undelivered})
    if run and not run["finished_at"] \
            and not run["cost_unknown_reason"] \
            and not _cost_known(db, run):
        n_events = db.execute(
            "SELECT COUNT(*) c FROM events WHERE run_id=?",
            (rid,)).fetchone()["c"]
        if n_events:
            actions.append({"action": "coste-sin-registrar",
                            "detail": "usage del run vacio/cero: el coste"
                                      " real es desconocido (null),"
                                      " registra con cost (incremento,"
                                      " --idempotency-key) o declara el"
                                      " total/motivo al cerrar"})
    if run:
        # 633/785: next-actions solo emite el advisory accionable
        # (done sin coste NI motivo). El tasks_pct<100 con todo
        # declarado o total de close sin atribuir ya lo declara
        # verify/report desde cost_coverage: emitirlo tambien
        # aqui lo duplicaba en verify y el detail ("sin coste
        # ni motivo") era falso cuando without=0 y declared>0.
        cov = _cost_coverage(db, run)
        if cov["tasks_without_cost_or_reason"]:
            sin = cov["tasks_without_cost_or_reason"]
            actions.append({
                "action": "coste-cobertura-parcial",
                "tasks_done": cov["tasks_done"],
                "tasks_with_usage": cov["tasks_with_usage"],
                "tasks_pct": cov["tasks_pct"],
                "agents_pct": cov["agents_pct"],
                "tasks_without_cost_or_reason": sin,
                "tasks_cost_unknown_declared":
                    cov["tasks_cost_unknown_declared"],
                "tasks_covered_or_declared_pct":
                    cov["tasks_covered_or_declared_pct"],
                "detail": f"{sin} tarea(s) done sin coste ni"
                          " motivo (declaradas desconocidas:"
                          f" {cov['tasks_cost_unknown_declared']}):"
                          " el coordinador ingiere con"
                          " ingest-usage o cost --by"
                          " <lider>/--lease-token; no inventar"
                          " tokens"})
    n_tasks = len(tasks)
    n_del = db.execute(
        "SELECT COUNT(*) c FROM deliveries d JOIN events e"
        " ON e.seq=d.event_seq WHERE e.run_id=?", (rid,)).fetchone()["c"]
    if n_tasks and n_del >= 20 and n_del / n_tasks > 10:
        actions.append({"action": "impuesto-coordinacion",
                        "deliveries": n_del, "tasks": n_tasks,
                        "deliveries_per_task": round(n_del / n_tasks, 2)})
    # 573/571: agente activo sin tarea viva y agente sin token
    # visibles (advisory en verify, no bloquean cierre legitimo:
    # coordinador sin tarea y pizarra legada siguen valiendo).
    if run and not run["finished_at"]:
        live_owners = {t["owner"] for t in tasks
                       if t["status"] in ("running", "blocked",
                                          "review") and t["owner"]}
        sin_token = []
        for r in db.execute(
                "SELECT name,role,status,token_hash FROM agents"
                " ORDER BY name"):
            if r["status"] == "active" \
                    and r["name"] not in live_owners \
                    and not is_lead(r):
                actions.append({
                    "action": "agente-sin-tarea", "agent": r["name"],
                    "detail": "activo sin tarea viva: reclama una"
                              " tarea, pasa a planned/done o el"
                              " coordinador lo reasigna"})
            if r["status"] in ("active", "planned") \
                    and not r["token_hash"]:
                sin_token.append(r["name"])
        if sin_token:
            actions.append({
                "action": "agente-sin-token",
                "agents": sin_token[:cap], "count": len(sin_token),
                "detail": "sin token: identidad etiqueta; el"
                          " lider acuna con agent --by <lider>"
                          " al registrar o"
                          " --mint-token/--rotate-token"})
    actions.extend(stuck_actions(db))
    counts, capped = {}, []
    for act in actions:
        name = act.get("action", "?")
        counts[name] = counts.get(name, 0) + 1
        if counts[name] <= cap:
            capped.append(act)
    counts.update(extra_totals)
    truncated = {k: v - cap for k, v in counts.items() if v > cap}
    out({"actions": capped, "action_counts": counts,
         "truncated": truncated})

def cmd_next_actions(db, a):
    with _cached_views(db):
        return _cmd_next_actions_uncached(db, a)



def cmd_cost(db, a):
    """Coste real >0, finito y acotado, ligado al run. SEMANTICA:
    cost es un INCREMENTO (close declara el total). Idempotencia:
    --idempotency-key K (unica por run, sin caducidad) es la via
    fiable de reintento; misma clave con otros valores = error.
    Sin clave, duplicado exacto en 120 s se trata como reintento
    (compatibilidad), y --force registra un gasto legitimo
    identico sin falsear provider/model/phase (z01 #3, z14 #2).
    Run abierto y agente activo se RE-comprueban dentro de
    write_txn: un close que commitea entre el check previo y la
    txn no deja insertar coste en un run cerrado (z14 #1).
    Autoria (435): tarea con dueno exige --agent dueno (con su
    token si tiene hash), o ingesta del coordinador --by <lider>,
    o --lease-token de la tarea (vale tras done/auto-done, 432).
    Sin --agent ya no se atribuye al dueno en silencio."""
    require_open_run(db, "cost")
    for name, val in (("input-tokens", a.input_tokens),
                      ("output-tokens", a.output_tokens)):
        if not (0 <= val <= MAX_TOKENS):
            raise SystemExit(f"--{name} fuera de rango 0..{MAX_TOKENS}")
    if not _finite_number(a.usd) or not (0 <= a.usd <= MAX_USD):
        raise SystemExit(f"--usd finito 0..{MAX_USD} obligatorio")
    if a.input_tokens + a.output_tokens == 0 and a.usd == 0:
        raise SystemExit(
            "coste cero no es coste conocido: pasa tokens/usd >0 o"
            " declara el motivo al cerrar (--cost-unknown-reason)")
    if a.input_tokens + a.output_tokens == 0 and a.usd < MIN_COST_USD:
        raise SystemExit(
            f"coste de {a.usd} USD sin tokens no es coste conocido"
            f" (minimo {MIN_COST_USD} USD o tokens >=1)")
    if a.usd > 0 and round(a.usd, 6) == 0:
        raise SystemExit(
            "--usd diminuto se redondearia a 0.0 en report: pasa un"
            " coste real (>=0.000001) o solo tokens")
    provider = _cost_word(getattr(a, "provider", None) or None,
                          "provider", "claude") \
        if getattr(a, "provider", None) != "" else \
        _cost_word("", "provider")
    model = _cost_word(getattr(a, "model", None) or None, "model")
    phase_norm = _cost_word(getattr(a, "phase", None) or None, "phase")
    key = (getattr(a, "idempotency_key", None) or "").strip() or None
    if key and (len(key) > MAX_COST_WORD_CHARS
                or key.startswith("__")
                or not _visible_text(key)):
        raise SystemExit(
            "--idempotency-key invalida: texto visible de hasta"
            f" {MAX_COST_WORD_CHARS} caracteres, sin prefijo '__'"
            " (reservado a la pizarra)")
    force = bool(getattr(a, "force", False))
    # 748: provider/model/phase/clave quedan en report;
    # agent/by/task solo-credencial.
    _check_sin_secretos(
        db, [("provider", provider), ("model", model or ""),
             ("phase", phase_norm or ""),
             ("idempotency-key", key or ""),
             ("agent", getattr(a, "agent", "") or "", False),
             ("by", getattr(a, "by", None) or "", False),
             ("task", a.task, False)], "cost")
    task_id = None if a.task in ("-", "none") else a.task
    duplicate = False
    warning = None
    agent = None
    phase = phase_norm
    with write_txn(db):
        # Re-check bajo BEGIN IMMEDIATE (carrera vs close/agente).
        run = require_open_run(db, "cost")
        phase = phase_norm or run["mode"]
        task = None
        if task_id:
            task = require_task_run(db, task_id, run)
            task_id = task["id"]
        by = getattr(a, "by", None)
        by_is_leader = bool(by and _is_leader_name(db, by))
        if by:
            if not by_is_leader:
                raise SystemExit("cost --by exige lider/coordinador"
                                 " (ingesta del coordinador)")
            _check_by_token(db, canon_agent(db, by),
                            getattr(a, "by_token", None))
        lease_ok = bool(task and getattr(a, "lease_token", None)
                        and task["lease_token"]
                        and secrets.compare_digest(
                            str(a.lease_token), task["lease_token"]))
        if getattr(a, "lease_token", None) and not lease_ok:
            raise SystemExit("cost --lease-token no casa con la"
                             " tarea (lease de otro claim/tarea)")
        if a.agent:
            row = require_agent(db, a.agent)
            agent = row["name"]
            owner = task["owner"] if task else None
            if owner and norm_agent(agent) != norm_agent(owner) \
                    and not by_is_leader:
                raise SystemExit(
                    f"coste espurio: {agent} no es dueno de"
                    f" {task_id} ({owner}); el gasto ajeno en la"
                    " tarea lo ingiere el coordinador con"
                    " --by <lider>")
            if row["status"] != "active" and not (
                    lease_ok or by_is_leader):
                raise SystemExit(
                    f"agente {agent} esta {row['status']}: coste"
                    " tras done exige --lease-token de la tarea o"
                    " ingesta --by <lider>")
            if not by_is_leader:
                _check_agent_token(
                    db, agent, getattr(a, "agent_token", None))
        elif task and task["owner"]:
            if not (lease_ok or by_is_leader):
                raise SystemExit(
                    "cost sin --agent no atribuye al dueno"
                    f" {task['owner']} en silencio: pasa"
                    f" --agent {task['owner']}, o --lease-token"
                    " <lease> (vale tras done), o --by <lider>"
                    " si ingiere el coordinador")
            agent = find_agent(db, task["owner"])["name"]
        if key:
            prev = db.execute(
                "SELECT * FROM usage WHERE run_id=?"
                " AND idempotency_key=?",
                (run["run_id"], key)).fetchone()
            if prev:
                # 631: la clave tambien ata agent/model/phase:
                # misma session con otro agente no es duplicate
                # silencioso que pierde su usage, es error.
                same = (prev["input_tokens"] == a.input_tokens
                        and prev["output_tokens"] == a.output_tokens
                        and prev["cost_usd"] == a.usd
                        and (prev["task_id"] or None) == task_id
                        and _norm_word(prev["provider"] or "")
                        == provider
                        and norm_agent(prev["agent"] or "")
                        == norm_agent(agent or "")
                        and _norm_word(prev["model"] or "")
                        == (model or "")
                        and _norm_word(prev["phase"] or "")
                        == (phase or ""))
                if not same:
                    raise SystemExit(
                        f"--idempotency-key {key!r} ya usada en este"
                        " run con otros valores: una clave = un gasto;"
                        " usa otra clave para otro gasto")
                duplicate = True
        if not duplicate and not key and not force:
            cutoff = (datetime.now(timezone.utc)
                      - timedelta(seconds=120)).isoformat(
                          timespec="milliseconds")
            for row in db.execute(
                    "SELECT * FROM usage WHERE run_id=? AND ts>=?"
                    " AND COALESCE(task_id,'')=COALESCE(?,'')"
                    " AND COALESCE(agent,'')=COALESCE(?,'')"
                    " AND input_tokens=? AND output_tokens=?"
                    " AND cost_usd=?",
                    (run["run_id"], cutoff, task_id, agent,
                     a.input_tokens, a.output_tokens, a.usd)):
                if _norm_word(row["provider"] or "") == provider \
                        and _norm_word(row["model"] or "") \
                        == (model or "") \
                        and _norm_word(row["phase"] or "") \
                        == (phase or ""):
                    duplicate = True
                    break
        if not duplicate:
            _check_cost_cap(db, run["run_id"], a.input_tokens,
                            a.output_tokens, task_id)
            db.execute(
                "INSERT INTO usage(task_id,agent,provider,model,phase,"
                "input_tokens,output_tokens,cost_usd,ts,run_id,"
                "idempotency_key) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, agent, provider, model, phase or None,
                 a.input_tokens, a.output_tokens, a.usd, now(),
                 run["run_id"], key))
            if task:
                # Cache derivada para snapshot; la fuente de verdad
                # de report es usage (una sola fuente, z01 #2).
                db.execute(
                    "UPDATE tasks SET input_tokens=input_tokens+?,"
                    " output_tokens=output_tokens+?, cost_usd=cost_usd+?"
                    " WHERE id=?",
                    (a.input_tokens, a.output_tokens, a.usd, task_id))
        # Totales desde usage (la unica fuente), tarea o run.
        if task_id:
            t = db.execute(
                "SELECT total(input_tokens) i, total(output_tokens) o,"
                " total(cost_usd) u FROM usage WHERE run_id=?"
                " AND task_id=?", (run["run_id"], task_id)).fetchone()
        else:
            t = db.execute(
                "SELECT total(input_tokens) i, total(output_tokens) o,"
                " total(cost_usd) u FROM usage WHERE run_id=?",
                (run["run_id"],)).fetchone()
        totals = (_tok_num(t["i"]), _tok_num(t["o"]),
                  float(t["u"] or 0))
    result = {"ok": True, "task": task_id, "provider": provider,
              "agent": agent, "model": model,
              "phase": phase or None,
              "cost_semantics": "incremento",
              "gen_ai.usage.input_tokens": totals[0],
              "gen_ai.usage.output_tokens": totals[1],
              "gen_ai.usage.total_tokens": totals[0] + totals[1],
              "cost_usd": round(totals[2], 6)}
    if key:
        result["idempotency_key"] = key
    if duplicate:
        result["duplicate"] = True
        result["warning"] = (
            "duplicado: misma --idempotency-key ya registrada, no se"
            " cuenta dos veces" if key else
            "duplicado exacto en ventana de 120 s: no se cuenta dos"
            " veces (si es otro gasto legitimo identico, repite con"
            " --force o con --idempotency-key distinta)")
    elif warning:
        result["warning"] = warning
    out(result)



def _cmd_report_uncached(db, a):
    st = board_state(db)
    run = st["run"] or {}
    rid = run.get("run_id")
    # 800: una pasada de deliveries (recipient x severity) da
    # total/acked, por severidad y por agente; antes eran 4 joins
    # deliveries-eventos de 100k filas (ack, del_by_sev, fanout,
    # por agente) mas latencia con IN-subquery.
    ack_total = ack_acked = 0
    del_by_sev = {}
    _del_by_recipient = {}
    for r in db.execute(
            "SELECT d.recipient, e.severity, COUNT(*) total,"
            " SUM(d.ack_at IS NOT NULL) acked FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE e.run_id=?"
            " GROUP BY d.recipient, e.severity", (rid,)):
        ack_total += r["total"]
        ack_acked += r["acked"] or 0
        sev = del_by_sev.setdefault(
            r["severity"], {"total": 0, "acked": 0})
        sev["total"] += r["total"]
        sev["acked"] += r["acked"] or 0
        tot, ackd = _del_by_recipient.get(r["recipient"], (0, 0))
        _del_by_recipient[r["recipient"]] = (
            tot + r["total"], ackd + (r["acked"] or 0))
    ack = {"total": ack_total, "acked": ack_acked}
    lat = db.execute(
        "SELECT AVG((julianday(d.ack_at)-julianday(d.created_at))*86400) s"
        " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
        " JOIN agents ag ON ag.name=d.recipient"
        " WHERE e.run_id=? AND d.ack_at IS NOT NULL"
        " AND ag.status<>'planned' AND d.ack_impact<>'superado'",
        (rid,)).fetchone()["s"]
    # 800: una pasada de eventos da conteo, info, duracion, fin e
    # important base (antes 5 escaneos del run: dur, important_seqs
    # materializado, MAX(ts), COUNT, info).
    ev = db.execute(
        "SELECT COUNT(*) c, SUM(severity='info') info,"
        " MIN(ts) mn, MAX(ts) mx,"
        " SUM(type IN ('discovery','finding')"
        "     AND severity IN ('important','critical')) imp"
        " FROM events WHERE run_id=?", (rid,)).fetchone()
    n_events = ev["c"]
    info_n = ev["info"] or 0
    dur = None
    if ev["mn"] and ev["mx"]:
        try:
            dur = (datetime.fromisoformat(ev["mx"])
                   - datetime.fromisoformat(ev["mn"])).total_seconds()
        except (ValueError, TypeError):
            dur = None  # ts legado invalido: julianday daba NULL
    fv = _findings_aggregate(db)
    # important_findings real: discovery/finding important+ o finding
    # confirmado alta/critica, sin duplicar seq (el confirmado
    # alta/critica con severity info es el unico que suma al base).
    important_n = (ev["imp"] or 0) + fv["confirmed_alta_info"]
    wall = None
    if run.get("created_at"):
        end = run.get("finished_at") or ev["mx"]
        if end:
            wall = round((datetime.fromisoformat(end)
                          - datetime.fromisoformat(run["created_at"]))
                         .total_seconds(), 1)
    agent_time = 0.0
    for t in db.execute(
            "SELECT started_at,finished_at FROM tasks"
            " WHERE run_id=? AND started_at IS NOT NULL", (rid,)):
        end = t["finished_at"] or now()
        agent_time += max(0.0, (datetime.fromisoformat(end)
                                - datetime.fromisoformat(t["started_at"]))
                          .total_seconds())
    cost_known = _cost_known(db, current_run(db)) if run else False
    by_provider, by_phase, by_agent = {}, {}, {}
    for key, dest in (("provider", by_provider), ("phase", by_phase),
                      ("agent", by_agent)):
        for r in db.execute(
                f"SELECT {key} k, total(input_tokens) i,"
                f" total(output_tokens) o, total(cost_usd) c"
                f" FROM usage WHERE run_id=? GROUP BY {key}", (rid,)):
            dest[r["k"] or "sin-registrar"] = {
                "input_tokens": _tok_num(r["i"]),
                "output_tokens": _tok_num(r["o"]),
                "total_tokens": _tok_num(r["i"]) + _tok_num(r["o"]),
                "cost_usd": round(r["c"] or 0, 6)}
    # UNA sola fuente de verdad: usage del run (z01 #2). Antes el
    # total sumaba contadores de tarea (solo run vigente) + usage
    # suelto: el coste de una tarea legada run_id NULL entraba en
    # by_* pero desaparecia de cost_totals/task_costs.
    tot = db.execute(
        "SELECT total(input_tokens) i, total(output_tokens) o,"
        " total(cost_usd) c FROM usage WHERE run_id=?",
        (rid,)).fetchone()
    total_in, total_out = _tok_num(tot["i"]), _tok_num(tot["o"])
    total_usd = float(tot["c"] or 0)
    usage_by_task = {
        r["task_id"]: (_tok_num(r["i"]), _tok_num(r["o"]),
                       float(r["c"] or 0))
        for r in db.execute(
            "SELECT task_id, total(input_tokens) i,"
            " total(output_tokens) o, total(cost_usd) c FROM usage"
            " WHERE run_id=? AND task_id IS NOT NULL"
            " GROUP BY task_id", (rid,))}
    done_n = sum(1 for t in st["tasks"] if t["status"] == "done")
    decided = fv["counts"]["confirmed"] + fv["counts"]["rejected"]
    total_findings = fv["total"]
    rv = research_view(db, light=True)
    claims_ok = sum(1 for c in rv["claims"]
                    if c["independent_sources"] >= 2)
    undelivered_important = db.execute(
        "SELECT COUNT(*) c FROM events e WHERE e.run_id=?"
        " AND e.severity IN ('important','critical')"
        " AND e.status<>'rejected' AND NOT EXISTS"
        " (SELECT 1 FROM deliveries d WHERE d.event_seq=e.seq)",
        (rid,)).fetchone()["c"]
    fanout = db.execute(
        "SELECT COALESCE(MAX(c),0) mx, COALESCE(AVG(c),0) av FROM"
        " (SELECT COUNT(*) c FROM deliveries d JOIN events e"
        "  ON e.seq=d.event_seq WHERE e.run_id=?"
        "  GROUP BY d.event_seq)", (rid,)).fetchone()
    run_row = current_run(db)
    criteria = success_criteria(db, run_row) if run else {}
    if run_row:
        criteria["acks_important"] = not _ack_gate_exists(db, run_row)
        criteria["coste_registrado_o_motivo"] = bool(
            cost_known or run_row["cost_unknown_reason"])
        criteria["informe_final"] =             _valid_final_report(db, run_row) is not None
    fr = _valid_final_report(db, run_row) if run_row else None
    final_report = None
    if fr:
        fm = meta_of(fr)
        final_report = {"seq": fr["seq"], "author": fr["author"],
                        "resultado": fm.get("resultado") or fr["detail"],
                        "evidencia": fm.get("evidencia") or fr["evidence"],
                        "pendiente": fm.get("pendiente"),
                        "coverage": fm.get("coverage")
                        or _final_report_coverage(db),
                        "ts": fr["ts"]}
    cv = campaign_view(db, light=True)
    # 675: conteos por agente en 2 GROUP BY (antes 3 consultas por
    # agente sin indice de autor: 64 ms x 201 = 12,9 s CPU).
    _ev_by_author = {r["author"]: r["c"] for r in db.execute(
        "SELECT author, COUNT(*) c FROM events WHERE run_id=?"
        " GROUP BY author", (rid,))}
    agents_report = {
        r["name"]: {
            "events": _ev_by_author.get(r["name"], 0),
            "acks": _del_by_recipient.get(r["name"], (0, 0))[1],
            "deliveries": _del_by_recipient.get(r["name"], (0, 0))[0],
        } for r in st["agents"]}
    out({
        "mode": run.get("mode"), "level": run.get("level"),
        "run_id": run.get("run_id"),
        "outcome": run.get("outcome"),
        "outcome_reason": run.get("outcome_reason"),
        "success_criteria": criteria,
        "final_report": final_report,
        "errors_before": run.get("errors_before"),
        "errors_after": run.get("errors_after"),
        "wall_seconds": wall,
        "agent_time_seconds": round(agent_time, 1),
        "cost_known": cost_known,
        "cost_coverage": _cost_coverage(db, run_row)
        if run_row else None,
        "cost_unknown_reason": run.get("cost_unknown_reason"),
        "tokens_by_provider": by_provider if cost_known else None,
        "tokens_by_phase": by_phase if cost_known else None,
        "tokens_by_agent": by_agent if cost_known else None,
        "cost_per_done_task": (
            {"total_tokens": round((total_in + total_out) / done_n, 1),
             "cost_usd": round(total_usd / done_n, 6)}
            if cost_known and done_n else None),
        "cost_per_success": (
            {"total_tokens": total_in + total_out,
             "cost_usd": round(total_usd, 6)}
            if cost_known and run.get("outcome") == "success" else None),
        "coordination": {
            "deliveries_per_task": (round(ack["total"] / len(st["tasks"]), 2)
                                    if st["tasks"] else None),
            "deliveries_per_event": (round(ack["total"] / n_events, 2)
                                     if n_events else None),
            "fanout_max": fanout["mx"], "fanout_avg": round(fanout["av"], 2),
            "acks_per_event": (round((ack["acked"] or 0) / n_events, 2)
                               if n_events else None),
            "ack_rate": (round((ack["acked"] or 0) / ack["total"], 3)
                         if ack["total"] else None),
            "deliveries_by_severity": del_by_sev,
            "info_deliveries": del_by_sev.get("info", {}).get("total", 0),
            "undelivered_important": undelivered_important,
            "pct_info_events": (round(info_n / n_events * 100, 1)
                                if n_events else None),
            "avg_ack_seconds": round(lat, 2) if lat is not None else None},
        "audit_precision": {
            "confirmed": fv["counts"]["confirmed"],
            "rejected": fv["counts"]["rejected"],
            "uncertain": fv["counts"]["uncertain"],
            "pending": fv["counts"]["pending"],
            "total": total_findings,
            "decided": decided,
            "precision": (round(fv["counts"]["confirmed"] / total_findings, 3)
                          if total_findings else None),
            "precision_decided": (round(fv["counts"]["confirmed"] / decided, 3)
                                  if decided else None),
            "verdict_coverage": (round(decided / total_findings, 3)
                                 if total_findings else None)},
        "audit_pipeline": {k: v for k, v in audit_view(
            db, light=True, include_findings=False).items()
            if k != "findings"},
        "research_coverage": {
            "questions_answered": rv["questions_answered"],
            "questions_total": rv["questions_total"],
            "question_coverage": (
                round(rv["questions_answered"] / rv["questions_total"], 3)
                if rv["questions_total"] else None),
            "claims": len(rv["claims"]),
            "claims_with_2plus_independent_sources": claims_ok,
            "coverage": (round(claims_ok / len(rv["claims"]), 3)
                         if rv["claims"] else None),
            "protocol": rv["protocol"],
            "protocols": len(rv["protocols"])},
        "security": {k: security_view(db, light=True)[k] for k in
                     ("scope", "confirmed", "poc_ok", "poc_missing",
                      "disclosure_status", "disclosure_done", "cves")},
        "campaign": {
            "placements_total": cv["placements_total"],
            "by_status": cv["by_status"],
            "by_channel": cv["by_channel"],
            "redemptions_total": cv["redemptions_total"],
            "redemptions_by_wave": cv["redemptions_by_wave"],
            "warnings": cv["warnings"], "expired": cv["expired"],
            "without_disclosure": cv["without_disclosure"]},
        "version": st["version"],
        "tasks": {s: sum(1 for t in st["tasks"] if t["status"] == s)
                  for s in sorted(TASK_STATUSES)},
        "tasks_done_ratio": (round(done_n / len(st["tasks"]), 3)
                             if st["tasks"] else None),
        "events": n_events,
        "deliveries": ack["total"], "acked": ack["acked"] or 0,
        "avg_ack_seconds": round(lat, 2) if lat is not None else None,
        "duration_seconds": round(dur, 1) if dur is not None else None,
        "important_findings": important_n,
        "unacked_important": len(st["unacked"]),
        "task_durations": {
            t["id"]: (round((datetime.fromisoformat(t["finished_at"])
                             - datetime.fromisoformat(t["started_at"]))
                            .total_seconds(), 1)
                      if t["started_at"] and t["finished_at"] else None)
            for t in st["tasks"]},
        "task_costs": {
            tid: {
                "gen_ai.usage.input_tokens": vals[0],
                "gen_ai.usage.output_tokens": vals[1],
                "gen_ai.usage.total_tokens": vals[0] + vals[1],
                "cost_usd": round(vals[2], 6),
            } for tid, vals in {
                **{t["id"]: (0, 0, 0.0) for t in st["tasks"]},
                **usage_by_task}.items()},
        "cost_totals": ({
            "gen_ai.usage.input_tokens": total_in,
            "gen_ai.usage.output_tokens": total_out,
            "gen_ai.usage.total_tokens": total_in + total_out,
            "cost_usd": round(total_usd, 6),
        } if cost_known else None),
        "close_history": json.loads(run.get("close_history") or "[]")
        if run else [],
        "limites": _limites_dict(db, current_run(db)),
        "agents": agents_report,
    })

def cmd_report(db, a):
    with _cached_views(db):
        return _cmd_report_uncached(db, a)



def cmd_dispatch_intent(db, a):
    """F0 outbox: intencion de despacho ANTES del spawn, en una
    txn (fila dispatch_outbox + evento dispatch-intent info).
    Clave de idempotencia run:task:attempt: repetir la misma
    intencion devuelve la existente sin duplicar evento; reusar
    la clave con otro payload es error. Epoch de coordinador
    monotono en run.coordinator_epoch: un epoch menor que el
    vigente es un coordinador zombie y se rechaza; uno mayor
    declara el relevo. No spawnea ni asigna owner: eso sigue
    siendo del coordinador (spawn) y del agente (claim, que
    sella assigned_at)."""
    run = require_open_run(db, "registrar intencion de despacho")
    leader = _require_authenticated_leader(
        db, getattr(a, "by", None), getattr(a, "by_token", None),
        "dispatch-intent")
    task = require_task_run(db, a.task, run)
    if task["status"] == "done":
        raise SystemExit(
            f"tarea {task['id']} done: no se registra intencion"
            " de despacho sobre trabajo cerrado")
    agent_raw = str(getattr(a, "agent", "") or "").strip()
    _validate_agent_name_role(agent_raw, "agente")
    agent_row = find_agent(db, agent_raw)
    agent = agent_row["name"] if agent_row else agent_raw
    attempt = getattr(a, "attempt", None)
    if attempt is not None and (
            isinstance(attempt, bool) or not isinstance(attempt, int)
            or not (1 <= attempt <= 1000000)):
        raise SystemExit("--attempt entero entre 1 y 1000000")
    epoch = getattr(a, "coordinator_epoch", None)
    if epoch is not None and (
            isinstance(epoch, bool) or not isinstance(epoch, int)
            or not (0 <= epoch <= MAX_SEQ)):
        raise SystemExit("--coordinator-epoch entero >=0")
    brief_hash = str(getattr(a, "brief_hash", "") or "").strip().casefold()
    brief_path = str(getattr(a, "brief_path", "") or "").strip() or None
    if brief_path:
        if _has_controls(brief_path) or len(brief_path) > MAX_TITLE_CHARS:
            raise SystemExit("--brief-path ruta de una linea valida")
        h = hashlib.sha256()
        try:
            with open(brief_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1048576), b""):
                    h.update(chunk)
        except OSError as e:
            raise SystemExit(f"--brief-path ilegible: {brief_path}: {e}")
        file_hash = h.hexdigest()
        if brief_hash and brief_hash != file_hash:
            raise SystemExit(
                "--brief-hash no casa con el sha256 de --brief-path:"
                " la intencion ata el brief exacto, no uno parecido")
        brief_hash = file_hash
    if not re.fullmatch(r"[0-9a-f]{64}", brief_hash):
        raise SystemExit(
            "dispatch-intent exige --brief-hash sha256 hex de 64"
            " o --brief-path legible del que calcularlo")
    deliverable = str(getattr(a, "deliverable", "") or "").strip()
    if not _visible_text(deliverable) or _has_controls(deliverable) \
            or len(deliverable) > MAX_TITLE_CHARS:
        raise SystemExit(
            "--deliverable ruta del entregable esperado, una linea")
    zone = str(getattr(a, "zone", "") or "").strip() or None
    if zone and (_has_controls(zone) or len(zone) > MAX_TITLE_CHARS):
        raise SystemExit("--zone zona/worktree de una linea valida")
    deadline_dt = _expiry_dt(getattr(a, "deadline", ""))
    if deadline_dt is None:
        raise SystemExit("--deadline fecha/datetime ISO valido obligatorio")
    if deadline_dt <= datetime.now(timezone.utc):
        raise SystemExit(
            "--deadline ya vencido: una intencion nace con plazo"
            " futuro o no nace")
    if deadline_dt > datetime.now(timezone.utc) + timedelta(
            days=MAX_APPROVAL_HORIZON_DAYS):
        raise SystemExit(
            f"--deadline a mas de {MAX_APPROVAL_HORIZON_DAYS} dias:"
            " plazo no creible para un frente")
    deadline_at = deadline_dt.astimezone(timezone.utc).isoformat(
        timespec="milliseconds")
    _check_sin_secretos(
        db, [("agent", agent, False), ("deliverable", deliverable),
             ("zone", zone or ""), ("brief_path", brief_path or "")],
        "dispatch-intent")
    if attempt is not None:
        # Replay idempotente frecuente: sin txn ni state_version.
        # La carrera la sigue cerrando el rechequeo bajo write_txn.
        key0 = f"{run['run_id']}:{task['id']}:{attempt}"
        prev = db.execute(
            "SELECT * FROM dispatch_outbox WHERE idempotency_key=?",
            (key0,)).fetchone()
        if prev and prev["task_id"] == task["id"] \
                and prev["agent"] == agent \
                and prev["brief_hash"] == brief_hash \
                and prev["deliverable"] == deliverable \
                and prev["deadline_at"] == deadline_at \
                and (prev["zone"] or None) == zone:
            out({"ok": True, "idempotent": True,
                 "idempotency_key": key0, "task": task["id"],
                 "attempt": attempt, "agent": prev["agent"],
                 "coordinator": prev["coordinator"],
                 "coordinator_epoch": prev["coordinator_epoch"],
                 "brief_hash": prev["brief_hash"],
                 "brief_path": prev["brief_path"],
                 "deliverable": prev["deliverable"],
                 "deadline_at": prev["deadline_at"],
                 "zone": prev["zone"], "status": prev["status"],
                 "event_seq": prev["event_seq"],
                 "run_id": run["run_id"]})
            return
    with write_txn(db):
        run_now = require_open_run(db, "registrar intencion de despacho")
        if run_now["run_id"] != run["run_id"]:
            raise SystemExit("el run cambio durante dispatch-intent")
        leader = _require_authenticated_leader(
            db, leader["name"], getattr(a, "by_token", None),
            "dispatch-intent")
        task = require_task_run(db, task["id"], run_now)
        if task["status"] == "done":
            raise SystemExit(f"tarea {task['id']} done: sin despacho")
        if attempt is None:
            row = db.execute(
                "SELECT COALESCE(MAX(attempt),0)+1 n"
                " FROM dispatch_outbox WHERE run_id=? AND task_id=?",
                (run_now["run_id"], task["id"])).fetchone()
            attempt = row["n"]
        key = f"{run_now['run_id']}:{task['id']}:{attempt}"
        existing = db.execute(
            "SELECT * FROM dispatch_outbox WHERE idempotency_key=?",
            (key,)).fetchone()
        if existing:
            same = (
                existing["task_id"] == task["id"]
                and existing["agent"] == agent
                and existing["brief_hash"] == brief_hash
                and existing["deliverable"] == deliverable
                and existing["deadline_at"] == deadline_at
                and (existing["zone"] or None) == zone)
            if not same:
                raise SystemExit(
                    f"clave de idempotencia {key} ya registrada con"
                    " otro payload (agente/brief/entregable/deadline/"
                    "zona): un intento nuevo lleva attempt nuevo, no"
                    " reescribe la intencion")
            out({"ok": True, "idempotent": True,
                 "idempotency_key": key, "task": task["id"],
                 "attempt": attempt, "agent": existing["agent"],
                 "coordinator": existing["coordinator"],
                 "coordinator_epoch": existing["coordinator_epoch"],
                 "brief_hash": existing["brief_hash"],
                 "brief_path": existing["brief_path"],
                 "deliverable": existing["deliverable"],
                 "deadline_at": existing["deadline_at"],
                 "zone": existing["zone"],
                 "status": existing["status"],
                 "event_seq": existing["event_seq"],
                 "run_id": run_now["run_id"]})
            return
        current_epoch = run_now["coordinator_epoch"] \
            if "coordinator_epoch" in run_now.keys() else 0
        current_epoch = current_epoch or 0
        if epoch is None:
            epoch = current_epoch
        elif epoch < current_epoch:
            raise SystemExit(
                f"coordinator_epoch {epoch} < vigente"
                f" {current_epoch}: coordinador zombie fenceado;"
                " el sucesor despacha con el epoch vigente o mayor")
        elif epoch > current_epoch:
            db.execute(
                "UPDATE run SET coordinator_epoch=? WHERE id=1",
                (epoch,))
        meta = {"idempotency_key": key, "agent": agent,
                "attempt": attempt, "coordinator": leader["name"],
                "coordinator_epoch": epoch,
                "brief_hash": brief_hash, "brief_path": brief_path,
                "deliverable": deliverable,
                "deadline_at": deadline_at, "zone": zone}
        stored = dict(meta)
        stored["_board"] = {
            "routing": "info-sin-destinatarios", "recipients": None,
            "delivered_to": [], "author_lead": True}
        cur = db.execute(
            "INSERT INTO events(ts,author,type,severity,confidence,"
            "summary,detail,evidence,topics,files,task_id,supersedes,"
            "status,reply_to,namespace,meta,run_id,location_norm)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), leader["name"], "dispatch-intent", "info",
             "verified",
             _one_line(f"dispatch-intent {key} -> {agent}", 500),
             "", "", "[]", "[]", task["id"], None, "verified",
             None, None, json.dumps(stored, allow_nan=False),
             run_now["run_id"], None))
        seq = cur.lastrowid
        _seal_event(db, seq)
        db.execute(
            "INSERT INTO dispatch_outbox(idempotency_key,run_id,"
            "task_id,attempt,agent,coordinator,coordinator_epoch,"
            "brief_hash,brief_path,deliverable,deadline_at,zone,"
            "status,created_at,event_seq)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (key, run_now["run_id"], task["id"], attempt, agent,
             leader["name"], epoch, brief_hash, brief_path,
             deliverable, deadline_at, zone, "intended", now(), seq))
        db.execute("UPDATE run SET reconciled_seq=? WHERE id=1", (seq,))
    out({"ok": True, "idempotent": False, "idempotency_key": key,
         "task": task["id"], "attempt": attempt, "agent": agent,
         "coordinator": leader["name"], "coordinator_epoch": epoch,
         "brief_hash": brief_hash, "brief_path": brief_path,
         "deliverable": deliverable, "deadline_at": deadline_at,
         "zone": zone, "status": "intended", "event_seq": seq,
         "run_id": run["run_id"]})


def _parte_dur(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    return f"{seconds / 3600:.1f}".replace(".", ",") + " h"


def _parte_text(db):
    """F0 vista humana: <=12 lineas, consultas agregadas ligeras
    (sin report/snapshot enteros), cada cifra con su fuente entre
    parentesis. Coste sin usage = desconocido, nunca cero."""
    run = require_run(db)
    rid = run["run_id"]
    ahora = datetime.now(timezone.utc)
    ahora_iso = ahora.isoformat(timespec="milliseconds")
    t = db.execute(
        "SELECT COUNT(*) total,"
        " COALESCE(SUM(status='done'),0) done,"
        " COALESCE(SUM(status='pending'),0) pending,"
        " COALESCE(SUM(status='failed'),0) failed,"
        " COALESCE(SUM(status IN ('running','blocked','review')"
        "   AND (lease_expires_at IS NULL"
        "        OR lease_expires_at>=?)),0) live,"
        " COALESCE(SUM(status='running'"
        "   AND (lease_expires_at IS NULL"
        "        OR lease_expires_at>=?)),0) live_running,"
        " COALESCE(SUM(status='blocked'"
        "   AND (lease_expires_at IS NULL"
        "        OR lease_expires_at>=?)),0) live_blocked,"
        " COALESCE(SUM(status='review'"
        "   AND (lease_expires_at IS NULL"
        "        OR lease_expires_at>=?)),0) live_review,"
        " COALESCE(SUM(status='blocked'),0) blocked,"
        " COALESCE(SUM(status IN ('running','blocked','review')"
        "   AND lease_expires_at IS NOT NULL"
        "   AND lease_expires_at<?),0) expired"
        " FROM tasks WHERE run_id=?",
        (ahora_iso, ahora_iso, ahora_iso, ahora_iso, ahora_iso,
         rid)).fetchone()
    fcounts = {"confirmed": 0, "rejected": 0, "uncertain": 0,
               "pending": 0}
    for r in db.execute(
            "SELECT CASE WHEN e.status='rejected' THEN 'rejected'"
            " WHEN e.status='verified' THEN 'confirmed'"
            " WHEN json_valid(e.meta)"
            "  AND json_extract(e.meta,'$.verdict')='uncertain'"
            "  THEN 'uncertain' ELSE 'pending' END k,"
            " COUNT(*) c FROM events e"
            " WHERE e.run_id=? AND e.type='finding'"
            " AND (e.status='rejected' OR NOT EXISTS("
            "  SELECT 1 FROM events s WHERE s.supersedes=e.seq"
            "  AND s.status<>'rejected'"
            "  AND (s.run_id=? OR s.run_id IS NULL)))"
            " GROUP BY k", (rid, rid)):
        fcounts[r["k"]] = r["c"]
    ftotal = sum(fcounts.values())
    sin_decidir = fcounts["pending"] + fcounts["uncertain"]
    ag_total = ag_done = 0
    familias = {}
    fam_col = "family" if "family" in _cols(db, "agents") else "'muse'"
    for r in db.execute(
            f"SELECT status, {fam_col} fam, COUNT(*) c FROM agents"
            " GROUP BY status, fam"):
        ag_total += r["c"]
        if r["status"] == "done":
            ag_done += r["c"]
        fam = r["fam"] or "muse"
        familias[fam] = familias.get(fam, 0) + r["c"]
    usage = _run_usage(db, run)
    coverage = _cost_coverage(db, run)
    if _cost_known(db, run):
        usd = f"{usage['u']:.4f}".rstrip("0").rstrip(".")
        if "." in usd and len(usd.split(".")[1]) < 2:
            usd += "0"
        coste = (f"Coste (usage): ${usd} registrado"
                 f" · {usage['c']} filas usage"
                 f" · cobertura {coverage['tasks_with_usage']}/"
                 f"{coverage['tasks_done']} tareas hechas con usage"
                 f" · tokens {usage['i'] + usage['o']}")
    else:
        coste = (f"Coste (usage): desconocido"
                 f" · {usage['c']} filas usage"
                 f" · cobertura {coverage['tasks_with_usage']}/"
                 f"{coverage['tasks_done']} tareas hechas con usage"
                 " · no consta, no es cero")
    outbox_total = 0
    outbox_estados = {}
    if "dispatch_outbox" in _tables(db):
        for r in db.execute(
                "SELECT status, COUNT(*) c FROM dispatch_outbox"
                " WHERE run_id=? GROUP BY status", (rid,)):
            outbox_total += r["c"]
            outbox_estados[r["status"]] = r["c"]
    epoch = run["coordinator_epoch"] \
        if "coordinator_epoch" in run.keys() else 0
    ev = db.execute(
        "SELECT COUNT(*) c, MAX(ts) mx FROM events WHERE run_id=?",
        (rid,)).fetchone()
    needs_q = db.execute(
        "SELECT COUNT(*) c FROM events e WHERE e.run_id=?"
        " AND e.type IN ('question','blocker','approval-request')"
        " AND e.status<>'rejected' AND NOT EXISTS("
        "  SELECT 1 FROM events s WHERE s.supersedes=e.seq"
        "  AND s.status<>'rejected'"
        "  AND (s.run_id=? OR s.run_id IS NULL))",
        (rid, rid)).fetchone()["c"]
    created = _expiry_dt(run["created_at"])
    finished = _expiry_dt(run["finished_at"]) if run["finished_at"] \
        else None
    dur = _parte_dur(((finished or ahora) - created).total_seconds()) \
        if created else "?"
    estado = f"cerrado ({run['outcome']})" if run["finished_at"] \
        else "en curso"
    modo = "/".join(x for x in (run["mode"], run["level"]) if x) \
        or "sin modo"
    if run["finished_at"]:
        siguiente = f"run cerrado ({run['outcome']})"
    else:
        partes = []
        if t["expired"]:
            partes.append(
                f"reclamar o cerrar {t['expired']} con lease vencido")
        if t["live"] or t["pending"]:
            partes.append(
                f"terminar {t['live']} en curso y"
                f" {t['pending']} pendientes")
        if sin_decidir:
            partes.append(f"decidir {sin_decidir} hallazgos")
        siguiente = "; ".join(partes) or \
            "nada abierto en tareas/hallazgos; cierre e informe si aplica"
    if t["blocked"] or needs_q:
        necesita = (f"{t['blocked']} tareas bloqueadas"
                    f" · {needs_q} preguntas/blockers vigentes"
                    " (aprox.: sin convencion needs-human)")
    else:
        necesita = ("nada ahora (0 bloqueadas,"
                    " 0 preguntas/blockers vigentes)")
    if ev["mx"]:
        last = _expiry_dt(ev["mx"])
        hace = _parte_dur((ahora - last).total_seconds()) if last else "?"
        frescura = f"{ev['mx'][:16].replace('T', ' ')} UTC (hace {hace})"
    else:
        frescura = "sin eventos en el run"
    fam_txt = ", ".join(f"{k}={v}" for k, v in sorted(familias.items())) \
        or "ninguna"
    estados_txt = ", ".join(
        f"{k} {v}" for k, v in sorted(outbox_estados.items())) \
        or "ninguna"
    lines = [
        f"Enjambre (run): {_one_line(run['objective'], 90)}"
        f" — {modo}, {estado}, {dur}",
        f"Tareas (tasks): {t['done']}/{t['total']} hechas"
        f" · en curso {t['live']} (running {t['live_running']},"
        f" bloqueadas {t['live_blocked']},"
        f" revision {t['live_review']})"
        f" · lease vencido {t['expired']}"
        f" · pendientes {t['pending']} · fallidas {t['failed']}",
        f"Hallazgos (findings_view): {ftotal}"
        f" · {fcounts['confirmed']} confirmados"
        f" · {fcounts['rejected']} rechazados"
        f" · {sin_decidir} sin decidir"
        f" ({fcounts['pending']} sin verdict"
        f" + {fcounts['uncertain']} inciertos)",
        f"Agentes (agents): {ag_total} en total"
        f" · {ag_done} terminados · familias {fam_txt}",
        coste,
        f"Despachos (dispatch_outbox): {outbox_total} intenciones"
        f" ({estados_txt}) · epoch coordinador {epoch or 0}",
        f"Siguiente (derivado de tasks/findings): {siguiente}",
        f"Te necesita (tasks+events): {necesita}",
        f"Ultimo evento (events.ts): {frescura}"
        f" · {ev['c']} eventos en el run",
    ]
    return "\n".join(lines)


def cmd_parte(db, a):
    _emit(_parte_text(db))


# Dominios de datos que integrity/restore exigen (668): un status
# inventado, un verified sin verdict, JSON roto, coste negativo o
# un BLOB en columna TEXT no son una pizarra integra aunque el
# esquema y integrity_check digan ok.
_DATA_ENUMS = [
    ("events", "status",
     {"proposed", "verified", "rejected", "duplicate"}),
    ("events", "severity", SEVERITIES),
    ("events", "confidence", CONFIDENCES),
    ("events", "type", EVENT_TYPES),
    ("tasks", "status", TASK_STATUSES),
    ("agents", "status", {"planned", "active", "done"}),
    ("verdicts", "status", VERDICT_STATUSES),
    ("verdicts", "final_severity", FINAL_SEVERITIES),
    ("run", "mode", MODES),
    ("run", "level", LEVELS),
    ("run", "outcome", OUTCOMES),
    # 769: ack_impact inventado no es un ack; ''/NULL = pendiente
    # o legado sin impacto, superado/rechazado los escribe la
    # propia pizarra al superseder/rechazar.
    ("deliveries", "ack_impact",
     {"", "no-afecta", "ajusto", "bloqueado", "superado",
      "rechazado", "duplicado"}),
    ("dispatch_outbox", "status",
     {"intended", "spawn-unknown", "claimed", "done",
      "superseded"}),
    ("task_attempts", "kind", ATTEMPT_KINDS),
    ("run_limites", "activo", {0, 1}),
]
# Listas JSON cuyos elementos son siempre textos (769): topics=
# [1,2] parsea como lista pero rompe suscripciones/fanout.
_DATA_JSON_STR_LIST = {
    ("agents", "topics"), ("agents", "files"),
    ("tasks", "depends_on"), ("tasks", "files"),
    ("events", "topics"), ("events", "files"),
    ("run", "modes_visited"),
}
# Columnas marca temporal (769): ''/NULL legado vale (defaults de
# migracion), un texto no ISO ('ayer') no.
_DATA_TS = [
    ("run", "created_at"), ("run", "finished_at"),
    ("agents", "created_at"), ("agents", "heartbeat_at"),
    ("tasks", "created_at"), ("tasks", "started_at"),
    ("tasks", "finished_at"), ("tasks", "lease_expires_at"),
    ("events", "ts"), ("deliveries", "created_at"),
    ("deliveries", "ack_at"), ("reservations", "created_at"),
    ("reservations", "expires_at"), ("usage", "ts"),
    ("verdicts", "ts"), ("tasks", "assigned_at"),
    ("dispatch_outbox", "created_at"),
    ("dispatch_outbox", "deadline_at"),
    ("verdicts", "ts"),
    ("task_attempts", "reserved_at"),
    ("task_attempts", "claimed_at"),
    ("task_attempts", "deadline_at"),
    ("task_attempts", "ended_at"),
    ("artifacts", "created_at"),
    ("run_limites", "created_at"), ("run_limites", "updated_at"),
]
_DATA_JSON = [
    ("agents", "topics", list), ("agents", "files", list),
    ("tasks", "depends_on", list), ("tasks", "files", list),
    ("tasks", "meta", dict), ("events", "topics", list),
    ("events", "files", list), ("events", "meta", dict),
    ("run", "modes_visited", list), ("run", "close_history", list),
    ("run_limites", "ampliaciones", list),
]
_DATA_NONNEG = [
    ("tasks", "input_tokens"), ("tasks", "output_tokens"),
    ("tasks", "cost_usd"), ("tasks", "reopens"),
    ("usage", "input_tokens"), ("usage", "output_tokens"),
    ("usage", "cost_usd"), ("run", "errors_before"),
    ("run", "errors_after"), ("run", "state_version"),
    ("run", "reconciled_seq"), ("agents", "last_seen_seq"),
    ("agents", "backfill_from_seq"), ("agent_seen", "last_seen_seq"),
    ("agent_topics", "since_seq"), ("agent_files", "since_seq"),
    ("run", "coordinator_epoch"),
    ("dispatch_outbox", "attempt"),
    ("dispatch_outbox", "coordinator_epoch"),
    ("task_attempts", "ronda"), ("task_attempts", "bytes_arranque"),
    ("artifacts", "bytes"),
    ("run_limites", "max_agentes_intento"),
    ("run_limites", "max_concurrencia"),
    ("run_limites", "max_rondas"),
    ("run_limites", "max_minutos_pared_agente"),
    ("run_limites", "max_minutos_pared_run"),
    ("run_limites", "max_bytes_arranque_agente"),
    ("run_limites", "max_bytes_arranque_total"),
    ("run_limites", "ronda_actual"),
]


def _data_problems(db):
    """Problemas de datos (lista acotada de textos) sobre las
    tablas/columnas presentes: legado incompleto no explota, solo
    se comprueba lo que existe. Huerfanos por relacion esperada
    aunque la FK falte en el esquema (665), duplicados que el
    indice unico prohibe aunque el indice falte (667), tipos
    SQLite ajenos a la columna (BLOB en TEXT, texto en INTEGER),
    NULL en NOT NULL, enums, JSON, rangos, verified/rejected de
    finding/claim sin verdict que lo sostenga, run id!=1 y
    sqlite_sequence por detras del maximo (reutilizacion, 666)."""
    exp = _expected_schema()
    tables = _tables(db)
    cols = {t: set(_cols(db, t)) for t in SCHEMA_TABLES & tables}
    problems = []

    def add(msg):
        if len(problems) < 50:
            problems.append(msg)

    def count(sql, params=()):
        try:
            return db.execute(sql, params).fetchone()[0]
        except sqlite3.Error:
            return 0

    # Tipos y NOT NULL segun la columna esperada.
    type_ok = {"TEXT": ("text", "null"), "INTEGER": ("integer", "null"),
               "REAL": ("integer", "real", "null")}
    for t in sorted(cols):
        for col, (typ, _pk, _hidden, notnull, _dflt) in \
                exp["tables"][t]["cols"].items():
            if col not in cols[t] or typ not in type_ok:
                continue
            ok_types = ",".join(f"'{x}'" for x in type_ok[typ])
            n = count(f"SELECT COUNT(*) FROM {t}"
                      f" WHERE typeof({col}) NOT IN ({ok_types})")
            if n:
                add(f"tipo:{t}.{col}:{n} filas no {typ}")
            if notnull:
                n = count(f"SELECT COUNT(*) FROM {t}"
                          f" WHERE {col} IS NULL")
                if n:
                    add(f"notnull:{t}.{col}:{n} filas NULL")
    # Huerfanos de cada relacion esperada, FK presente o no.
    for t in sorted(cols):
        for (col, ref_t, ref_c) in exp["tables"][t]["fks"]:
            if col not in cols[t] or ref_t not in cols \
                    or ref_c not in cols[ref_t]:
                continue
            n = count(f"SELECT COUNT(*) FROM {t} x"
                      f" WHERE x.{col} IS NOT NULL AND NOT EXISTS"
                      f" (SELECT 1 FROM {ref_t} y"
                      f"  WHERE y.{ref_c}=x.{col})")
            if n:
                add(f"huerfano:{t}.{col}->{ref_t}.{ref_c}:{n}")
    # Duplicados que los indices unicos prohiben.
    if {"event_seq", "recipient"} <= cols.get("deliveries", set()):
        n = count("SELECT COUNT(*) FROM (SELECT 1 FROM deliveries"
                  " GROUP BY event_seq,recipient HAVING COUNT(*)>1)")
        if n:
            add(f"duplicado:deliveries(event_seq,recipient):{n} grupos")
    if {"run_id", "idempotency_key"} <= cols.get("usage", set()):
        n = count("SELECT COUNT(*) FROM (SELECT 1 FROM usage"
                  " WHERE idempotency_key IS NOT NULL"
                  " GROUP BY run_id,idempotency_key"
                  " HAVING COUNT(*)>1)")
        if n:
            add(f"duplicado:usage(run_id,idempotency_key):{n} grupos")
    # Enums (NULL vale donde la columna lo admite).
    for t, col, domain in _DATA_ENUMS:
        if col not in cols.get(t, set()):
            continue
        marks = ",".join("?" * len(domain))
        n = count(f"SELECT COUNT(*) FROM {t} WHERE {col} IS NOT NULL"
                  f" AND {col} NOT IN ({marks})", sorted(domain))
        if n:
            add(f"enum:{t}.{col}:{n} filas fuera de dominio")
    # JSON parseable del tipo esperado ('' legado = vacio).
    for t, col, kind in _DATA_JSON:
        if col not in cols.get(t, set()):
            continue
        bad = 0
        try:
            rows = db.execute(f"SELECT {col} FROM {t}").fetchall()
        except sqlite3.Error:
            continue
        for (value,) in rows:
            if value is None or value == "":
                continue
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError, RecursionError):
                bad += 1
                continue
            # jlist legado acepta un string JSON como lista de uno.
            if not isinstance(parsed, kind) and not (
                    kind is list and isinstance(parsed, str)):
                bad += 1
            elif isinstance(parsed, list) and \
                    (t, col) in _DATA_JSON_STR_LIST and any(
                        not isinstance(x, str) for x in parsed):
                bad += 1
        if bad:
            add(f"json:{t}.{col}:{bad} filas no {kind.__name__} JSON")
    # Rangos: coste/tokens/contadores nunca negativos ni infinitos.
    for t, col in _DATA_NONNEG:
        if col not in cols.get(t, set()):
            continue
        n = count(f"SELECT COUNT(*) FROM {t} WHERE {col}<0"
                  f" OR {col}!= {col}")
        if n:
            add(f"rango:{t}.{col}:{n} filas negativas")
    for t in ("tasks", "usage"):
        if "cost_usd" in cols.get(t, set()):
            n = count(f"SELECT COUNT(*) FROM {t}"
                      " WHERE cost_usd>1e308")
            if n:
                add(f"rango:{t}.cost_usd:{n} filas no finitas")
    # finding/claim verified o rejected exige verdict que lo diga.
    if {"status", "type", "seq"} <= cols.get("events", set()) \
            and {"event_seq", "status"} <= cols.get("verdicts", set()):
        n = count(
            "SELECT COUNT(*) FROM events e WHERE e.type IN"
            " ('finding','claim') AND e.status='verified' AND NOT"
            " EXISTS(SELECT 1 FROM verdicts v"
            "  WHERE v.event_seq=e.seq AND v.status='confirmed')")
        if n:
            add(f"verified-sin-verdict:events:{n}")
        n = count(
            "SELECT COUNT(*) FROM events e WHERE e.type IN"
            " ('finding','claim') AND e.status='rejected' AND NOT"
            " EXISTS(SELECT 1 FROM verdicts v"
            "  WHERE v.event_seq=e.seq AND v.status='rejected')"
            " AND e.rejected_by IS NULL") \
            if "rejected_by" in cols["events"] else 0
        if n:
            add(f"rejected-sin-verdict:events:{n}")
    # run: una sola fila y es id=1 (CHECK ausente no lo garantiza).
    if "id" in cols.get("run", set()):
        n = count("SELECT COUNT(*) FROM run WHERE id!=1")
        if n:
            add(f"run-id:run:{n} filas id!=1")
        n = count("SELECT COUNT(*) FROM run")
        if n > 1:
            add(f"run-id:run:{n} filas")
    for t, pk in (("events", "seq"), ("deliveries", "id"),
                  ("usage", "id"), ("verdicts", "id"),
                  ("task_attempts", "id"), ("artifacts", "id")):
        if pk in cols.get(t, set()):
            n = count(f"SELECT COUNT(*) FROM {t} WHERE {pk}<=0")
            if n:
                add(f"rango:{t}.{pk}:{n} filas <=0")
    # 769: referencias y formatos que la huella FK no ve.
    # token_hash: sha256 hex o nada ('' legado = sin token); un
    # 'zz' deja al agente inautenticable para siempre en silencio.
    if "token_hash" in cols.get("agents", set()):
        bad = 0
        for (value,) in db.execute(
                "SELECT token_hash FROM agents"
                " WHERE token_hash IS NOT NULL AND token_hash<>''"):
            if not isinstance(value, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", value):
                bad += 1
        if bad:
            add(f"formato:agents.token_hash:{bad} filas no sha256")
    # Marcas temporales ISO parseables.
    for t, col in _DATA_TS:
        if col not in cols.get(t, set()):
            continue
        bad = 0
        try:
            values = db.execute(
                f"SELECT {col} FROM {t} WHERE {col} IS NOT NULL"
                f" AND {col}<>''").fetchall()
        except sqlite3.Error:
            continue
        for (value,) in values:
            if not isinstance(value, str):
                bad += 1
                continue
            try:
                datetime.fromisoformat(
                    value.replace("Z", "+00:00"))
            except ValueError:
                bad += 1
        if bad:
            add(f"formato:{t}.{col}:{bad} filas no ISO")
    # depends_on fantasma/autorreferencia y ciclos de
    # depends_on/parent_id: deps_done y el arbol de tareas los
    # dan por no-hechos para siempre sin decir por que.
    if {"id", "depends_on"} <= cols.get("tasks", set()):
        task_ids = {r[0] for r in db.execute("SELECT id FROM tasks")}
        ghost = 0
        dep_graph = {}
        for tid, raw in db.execute(
                "SELECT id,depends_on FROM tasks"):
            try:
                deps = json.loads(raw) if raw else []
            except (ValueError, TypeError):
                continue
            if isinstance(deps, str):
                deps = [deps]
            if not isinstance(deps, list):
                continue
            dep_graph[tid] = [d for d in deps
                              if isinstance(d, str) and d in task_ids]
            ghost += sum(1 for d in deps
                         if not isinstance(d, str)
                         or d not in task_ids)
        if ghost:
            add(f"huerfano:tasks.depends_on:{ghost} referencias")
        cyclic = _cyclic_nodes(dep_graph)
        if cyclic:
            add(f"ciclo:tasks.depends_on:{len(cyclic)} tareas")
        if "parent_id" in cols["tasks"]:
            parent_graph = {
                tid: [par] for tid, par in db.execute(
                    "SELECT id,parent_id FROM tasks"
                    " WHERE parent_id IS NOT NULL")
                if par in task_ids}
            cyclic = _cyclic_nodes(parent_graph)
            if cyclic:
                add(f"ciclo:tasks.parent_id:{len(cyclic)} tareas")
    # run_id fantasma: filas creadas durante el run vigente pero
    # con otro run_id son invisibles en toda vista del run. Las
    # de runs anteriores (ts anterior a la creacion del vigente)
    # son historia legitima y no se marcan.
    if {"run_id", "created_at"} <= cols.get("run", set()):
        run = db.execute(
            "SELECT run_id,created_at FROM run WHERE id=1"
        ).fetchone()
        if run and run[0] and isinstance(run[1], str):
            for t, ts_col in (("events", "ts"),
                              ("tasks", "created_at"),
                              ("usage", "ts")):
                if {"run_id", ts_col} <= cols.get(t, set()):
                    n = count(
                        f"SELECT COUNT(*) FROM {t}"
                        " WHERE run_id IS NOT NULL AND run_id<>?"
                        f" AND {ts_col}>=?", (run[0], run[1]))
                    if n:
                        add(f"run-id-fantasma:{t}:{n} filas"
                            " invisibles en el run vigente")
    for msg in _sequence_problems(db):
        add(msg)
    return problems


def _cyclic_nodes(graph):
    """Nodos que estan en un ciclo dirigido (DFS iterativo)."""
    state = {}  # 1=en pila, 2=hecho
    cyclic = set()
    for root in graph:
        if state.get(root):
            continue
        stack = [(root, iter(graph.get(root, ())))]
        path = [root]
        state[root] = 1
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if state.get(nxt) == 1:
                    cyclic.update(path[path.index(nxt):])
                elif not state.get(nxt):
                    state[nxt] = 1
                    path.append(nxt)
                    stack.append((nxt, iter(graph.get(nxt, ()))))
                    advanced = True
                    break
            if not advanced:
                state[node] = 2
                stack.pop()
                path.pop()
    return cyclic


def _integrity(db):
    """Integridad sin migrar, honesta en legado: huecos reales
    siempre listados y ok = integra o migrable (uv0/1/2 genuino
    con huecos da ok con los huecos a la vista; uv<2 sin nucleo,
    esquema envenenado, sin-run con datos o futuro da ok=False)."""
    try:
        rows = [r[0] for r in db.execute("PRAGMA integrity_check")]
    except sqlite3.DatabaseError as e:
        rows = [f"error: {e}"]
    tables = _tables(db)
    version = db.execute("PRAGMA user_version").fetchone()[0]
    migrable, missing_tables, missing_cols = _legacy_migratable_gaps(
        db, version)
    if version > SCHEMA_VERSION:
        migrable = False
    problems = _schema_problems(db)
    try:
        fk = [dict(r) for r in db.execute("PRAGMA foreign_key_check")]
    except sqlite3.DatabaseError as e:
        fk = [{"error": str(e)}]
    counts = {}
    for t in sorted(SCHEMA_TABLES & tables):
        counts[t] = db.execute(
            f"SELECT COUNT(*) c FROM {t}").fetchone()["c"]
    has_run = False
    if "run" in tables and "id" in _cols(db, "run"):
        has_run = db.execute(
            "SELECT 1 FROM run WHERE id=1").fetchone() is not None
    norun = _norun_with_data(db)
    try:
        data_problems = _data_problems(db)
    except sqlite3.Error as e:
        data_problems = [f"error: {e}"]
    chain_problems, chain = _chain_problems(db)
    data_problems = data_problems + chain_problems
    ok = (rows == ["ok"] and not fk and migrable and has_run
          and not norun and not _schema_poisoned(problems)
          and not problems["missing_fks"]
          and not problems["missing_autoincrement"]
          and not problems["missing_checks"]
          and not data_problems)
    return {"ok": ok, "integrity_check": rows,
            "foreign_key_violations": fk,
            "missing_tables": missing_tables,
            "missing_columns": missing_cols, "has_run": has_run,
            "migrable": migrable, "norun_with_data": norun,
            "extra_objects": problems["extra_objects"],
            "bad_objects": problems["bad_objects"],
            "extra_columns": problems["extra_columns"],
            "missing_indexes": problems["missing_indexes"],
            "missing_fks": problems["missing_fks"],
            "missing_autoincrement":
                problems["missing_autoincrement"],
            "missing_checks": problems["missing_checks"],
            "data_problems": data_problems, "chain": chain,
            "user_version": version,
            "schema_version": SCHEMA_VERSION, "counts": counts}


def cmd_integrity(db, a):
    result = _integrity(db)
    out(result)
    if not result["ok"]:
        raise SystemExit(1)


def _same_path(a, b):
    if os.path.realpath(a) == os.path.realpath(b):
        return True
    try:
        return os.path.exists(a) and os.path.exists(b) \
            and os.path.samefile(a, b)
    except OSError:
        return False


def _fsync_dir(path):
    try:
        fd = os.open(os.path.dirname(os.path.abspath(path)),
                     os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _cleanup_tmp(tmp):
    for suffix in ("", "-wal", "-shm", "-journal"):
        with contextlib.suppress(OSError):
            os.unlink(tmp + suffix)
    with contextlib.suppress(OSError):
        os.unlink(_marker_path(tmp))
    # Backup previo de migracion del propio tmp (restore de una
    # copia vieja): es temporal como el tmp, no un respaldo del
    # operador junto a su pizarra.
    import glob as _glob
    for _bak in _glob.glob(tmp + ".bak-v*"):
        with contextlib.suppress(OSError):
            os.unlink(_bak)


def _backup_to(db, dest, force=False):
    dest = os.path.expanduser(dest)
    if not dest:
        raise SystemExit("backup destino vacio")
    if os.path.isdir(dest):
        raise SystemExit(f"backup destino es un directorio: {dest}")
    if dest.endswith(("-wal", "-shm", "-journal")) \
            or dest.endswith(".board-marker.json"):
        # 669: pisar el -wal/-shm/-journal de OTRA pizarra con
        # --force destruia sus escrituras vivas; un destino con
        # forma de sidecar/marcador nunca es un backup.
        raise SystemExit(
            f"backup destino parece sidecar/marcador de una"
            f" pizarra: {dest}; elige un archivo de backup")
    if not os.path.islink(dest):
        _require_regular_file(dest, "backup destino")
    parent = os.path.dirname(os.path.abspath(dest))
    if not os.path.isdir(parent):
        # 439: crear el arbol en silencio esconde un typo de ruta.
        raise SystemExit(
            f"backup: el directorio destino no existe o no es directorio: {parent};"
            " crealo antes o elige otra ruta (no se crea en"
            " silencio)")
    db_path = getattr(db, "db_path", None)
    if db_path and db_path != ":memory:":
        # La propia db, su -wal/-shm/-journal o su marcador como destino
        # (tambien por alias/symlink/hardlink) pierde escrituras
        # vivas al reemplazar el inodo: rechazado en el CLI, no
        # solo en la guardia MCP.
        for protected in (db_path, db_path + "-wal", db_path + "-shm",
                          db_path + "-journal", _marker_path(db_path)):
            if _same_path(dest, protected):
                raise SystemExit(
                    f"backup destino es la propia pizarra o su"
                    f" sidecar/marcador: {dest}; elige otro archivo")
    if os.path.lexists(dest) and not force:
        raise SystemExit(f"backup ya existe: {dest} (usa --force)")
    result = _integrity(db)
    if not result["ok"]:
        raise SystemExit(f"no se respalda una pizarra corrupta: {result}")
    tmp = dest + ".tmp-" + secrets.token_hex(4)
    try:
        db.execute("VACUUM INTO ?", (tmp,))
        # 603: backup siempre 0600, no hereda el modo de la db
        # (0640 dejaba token_hash/lease legibles por grupo).
        os.chmod(tmp, 0o600)
        with open(tmp, "rb") as f:
            os.fsync(f.fileno())
        # Conteos e integridad del archivo publicado, no de antes
        # del VACUUM (escritores concurrentes los descuadraban).
        tdb = connect(tmp, read_only=True)
        try:
            tresult = _integrity(tdb)
        finally:
            tdb.close()
        if not tresult["ok"]:
            raise SystemExit(
                f"backup generado no pasa integridad: {tresult}")
        with open(tmp, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        if force:
            os.replace(tmp, dest)
        else:
            # Publicacion sin pisar: si el destino aparecio durante
            # el backup, link falla EEXIST y el sentinel queda.
            try:
                os.link(tmp, dest)
            except FileExistsError:
                raise SystemExit(
                    f"backup ya existe: {dest} (aparecio durante el"
                    " backup; usa --force)")
            os.unlink(tmp)
        _fsync_dir(dest)
    except SystemExit:
        raise
    except (OSError, sqlite3.Error) as e:
        raise SystemExit(f"backup no puede escribir en {dest}: {e}")
    finally:
        _cleanup_tmp(tmp)
    return {"ok": True, "backup": dest, "sha256": digest,
            "bytes": os.path.getsize(dest),
            "counts": tresult["counts"]}


def cmd_backup(db, a):
    # 747: copiar la pizarra (hashes/leases incluidos) y mas
    # con --force sobre un fichero arbitrario exige lider
    # autenticado en pizarra con tokens; legado como antes.
    _check_sin_secretos(db, [("path", a.path, False),
                             ("by", getattr(a, "by", None) or "",
                              False)], "backup")
    _require_leader_en_roster(
        _roster_dicts(db), getattr(a, "by", None),
        getattr(a, "by_token", None)
        or getattr(a, "agent_token", None), "backup")
    out(_backup_to(db, a.path, a.force))


def _auto_backup(db, kind):
    """575: backup automatico junto a la pizarra
    (<db>.bak-auto-<kind>-<ts>-<hex>) con rotacion de los 3
    ultimos .bak-auto-* de esa db. Sin ruta de db (memoria)
    devuelve None declarado, no inventa destino."""
    db_path = getattr(db, "db_path", None)
    if not db_path or db_path == ":memory:":
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    dest = (f"{db_path}.bak-auto-{kind}-{stamp}-"
            f"{secrets.token_hex(3)}")
    info = _backup_to(db, dest)
    import glob as _glob
    autos = sorted(_glob.glob(db_path + ".bak-auto-*"),
                   key=lambda f: os.path.getmtime(f)
                   if os.path.exists(f) else 0)
    for old in autos[:-3]:
        with contextlib.suppress(OSError):
            os.unlink(old)
    return info["backup"]


def _append_runs_log(db, result):
    """578: registro longitudinal runs.jsonl junto a la pizarra:
    una linea por cierre (re-cierre incluido, marcado en
    close_history) con outcome/cobertura/reconciliacion/backup,
    para serie entre runs sin depender de cada .db."""
    db_path = getattr(db, "db_path", None)
    if not db_path or db_path == ":memory:":
        return None
    path = os.path.join(os.path.dirname(os.path.abspath(db_path)),
                        "runs.jsonl")
    _run_row = db.execute(
        "SELECT created_at FROM run WHERE id=1").fetchone()
    _dur = None
    try:
        if _run_row and result.get("finished_at"):
            _dur = (datetime.fromisoformat(result["finished_at"])
                    - datetime.fromisoformat(_run_row[0])
                    ).total_seconds()
    except (ValueError, TypeError):
        _dur = None
    line = {"ts": now(), "db": os.path.basename(db_path),
            "started_at": _run_row[0] if _run_row else None,
            "duration_s": _dur,
            "run_id": result.get("run_id"),
            "mode": result.get("mode"),
            "level": result.get("level"),
            "outcome": result.get("outcome"),
            "finished_at": result.get("finished_at"),
            "cost_known": result.get("cost_known"),
            "cost_coverage": result.get("cost_coverage"),
            "agents_reconciled_done":
                result.get("agents_reconciled_done"),
            "agents_still_active":
                result.get("agents_still_active"),
            "backup": result.get("backup")}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")
    return path


def _stat_fingerprint(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _classify_restore_target(install):
    """Clasifica el destino SIN mutarlo: absent/empty/corrupt son
    reemplazables, board (sana, incompleta, envenenada, sin-run o
    legada) se restaura in-place, ajena sana y futura se rechazan.
    Para board deja una conexion sonda abierta con data_version
    capturado: detecta escrituras confirmadas durante la
    validacion del backup (restore no las pisa en silencio)."""
    info = {"kind": None, "probe": None, "fingerprint": None,
            "data_version": None, "schema_version": None,
            "user_version": None}
    if os.path.isdir(install):
        raise SystemExit(
            f"restore destino es un directorio: {install}")
    _require_regular_file(install, "restore destino")
    info["fingerprint"] = _stat_fingerprint(install)
    if info["fingerprint"] is None:
        info["kind"] = "absent"
        return info
    if info["fingerprint"][2] == 0:
        info["kind"] = "empty"
        return info
    uri = "file:" + _pct_quote(os.path.abspath(install)) \
        + "?mode=ro"
    try:
        vdb = sqlite3.connect(uri, uri=True, timeout=5,
                              isolation_level=None)
        try:
            vdb.row_factory = sqlite3.Row
            version = vdb.execute(
                "PRAGMA user_version").fetchone()[0]
            tables = _tables(vdb)
            is_board = _is_board_schema(vdb)
        finally:
            vdb.close()
    except sqlite3.OperationalError as e:
        if "unable to open" not in str(e).lower() \
                and "readonly" not in str(e).lower():
            info["kind"] = "corrupt"
            return info
        # WAL sin -shm legible solo RW: clasificar con la sonda.
        version = tables = is_board = None
    except sqlite3.DatabaseError:
        info["kind"] = "corrupt"
        return info
    if version is not None:
        if version > SCHEMA_VERSION:
            raise SystemExit(
                f"restore destino de version futura (user_version="
                f"{version}); no se pisa, actualiza board.py")
        if tables and not is_board:
            raise SystemExit(
                f"restore destino es una db ajena sana: {install};"
                " no se pisa una db que no es pizarra")
        if not tables:
            info["kind"] = "empty"
            return info
    probe = sqlite3.connect(install, timeout=5, isolation_level=None)
    probe.row_factory = sqlite3.Row
    try:
        probe.execute("PRAGMA busy_timeout=250")
        version = probe.execute("PRAGMA user_version").fetchone()[0]
        tables = _tables(probe)
        if version > SCHEMA_VERSION:
            raise SystemExit(
                f"restore destino de version futura (user_version="
                f"{version}); no se pisa, actualiza board.py")
        if tables and not _is_board_schema(probe):
            raise SystemExit(
                f"restore destino es una db ajena sana: {install};"
                " no se pisa una db que no es pizarra")
        if not tables:
            probe.close()
            info["kind"] = "empty"
            return info
        info["data_version"] = probe.execute(
            "PRAGMA data_version").fetchone()[0]
        info["schema_version"] = probe.execute(
            "PRAGMA schema_version").fetchone()[0]
        info["user_version"] = version
    except BaseException:
        with contextlib.suppress(Exception):
            probe.close()
        if isinstance(sys.exc_info()[1], sqlite3.DatabaseError):
            info["kind"] = "corrupt"
            return info
        raise
    info["kind"] = "board"
    info["probe"] = probe
    return info


def cmd_restore(db, a):
    """Restore validado en tmp ANTES de tocar el destino, tambien
    sobre destino ausente/vacio/corrupto/incompleto (la
    recuperacion de desastre no exige una pizarra ya sana).
    Destino board se restaura in-place (backup API, mismo inodo);
    corrupto se reemplaza el archivo tras revalidar identidad.
    Escrituras confirmadas durante la validacion abortan el
    restore con el destino intacto, no se pisan en silencio."""
    if not a.yes:
        raise SystemExit("restore reemplaza la pizarra actual: exige --yes")
    src = os.path.expanduser(a.path)
    target = getattr(db, "db_path", None) or getattr(a, "db", None)
    if not target or target == ":memory:":
        raise SystemExit("restore necesita una pizarra en archivo")
    if os.path.isdir(src) or not os.path.exists(src):
        raise SystemExit(f"backup no existe: {src}")
    _require_regular_file(src, "backup origen")
    install = os.path.realpath(target)
    parent = os.path.dirname(os.path.abspath(install))
    if not os.path.isdir(parent):
        # 439: idem backup, sin crear el arbol en silencio.
        raise SystemExit(
            f"restore: el directorio destino no existe o no es directorio: {parent};"
            " crealo antes o elige otra ruta (no se crea en"
            " silencio)")
    for protected in (target, install, install + "-wal",
                      install + "-shm", install + "-journal",
                      target + "-journal", _marker_path(target)):
        if _same_path(src, protected):
            raise SystemExit(
                "restore: origen y destino son el mismo archivo"
                " (o su sidecar/marcador)")
    info = _classify_restore_target(install)
    tmp = install + ".restore-" + secrets.token_hex(4)
    try:
        # --- Validar el backup en tmp; destino aun no se toca. ---
        uri = "file:" + _pct_quote(os.path.abspath(src)) \
            + "?mode=ro"
        try:
            sdb = sqlite3.connect(uri, uri=True)
            sdb.row_factory = sqlite3.Row
            try:
                check = [r[0] for r in
                         sdb.execute("PRAGMA integrity_check")]
                version = sdb.execute(
                    "PRAGMA user_version").fetchone()[0]
                if check != ["ok"]:
                    raise SystemExit(
                        f"backup corrupto (integrity_check): {check}")
                if version > SCHEMA_VERSION:
                    raise SystemExit(
                        "backup de version futura"
                        f" (user_version={version})")
                if not _is_board_schema(sdb) or not _tables(sdb):
                    raise SystemExit(
                        "backup no es una pizarra (faltan"
                        " tablas/columnas del esquema completo)")
                problems = _schema_problems(sdb)
                if _schema_poisoned(problems):
                    raise SystemExit(
                        "backup con esquema envenenado: objetos"
                        f" extra {problems['extra_objects']}"
                        " definiciones distintas"
                        f" {problems['bad_objects']} columnas extra"
                        f" {problems['extra_columns']}; no se"
                        " restaura")
                if version >= 2:
                    migrable, miss_t, miss_c = \
                        _legacy_migratable_gaps(sdb, version)
                    if not migrable:
                        raise SystemExit(
                            "backup actual incompleto: faltan tablas"
                            f" {miss_t} columnas {miss_c}; no se"
                            " restaura perdiendo datos en silencio")
                if _norun_with_data(sdb):
                    raise SystemExit(
                        "backup sin fila run pero con datos: no se"
                        " restaura huerfanando el run borrado")
                # 747: puerta de identidad sobre el roster que
                # manda (destino con tokens > origen con
                # tokens), comprobada sobre las conexiones ya
                # abiertas que se van a instalar: restaurar un
                # backup viejo no revive tokens rotados sin
                # firma del lider vigente, y una pizarra
                # artesanal con lider auto-acuñado no pisa una
                # pizarra con tokens.
                _src_roster = _roster_dicts(sdb)
                _dst_roster = (_roster_dicts(info["probe"])
                               if info["probe"] is not None
                               else [])
                _manda = (_dst_roster if any(
                    r.get("token_hash") for r in _dst_roster)
                    else _src_roster)
                _require_leader_en_roster(
                    _manda, getattr(a, "by", None),
                    getattr(a, "by_token", None)
                    or getattr(a, "agent_token", None),
                    "restore")
                _hashes = {r["token_hash"] for r in
                           _src_roster + _dst_roster
                           if r.get("token_hash")}
                if _hashes and _contiene_credencial(
                        _hashes, set(),
                        f"{src} {getattr(a, 'by', '') or ''}"):
                    raise SystemExit(
                        "restore rechazado: posible secreto/PII "
                        "en path/by: token-agente (linea 1); el "
                        "valor no se imprime")
                data_problems = _data_problems(sdb)
                if data_problems and version >= SCHEMA_VERSION:
                    # 665-668: huerfanos/duplicados/datos corruptos
                    # se rechazan ANTES de migrar el tmp (la
                    # migracion ya no deduplica ni lava nada).
                    # 765: un backup legado (uv<actual) puede traer
                    # vocabulario/autores pre-migracion; se juzga
                    # tras migrar+normalizar el tmp, con la misma
                    # integrity completa de abajo como puerta.
                    raise SystemExit(
                        "backup con datos corruptos:"
                        f" {data_problems}; no se restaura,"
                        " pizarra actual intacta")
                tdb = sqlite3.connect(tmp)
                try:
                    sdb.backup(tdb)
                finally:
                    tdb.close()
            finally:
                sdb.close()
        except sqlite3.DatabaseError as e:
            raise SystemExit(f"backup corrupto: {src}: {e}")
        try:
            ndb = connect(tmp)
        except SystemExit as e:
            raise SystemExit(
                f"backup no restaurable: {e}; destino intacto")
        try:
            result = _integrity(ndb)
        finally:
            ndb.close()
        if not result["ok"]:
            raise SystemExit(
                f"backup no pasa integridad completa: {result};"
                " pizarra actual intacta")
        with contextlib.suppress(OSError):
            os.unlink(_marker_path(tmp))
        # --- Reverificar el destino antes de pisar. ---
        kind = info["kind"]
        now_fp = _stat_fingerprint(install)
        if kind == "absent" and now_fp is not None:
            raise SystemExit(
                "restore abortado: el destino aparecio durante la"
                " validacion; no se pisa, reintenta")
        if kind in ("empty", "corrupt") and now_fp != info["fingerprint"]:
            raise SystemExit(
                "restore abortado: el destino cambio durante la"
                " validacion; no se pisa, reintenta")
        if kind == "board":
            if now_fp is None or now_fp[:2] != info["fingerprint"][:2]:
                raise SystemExit(
                    "restore abortado: el destino fue reemplazado"
                    " durante la validacion; no se pisa, reintenta")
            probe = info["probe"]
            try:
                probe.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError as e:
                raise SystemExit(
                    "restore abortado: hay un escritor en curso en"
                    f" la pizarra destino ({e}); reintenta cuando"
                    " termine, la pizarra actual queda intacta")
            try:
                changed = (
                    probe.execute("PRAGMA data_version").fetchone()[0]
                    != info["data_version"]
                    or probe.execute(
                        "PRAGMA schema_version").fetchone()[0]
                    != info["schema_version"]
                    or probe.execute(
                        "PRAGMA user_version").fetchone()[0]
                    != info["user_version"])
            finally:
                with contextlib.suppress(sqlite3.Error):
                    probe.execute("ROLLBACK")
            if changed:
                raise SystemExit(
                    "restore abortado: hubo escrituras confirmadas"
                    " en el destino durante la validacion del"
                    " backup; no se pisan en silencio, reintenta"
                    " cuando no haya escritores")
        if info["probe"] is not None:
            info["probe"].close()
            info["probe"] = None
        with contextlib.suppress(Exception):
            db.close()
        # --- Instalar. ---
        if kind == "corrupt":
            # 669: no heredar el modo del corrupto (0660/0644
            # dejaba la restaurada legible por otros).
            os.chmod(tmp, 0o600)
            with open(tmp, "rb") as f:
                os.fsync(f.fileno())
            if _stat_fingerprint(install) != info["fingerprint"]:
                raise SystemExit(
                    "restore abortado: el destino cambio durante"
                    " la validacion; no se pisa, reintenta")
            for suffix in ("-wal", "-shm", "-journal"):
                with contextlib.suppress(OSError):
                    os.unlink(install + suffix)
            os.replace(tmp, install)
            _fsync_dir(install)
        else:
            if kind == "absent":
                # Crear exclusivo: si otro proceso creo el destino
                # en la ventana, abortar en vez de pisarlo.
                try:
                    fd = os.open(install, os.O_WRONLY | os.O_CREAT
                                 | os.O_EXCL, 0o600)
                    os.close(fd)
                except FileExistsError:
                    raise SystemExit(
                        "restore abortado: el destino aparecio"
                        " durante la validacion; no se pisa,"
                        " reintenta")
            src_db = sqlite3.connect(tmp)
            dst_db = sqlite3.connect(install, timeout=0.25,
                                     isolation_level=None)

            def _progress(status, remaining, total):
                # BUSY = un escritor entro tras la reverificacion:
                # abortar ya (destino intacto), no esperar a que
                # confirme para pisarlo despues.
                if status == 5:
                    raise TimeoutError("destino ocupado")

            try:
                dst_db.execute("PRAGMA busy_timeout=250")
                src_db.backup(dst_db, pages=64, progress=_progress,
                              sleep=0.05)
            except (sqlite3.Error, TimeoutError) as e:
                raise SystemExit(
                    "restore abortado: no se pudo escribir en la"
                    f" pizarra destino ({e}); la pizarra actual"
                    " queda intacta")
            finally:
                src_db.close()
                dst_db.close()
            # 669: un destino vacio 0644 conservaba su modo tras
            # el backup API; la restaurada nace siempre 0600.
            with contextlib.suppress(OSError):
                os.chmod(install, 0o600)
            for suffix in ("-wal", "-shm", "-journal"):
                with contextlib.suppress(OSError):
                    os.chmod(install + suffix, 0o600)
    finally:
        if info["probe"] is not None:
            with contextlib.suppress(Exception):
                info["probe"].close()
        _cleanup_tmp(tmp)
    _write_marker(target)
    ndb = connect(target)
    try:
        result = _integrity(ndb)
    finally:
        ndb.close()
    if not result["ok"]:
        raise SystemExit(
            f"restore aplicado pero la integridad posterior no es"
            f" ok: {result}")
    out({"ok": True, "restored_from": src, "db": target,
         "target_kind": info["kind"], "integrity": result})


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        # Sin abreviaturas de opciones largas: --d no es --db.
        # En batch/serve la abreviatura saltaba el aislamiento de
        # la db servida y los comandos bloqueados anidados.
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def _print_message(self, message, file=None):
        stream = getattr(_OUT_TLS, "stream", None)
        if stream is not None:
            stream.write(message)
        else:
            super()._print_message(message, file)


def _build_parser_uncached():
    p = _Parser(description=__doc__)
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True,
                           parser_class=_Parser)

    s = sub.add_parser("init"); s.add_argument("--objective", required=True)
    s.add_argument("--repo", default=""); s.add_argument("--acceptance", default="")
    s.add_argument("--memory", default="")
    s.add_argument("--mode", default=""); s.add_argument("--level", default="")
    s.add_argument("--force-new", action="store_true")
    s.add_argument("--agent", default=None)
    s.add_argument("--reason", default="")
    s.add_argument("--agent-token", default=None)
    s.add_argument("--limites", default=None)
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("close")
    s.add_argument("--outcome", required=True, choices=sorted(OUTCOMES))
    s.add_argument("--reason", default="")
    s.add_argument("--errors-before", type=int, default=None)
    s.add_argument("--errors-after", type=int, default=None)
    s.add_argument("--force", action="store_true")
    s.add_argument("--cost-unknown-reason", default="")
    s.add_argument("--input-tokens", type=int, default=None)
    s.add_argument("--output-tokens", type=int, default=None)
    s.add_argument("--cost-usd", type=float, default=None)
    s.add_argument("--provider", default="claude")
    s.add_argument("--agent", default=None)
    s.add_argument("--report-resultado", default="")
    s.add_argument("--report-evidencia", default="")
    s.add_argument("--report-pendiente", default="")
    s.add_argument("--report-coverage", default="")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_close)

    s = sub.add_parser("agent"); s.add_argument("name")
    s.add_argument("--role", required=True)
    s.add_argument("--family", default=None)
    s.add_argument("--topics", default=""); s.add_argument("--files", default="")
    s.add_argument("--clear-topics", action="store_true")
    s.add_argument("--clear-files", action="store_true")
    s.add_argument("--status", default="active")
    s.add_argument("--by", default=None)
    s.add_argument("--mint-token", action="store_true")
    s.add_argument("--rotate-token", action="store_true")
    s.add_argument("--token-hash", default=None)
    s.add_argument("--agent-token", default=None)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("agent-status"); s.add_argument("name")
    s.add_argument("status"); s.add_argument("--by", default=None)
    s.add_argument("--agent-token", default=None)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_agent_status)

    s = sub.add_parser("heartbeat"); s.add_argument("name")
    s.add_argument("--token", default=None)
    s.add_argument("--task", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_heartbeat)

    s = sub.add_parser("task"); s.add_argument("id")
    s.add_argument("--title", required=True)
    s.add_argument("--detail", default=""); s.add_argument("--depends", default="")
    s.add_argument("--files", default=""); s.add_argument("--namespace", default=None)
    s.add_argument("--parent", default=None); s.add_argument("--meta", default="")
    s.add_argument("--by", default=None)
    s.add_argument("--lease-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_task)

    s = sub.add_parser("claim"); s.add_argument("task"); s.add_argument("agent")
    s.add_argument("--lease-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.add_argument("--by", default=None)
    s.add_argument("--by-token", default=None)
    s.add_argument("--recover-lease", action="store_true")
    s.add_argument("--reserva-token", default=None)
    s.add_argument("--bytes-arranque", type=int, default=0)
    s.add_argument("--ronda", type=int, default=None)
    s.add_argument("--follow-up", action="store_true")
    s.set_defaults(fn=cmd_claim)

    s = sub.add_parser("limites"); s.set_defaults(fn=cmd_limites)

    s = sub.add_parser("reserva-intento")
    s.add_argument("agent"); s.add_argument("--task", default=None)
    s.add_argument("--bytes-arranque", type=int, default=0)
    s.add_argument("--ronda", type=int, default=None)
    s.add_argument("--follow-up", action="store_true")
    s.add_argument("--by", default=None)
    s.add_argument("--by-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_reserva_intento)

    s = sub.add_parser("limites-ampliar")
    s.add_argument("campo"); s.add_argument("valor", type=int)
    s.add_argument("--by", required=True)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_limites_ampliar)

    s = sub.add_parser("artifact")
    s.add_argument("--path", required=True)
    s.add_argument("--task", default=None)
    s.add_argument("--agent", default=None)
    s.add_argument("--sha256", default=None)
    s.add_argument("--bytes", type=int, default=None)
    s.add_argument("--kind", default="")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_artifact)

    s = sub.add_parser("ready"); s.set_defaults(fn=cmd_ready)

    s = sub.add_parser("task-status"); s.add_argument("task"); s.add_argument("status")
    s.add_argument("--evidence", default=""); s.add_argument("--result", default="")
    s.add_argument("--by", default=None)
    s.add_argument("--lease-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.add_argument("--cost-unknown-reason", default="")
    s.set_defaults(fn=cmd_task_status)

    s = sub.add_parser("publish"); s.add_argument("author"); s.add_argument("type")
    s.add_argument("summary"); s.add_argument("--severity", default="info")
    s.add_argument("--confidence", default="suspected")
    s.add_argument("--detail", default=""); s.add_argument("--evidence", default="")
    s.add_argument("--topics", default=""); s.add_argument("--files", default="")
    s.add_argument("--task", default=None); s.add_argument("--to", default="")
    s.add_argument("--supersedes", type=int, default=None)
    s.add_argument("--namespace", default=None)
    s.add_argument("--expect-version", type=int, default=None)
    s.add_argument("--meta", default="")
    s.add_argument("--reply-to", type=int, default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_publish)

    s = sub.add_parser("reject"); s.add_argument("seq", type=int)
    s.add_argument("--by", required=True); s.add_argument("--reason", default="")
    s.add_argument("--evidence", default="")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_reject)

    s = sub.add_parser("verdict"); s.add_argument("seq", type=int)
    s.add_argument("--by", required=True)
    s.add_argument("--status", required=True, choices=sorted(VERDICT_STATUSES))
    s.add_argument("--final-severity", required=True,
                   choices=sorted(FINAL_SEVERITIES))
    s.add_argument("--reason", required=True)
    s.add_argument("--evidence", default="")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_verdict)

    s = sub.add_parser("dedup-candidates")
    s.add_argument("--status", default="proposed",
                   choices=["proposed", "vigentes", "todos"])
    s.add_argument("--band", default="todas",
                   choices=["todas", "sugerir", "cola"])
    s.add_argument("--limit", type=int, default=200)
    s.add_argument("--repo", default="")
    s.set_defaults(fn=cmd_dedup_candidates)

    s = sub.add_parser("dedup")
    s.add_argument("--canonical", type=int, required=True)
    s.add_argument("--dup", type=int, required=True)
    s.add_argument("--by", required=True)
    s.add_argument("--reason", required=True)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_dedup)

    s = sub.add_parser("undedup")
    s.add_argument("--dup", type=int, required=True)
    s.add_argument("--by", required=True)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_undedup)

    s = sub.add_parser("answer"); s.add_argument("seq", type=int)
    s.add_argument("author"); s.add_argument("text")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_answer)

    s = sub.add_parser("reclaim"); s.add_argument("--by", default=None)
    s.add_argument("--task", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_reclaim)

    s = sub.add_parser("dispatch-plan")
    s.add_argument("--clase", default="")
    s.add_argument("--tareas-por-agente", type=int,
                   default=DISPATCH_MAX_TAREAS_AGENTE)
    s.add_argument("--max-agentes", type=int, default=None)
    s.set_defaults(fn=cmd_dispatch_plan)

    s = sub.add_parser("claim-next"); s.add_argument("agent")
    s.add_argument("--clase", default="")
    s.add_argument("--kind", default=None)
    s.add_argument("--perfil", default=None)
    s.add_argument("--max-tareas", type=int,
                   default=DISPATCH_MAX_TAREAS_AGENTE)
    s.add_argument("--ttl-min", type=float, default=None)
    s.add_argument("--robar", action="store_true")
    s.add_argument("--paralelo", action="store_true")
    s.add_argument("--bytes-arranque", type=int, default=0)
    s.add_argument("--ronda", type=int, default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_claim_next)

    s = sub.add_parser("recover")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--entregables-dir", default=".")
    s.add_argument("--ahora", default=None)
    s.set_defaults(fn=cmd_recover)

    s = sub.add_parser("next-actions"); s.set_defaults(fn=cmd_next_actions)

    s = sub.add_parser("inbox"); s.add_argument("agent")
    s.add_argument("--digest", action="store_true")
    s.add_argument("--limit", type=int, default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_inbox)

    s = sub.add_parser("ack"); s.add_argument("agent")
    s.add_argument("seq", type=int); s.add_argument("impact")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_ack)

    s = sub.add_parser("ack-all"); s.add_argument("agent")
    s.add_argument("impact")
    s.add_argument("--include-important", action="store_true")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_ack_all)

    s = sub.add_parser("reserve"); s.add_argument("agent")
    s.add_argument("--files", required=True)
    s.add_argument("--task", default=None)
    s.add_argument("--ttl-min", type=float, default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_reserve)

    s = sub.add_parser("release"); s.add_argument("agent")
    s.add_argument("--task", default=None)
    s.add_argument("--lease-token", default=None)
    s.add_argument("--by", default=None)
    s.add_argument("--agent-token", default=None)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_release)

    s = sub.add_parser("snapshot"); s.add_argument("--json", action="store_true")
    s.add_argument("--full", action="store_true")
    s.add_argument("--findings", action="store_true")
    s.add_argument("--audit", action="store_true")
    s.add_argument("--research", action="store_true")
    s.add_argument("--attempts", action="store_true")
    s.add_argument("--zones", action="store_true")
    s.add_argument("--campaign", action="store_true")
    s.add_argument("--security", action="store_true")
    s.set_defaults(fn=cmd_snapshot)

    s = sub.add_parser("context"); s.add_argument("agent")
    s.add_argument("--task", default=None)
    s.add_argument("--delta", action="store_true")
    s.add_argument("--namespace", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_context)

    s = sub.add_parser("watch"); s.add_argument("--since", type=int, default=0)
    s.add_argument("--seconds", type=float, default=0)
    s.add_argument("--important-only", action="store_true")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("remember"); s.add_argument("text")
    s.add_argument("--path", default="")
    s.add_argument("--by", default=None)
    s.add_argument("--agent-token", default=None)
    # F3 memoria destilada: con --tipo exige proyecto/files/commit.
    s.add_argument("--tipo", default=None)
    s.add_argument("--proyecto", default=None)
    s.add_argument("--files", default="")
    s.add_argument("--commit", default=None)
    s.add_argument("--seq", type=int, default=None)
    s.add_argument("--temas", default="")
    s.add_argument("--supersede", default=None)
    s.set_defaults(fn=cmd_remember)

    s = sub.add_parser("memoria-buscar")
    s.add_argument("--query", required=True)
    s.add_argument("--path", default="")
    s.add_argument("--proyecto", default=None)
    s.add_argument("--files", default="")
    s.add_argument("--repo", default=None)
    s.add_argument("--top-k", type=int, default=5)
    s.set_defaults(fn=cmd_memoria_buscar)

    s = sub.add_parser("wait"); s.add_argument("agent")
    s.add_argument("--seconds", type=float, default=60)
    s.add_argument("--since", type=int, default=0)
    s.add_argument("--include-info", action="store_true")
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_wait)

    s = sub.add_parser("cost"); s.add_argument("task")
    s.add_argument("--input-tokens", type=int, default=0)
    s.add_argument("--output-tokens", type=int, default=0)
    s.add_argument("--usd", type=float, default=0.0)
    s.add_argument("--provider", default=None)
    s.add_argument("--agent", default="")
    s.add_argument("--model", default="")
    s.add_argument("--phase", default="")
    s.add_argument("--idempotency-key", default=None)
    s.add_argument("--force", action="store_true")
    s.add_argument("--by", default=None)
    s.add_argument("--by-token", default=None)
    s.add_argument("--lease-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_cost)

    s = sub.add_parser("report"); s.set_defaults(fn=cmd_report)

    s = sub.add_parser("parte"); s.set_defaults(fn=cmd_parte)

    s = sub.add_parser("dispatch-intent"); s.add_argument("task")
    s.add_argument("--agent", required=True)
    s.add_argument("--by", required=True)
    s.add_argument("--attempt", type=int, default=None)
    s.add_argument("--brief-hash", default=None)
    s.add_argument("--brief-path", default=None)
    s.add_argument("--deliverable", required=True)
    s.add_argument("--deadline", required=True)
    s.add_argument("--zone", default=None)
    s.add_argument("--coordinator-epoch", type=int, default=None)
    s.add_argument("--by-token", default=None)
    s.set_defaults(fn=cmd_dispatch_intent)

    s = sub.add_parser("backup"); s.add_argument("path")
    s.add_argument("--force", action="store_true")
    s.add_argument("--by", default=None)
    s.add_argument("--by-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_backup)

    s = sub.add_parser("restore"); s.add_argument("path")
    s.add_argument("--yes", action="store_true")
    s.add_argument("--by", default=None)
    s.add_argument("--by-token", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_restore)

    s = sub.add_parser("integrity"); s.set_defaults(fn=cmd_integrity)
    s = sub.add_parser("finding-a-tarea"); s.add_argument("seq", type=int)
    s.add_argument("--id", default=None)
    s.add_argument("--title", default=None)
    s.add_argument("--files", default="")
    s.add_argument("--by", default=None)
    s.add_argument("--agent-token", default=None)
    s.set_defaults(fn=cmd_finding_a_tarea)
    s = sub.add_parser("runs"); s.add_argument("--dir", default=".")
    s.set_defaults(fn=cmd_runs)

    s = sub.add_parser("batch"); s.set_defaults(fn=cmd_batch)

    s = sub.add_parser("serve"); s.add_argument("--socket", required=True)
    s.set_defaults(fn=cmd_serve)
    return p

_PARSER = None
_PARSER_LOCK = threading.RLock()


def build_parser():
    """676: parser cacheado (construirlo costaba ~7,6 ms CPU por
    comando en proceso; enjambre ya lo cacheaba en su copia).
    parse_args va bajo lock en _parse_args: argparse no promete
    seguridad entre hilos y serve ya serializa comandos."""
    global _PARSER
    if _PARSER is None:
        with _PARSER_LOCK:
            if _PARSER is None:
                _PARSER = _build_parser_uncached()
    return _PARSER


def _parse_args(argv):
    with _PARSER_LOCK:
        return build_parser().parse_args(argv)



BLOCKED_NESTED = {"serve", "batch", "watch", "wait", "remember",
                  "memoria-buscar", "backup", "restore"}


def _argv_db_override(argv):
    """Override global solo puede venir ANTES del subcomando: tras
    el, --db es literal tras -- o error de opcion del subparser
    (allow_abbrev=False impide que --d se cuele como --db)."""
    return bool(argv) and isinstance(argv[0], str) \
        and argv[0].startswith("-") and argv[0] not in ("-h", "--help")


def _validate_nested(argv, where):
    if not isinstance(argv, list) or not argv or \
            not all(isinstance(x, str) for x in argv):
        raise ValueError(f"{where}: argv debe ser lista de textos")
    if len(argv) > MAX_NESTED_ARGV:
        raise ValueError(
            f"{where}: argv demasiado largo ({len(argv)} >"
            f" {MAX_NESTED_ARGV} argumentos)")
    for x in argv:
        if len(x) > MAX_NESTED_ARG_CHARS:
            raise ValueError(
                f"{where}: argumento demasiado largo (>"
                f" {MAX_NESTED_ARG_CHARS} caracteres)")
        try:
            x.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(
                f"{where}: argv con surrogates no permitido")
    if _argv_db_override(argv):
        raise ValueError(
            f"{where}: opciones globales (--db/--socket y"
            " abreviaturas) no aceptadas; la db es la servida")
    if argv[0] in BLOCKED_NESTED:
        raise ValueError(f"{where}: comando no permitido: {argv[0]}")


def _nested_cred_env(req, where):
    """739: credenciales presentadas en ESTA peticion batch/
    serve ({"argv": [...], "env": {ENJAMBRE_*: token}}). Sin
    env en la peticion, ninguna: el entorno del proceso
    servidor/batch (que puede traer el token del lider
    exportado en su shell) no autentica a quien se conecta.
    Solo las tres claves de credencial, valores texto acotados."""
    if not isinstance(req, dict) or "env" not in req:
        return {}
    env = req["env"]
    if not isinstance(env, dict):
        raise ValueError(f"{where}: env debe ser un objeto")
    out_env = {}
    for k, v in env.items():
        if k not in _CRED_KEYS:
            raise ValueError(
                f"{where}: env solo admite credenciales "
                f"{list(_CRED_KEYS)}, no {k!r}")
        if not isinstance(v, str) or len(v) > 512:
            raise ValueError(
                f"{where}: env.{k} debe ser texto <=512")
        if v:
            out_env[k] = v
    return out_env


def run_argv(argv, default_db=None, cred_env=None):
    """Ejecuta un comando capturando su salida en un buffer POR HILO
    (sin redirect_stdout global: serve concurrente no cruza
    respuestas). Sin reintento del comando entero: un BUSY tras
    escribir duplicaria; el reintento vive en write_txn/BEGIN.
    cred_env (739): dict de credenciales de esta peticion; si
    viene (aunque vacio) sustituye al entorno del proceso para
    ENJAMBRE_*_TOKEN. None = CLI directo, manda el entorno."""
    argv = [str(x) for x in argv]
    if default_db:
        if _argv_db_override(argv):
            return ("opciones globales no aceptadas: la db es la"
                    " servida\n", 1)
        argv = ["--db", default_db] + argv
    buf = io.StringIO()
    _OUT_TLS.stream = buf
    prev_cred = getattr(_CRED_TLS, "env", None)
    if cred_env is not None:
        _CRED_TLS.env = {k: v for k, v in dict(cred_env).items()
                         if k in _CRED_KEYS and v}
    try:
        a = _parse_args(argv)
        # 615: credenciales por entorno si no vienen en argv
        # (MCP/enjambre las pasan asi; el CLI sigue aceptando
        # --lease-token/--token para uso manual).
        if getattr(a, "lease_token", None) is None and \
                _cred_env_value("ENJAMBRE_LEASE_TOKEN"):
            a.lease_token = _cred_env_value("ENJAMBRE_LEASE_TOKEN")
        if a.cmd == "heartbeat" and getattr(a, "token", None) is None \
                and _cred_env_value("ENJAMBRE_LEASE_TOKEN"):
            a.token = _cred_env_value("ENJAMBRE_LEASE_TOKEN")
        if a.cmd == "restore":
            # Restore no abre el destino con connect estricto: su
            # trabajo es justamente reemplazar un destino ausente/
            # vacio/corrupto/incompleto. cmd_restore clasifica el
            # destino sin mutarlo y rechaza ajena sana/futura.
            db = sqlite3.connect(":memory:", factory=BoardConn)
            db.db_path = a.db
        else:
            db = connect(a.db, allow_create=(a.cmd == "init"),
                         read_only=(a.cmd == "integrity"))
        try:
            a.fn(db, a)
        finally:
            with contextlib.suppress(Exception):
                db.close()
        return buf.getvalue(), 0
    except SystemExit as e:
        if e.code is None:
            return buf.getvalue(), 0
        if isinstance(e.code, int):
            return buf.getvalue(), e.code
        buf.write(str(e.code) + "\n")
        return buf.getvalue(), 1
    except sqlite3.DatabaseError as e:
        buf.write(f"error sqlite: {e}\n")
        return buf.getvalue(), 1
    except (OverflowError, RecursionError, re.error, ValueError) as e:
        buf.write(f"error: valor fuera de rango o patron invalido: {e}\n")
        return buf.getvalue(), 1
    except (OSError, UnicodeError) as e:
        buf.write(f"error: {e}\n")
        return buf.getvalue(), 1
    finally:
        _OUT_TLS.stream = None
        _CRED_TLS.env = prev_cred


def _batch_emit(resp):
    # ensure_ascii=True: la respuesta nunca lleva surrogates crudos
    # que maten el proceso al codificar.
    print(json.dumps(resp, ensure_ascii=True), flush=True)


def cmd_batch(db, a):
    """Batch streaming: responde por linea con stdin abierto; rc
    refleja fallos parciales. Linea >MAX_LINE_BYTES se rechaza sin
    bufferizarla entera (se descarta por trozos hasta el salto) y
    una linea parcial sin salto al EOF no se ejecuta. UTF-8
    invalido se rechaza sin ejecutar (nunca se guarda corrupto
    con ok:true)."""
    path = db.execute("PRAGMA database_list").fetchone()["file"]
    if not path:
        raise SystemExit(
            "batch necesita una pizarra en archivo (no :memory:)")
    failures = 0
    stream = sys.stdin.buffer
    while True:
        raw = stream.readline(MAX_LINE_BYTES + 2)
        if not raw:
            break
        if len(raw) > MAX_LINE_BYTES + 1 or (
                len(raw) == MAX_LINE_BYTES + 2
                and not raw.endswith(b"\n")):
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(65536)
            failures += 1
            _batch_emit({"ok": False, "code": 1,
                         "output": "linea demasiado larga"
                                   f" (max {MAX_LINE_BYTES} bytes)"})
            continue
        if not raw.endswith(b"\n"):
            failures += 1
            _batch_emit({"ok": False, "code": 1,
                         "output": "linea parcial sin salto de linea:"
                                   " no se ejecuta"})
            break
        try:
            line = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            failures += 1
            _batch_emit({"ok": False, "code": 1,
                         "output": "linea no es UTF-8 valido:"
                                   " no se ejecuta"})
            continue
        if not line:
            continue
        try:
            req = json.loads(line)
            argv = req["argv"] if isinstance(req, dict) else req
            _validate_nested(argv, "batch")
            text, code = run_argv(
                argv, default_db=path,
                cred_env=_nested_cred_env(req, "batch"))
        except Exception as e:
            text, code = str(e), 1
        if code != 0:
            failures += 1
        _batch_emit({"ok": code == 0, "code": code, "output": text})
    if failures:
        raise SystemExit(1)


def cmd_serve(db, a):
    """Serve sin secuestrar: fichero regular nunca se borra, socket
    existente nunca se desvincula (670: bind sin listen es
    indistinguible de muerto), y al cerrar solo se borra el socket
    propio (nunca el de otro serve que ocupo la ruta). Socket nace
    0600 (umask antes de bind). Handlers acotados con timeout de
    lectura; cola de escritura con deadline: si no entra en
    SERVE_QUEUE_TIMEOUT responde no-ejecutado sin ejecutar."""
    import signal
    import socket as socket_mod
    import socketserver
    import stat as stat_mod
    path = db.execute("PRAGMA database_list").fetchone()["file"]
    if not path:
        raise SystemExit(
            "serve necesita una pizarra en archivo (no :memory:)")
    holder = {"srv": None}
    stop_requested = threading.Event()

    def _stop(signum, frame):
        stop_requested.set()
        srv = holder["srv"]
        if srv is not None:
            threading.Thread(target=srv.shutdown, daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, _stop)
    if os.path.lexists(a.socket):
        st = os.lstat(a.socket)
        if not stat_mod.S_ISSOCK(st.st_mode):
            raise SystemExit(
                f"serve: {a.socket} existe y no es un socket;"
                " no se borra")
        probe = socket_mod.socket(socket_mod.AF_UNIX,
                                  socket_mod.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(a.socket)
        except OSError:
            probe.close()
            # 670: connect rechazado NO prueba muerte: un dueno
            # que hizo bind y aun no listen (o saturado/pausado)
            # se ve igual. Desvincularlo le roba la ruta; el
            # socket existente nunca se borra desde serve.
            raise SystemExit(
                f"serve: {a.socket} ya existe y no responde"
                " (dueno muerto o aun sin listen/saturado: no se"
                " puede distinguir); no se secuestra: si confirmas"
                " que es de un serve muerto borralo tu o elige"
                " otra ruta")
        else:
            probe.close()
            raise SystemExit(
                f"serve: ya hay un serve vivo en {a.socket};"
                " no se secuestra")
    write_lock = threading.Lock()

    class Handler(socketserver.StreamRequestHandler):
        def _send(self, resp):
            self.wfile.write(
                (json.dumps(resp, ensure_ascii=True) + "\n").encode())
            self.wfile.flush()

        def handle(self):
            self.connection.settimeout(SERVE_READ_TIMEOUT)
            while True:
                try:
                    raw = self.rfile.readline(MAX_LINE_BYTES + 2)
                except (OSError, TimeoutError):
                    return
                if not raw:
                    return
                if len(raw) > MAX_LINE_BYTES + 1:
                    with contextlib.suppress(OSError):
                        self._send(
                            {"ok": False, "code": 1,
                             "output": "linea demasiado larga"
                                       f" (max {MAX_LINE_BYTES} bytes)"})
                    return
                if not raw.endswith(b"\n"):
                    with contextlib.suppress(OSError):
                        self._send(
                            {"ok": False, "code": 1,
                             "output": "peticion parcial sin salto"
                                       " de linea: no se ejecuta"})
                    return
                try:
                    line = raw.decode("utf-8").strip()
                except UnicodeDecodeError:
                    resp = {"ok": False, "code": 1,
                            "output": "linea no es UTF-8 valido:"
                                      " no se ejecuta"}
                    try:
                        self._send(resp)
                    except OSError:
                        return
                    continue
                if not line:
                    continue
                try:
                    req = json.loads(line)
                    argv = req["argv"] if isinstance(req, dict) else req
                    _validate_nested(argv, "daemon")
                    cred_env = _nested_cred_env(req, "daemon")
                    if not write_lock.acquire(
                            timeout=SERVE_QUEUE_TIMEOUT):
                        resp = {"ok": False, "code": 1,
                                "output": "cola de serve saturada:"
                                          " peticion NO ejecutada,"
                                          " reintenta"}
                    else:
                        try:
                            text, code = run_argv(
                                argv, default_db=path,
                                cred_env=cred_env)
                        finally:
                            write_lock.release()
                        resp = {"ok": code == 0, "code": code,
                                "output": text}
                except Exception as e:
                    resp = {"ok": False, "code": 1, "output": str(e)}
                try:
                    self._send(resp)
                except (OSError, UnicodeError):
                    return

    class Server(socketserver.ThreadingMixIn,
                 socketserver.UnixStreamServer):
        daemon_threads = True
        request_queue_size = 128
        allow_reuse_address = False
        _handler_sem = threading.BoundedSemaphore(SERVE_MAX_HANDLERS)

        def process_request(self, request, client_address):
            if not self._handler_sem.acquire(blocking=False):
                with contextlib.suppress(OSError):
                    request.sendall((json.dumps(
                        {"ok": False, "code": 1,
                         "output": "serve saturado: demasiadas"
                                   " conexiones, peticion NO"
                                   " ejecutada"},
                        ensure_ascii=True) + "\n").encode())
                with contextlib.suppress(OSError):
                    request.shutdown(socket_mod.SHUT_RDWR)
                request.close()
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._handler_sem.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._handler_sem.release()

    old_umask = os.umask(0o177)
    try:
        srv = Server(a.socket, Handler)
    finally:
        os.umask(old_umask)
    holder["srv"] = srv
    sock_id = None
    try:
        st = os.lstat(a.socket)
        sock_id = (st.st_dev, st.st_ino)
        os.chmod(a.socket, 0o600)
        if stop_requested.is_set():
            return
        print(json.dumps({"ok": True, "socket": a.socket, "db": path}),
              flush=True)
        if stop_requested.is_set():
            return
        srv.serve_forever(poll_interval=0.05)
    finally:
        srv.server_close()
        # Solo el socket propio: si otro serve ocupo la ruta, su
        # socket sobrevive a nuestro cierre.
        try:
            st = os.lstat(a.socket)
            if sock_id is not None \
                    and (st.st_dev, st.st_ino) == sock_id \
                    and stat_mod.S_ISSOCK(st.st_mode):
                os.unlink(a.socket)
        except OSError:
            pass


def _exit_broken_pipe():
    # Consumidor cerrado (p. ej. `| head`): salir sin traceback y
    # sin que el flush de cierre vuelva a explotar.
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    raise SystemExit(1)


def _write_stdout(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        _exit_broken_pipe()


def socket_client(sock_path, argv):
    import socket
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sk:
            sk.settimeout(10)
            sk.connect(sock_path)
            # La cola de serve es serializada: un timeout corto daba
            # por fallida una peticion que luego confirmaba y el
            # reintento duplicaba. Esperar mas que el deadline de
            # cola del servidor (que responde NO ejecutada) y, si
            # aun asi vence, decir resultado desconocido.
            sk.settimeout(SOCKET_CLIENT_TIMEOUT)
            # 739: el cliente presenta SUS credenciales
            # exportadas en la peticion (socket 0600, no argv);
            # el servidor no hereda las de su propio proceso.
            cred = {k: os.environ[k] for k in _CRED_KEYS
                    if os.environ.get(k)}
            peticion = {"argv": argv}
            if cred:
                peticion["env"] = cred
            sk.sendall((json.dumps(peticion) + "\n").encode())
            sent = True
            data = b""
            while not data.endswith(b"\n"):
                chunk = sk.recv(65536)
                if not chunk:
                    break
                data += chunk
    except (socket.timeout, TimeoutError) as e:
        if sent:
            raise SystemExit(
                f"socket sin respuesta en {SOCKET_CLIENT_TIMEOUT}s:"
                " resultado DESCONOCIDO, la peticion puede haberse"
                " ejecutado; no reintentes a ciegas, verifica el"
                f" estado antes ({sock_path}: {e})")
        raise SystemExit(f"socket no disponible {sock_path}: {e}")
    except OSError as e:
        if sent:
            raise SystemExit(
                "socket caido tras enviar: resultado DESCONOCIDO,"
                " la peticion puede haberse ejecutado; verifica el"
                f" estado antes de reintentar ({sock_path}: {e})")
        raise SystemExit(f"socket no disponible {sock_path}: {e}")
    if not data:
        raise SystemExit(
            f"socket sin respuesta: {sock_path}; resultado"
            " DESCONOCIDO si la peticion llego a ejecutarse")
    try:
        resp = json.loads(data.decode())
    except (ValueError, UnicodeDecodeError) as e:
        raise SystemExit(f"respuesta de socket invalida: {e}")
    if not isinstance(resp, dict) \
            or not isinstance(resp.get("output"), str) \
            or not isinstance(resp.get("code"), int) \
            or isinstance(resp.get("code"), bool):
        raise SystemExit(
            f"respuesta de socket invalida: {resp!r:.200}")
    _write_stdout(resp["output"])
    return resp["code"]


STREAMING_CMDS = {"serve", "batch", "watch"}


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["--socket"] or (argv and argv[0].startswith("--socket=")):
        if argv[0].startswith("--socket="):
            sock, rest = argv[0].split("=", 1)[1], argv[1:]
        elif len(argv) >= 2:
            sock, rest = argv[1], argv[2:]
        else:
            sys.stderr.write("uso: board.py --socket <ruta> <comando>...\n")
            raise SystemExit(2)
        raise SystemExit(socket_client(sock, rest))
    # Streaming directo (serve/batch/watch emiten al momento); el
    # resto captura por run_argv.
    cmd = None
    i = 0
    while i < len(argv):
        if argv[i] == "--db":
            i += 2
            continue
        if argv[i].startswith("--db="):
            i += 1
            continue
        cmd = argv[i]
        break
    if cmd in STREAMING_CMDS:
        try:
            a = _parse_args(argv)
            db = connect(a.db, allow_create=False)
            try:
                a.fn(db, a)
            finally:
                with contextlib.suppress(Exception):
                    db.close()
        except BrokenPipeError:
            _exit_broken_pipe()
        except SystemExit:
            raise
        except sqlite3.DatabaseError as e:
            sys.stderr.write(f"error sqlite: {e}\n")
            raise SystemExit(1)
        except (OSError, UnicodeError, ValueError, OverflowError,
                RecursionError, TypeError) as e:
            sys.stderr.write(f"error: {e}\n")
            raise SystemExit(1)
        return
    text, code = run_argv(argv)
    _write_stdout(text)
    raise SystemExit(code)


if __name__ == "__main__":
    main()

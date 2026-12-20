#!/usr/bin/env python3
"""Pizarra compartida para un equipo de agentes de programacion.

Memoria comun persistente (SQLite, WAL) con sincronizacion por eventos:
al publicar se crean entregas para los agentes suscritos a esos
temas/archivos (important/critical) o para destinatarios explicitos
(cualquier severidad, incluida info). Solo biblioteca estandar.
Uso: board.py --db <ruta> <comando> ...  (init primero, con --mode)
Todos los comandos imprimen JSON (excepto snapshot/context en markdown).
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import random
import re
import secrets
import sqlite3
import sys
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone

SCHEMA_VERSION = 2
LEASE_MINUTES = 15
RESERVATION_TTL_MINUTES = 60

SCHEMA = """
CREATE TABLE IF NOT EXISTS run(
  id INTEGER PRIMARY KEY CHECK(id=1),
  objective TEXT NOT NULL, repo TEXT, acceptance TEXT,
  created_at TEXT NOT NULL, memory_path TEXT,
  mode TEXT, level TEXT, outcome TEXT, outcome_reason TEXT,
  finished_at TEXT, errors_before INTEGER, errors_after INTEGER,
  run_id TEXT, cost_unknown_reason TEXT);
CREATE TABLE IF NOT EXISTS agents(
  name TEXT PRIMARY KEY, role TEXT NOT NULL,
  topics TEXT NOT NULL DEFAULT '[]', files TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active', heartbeat_at TEXT,
  created_at TEXT NOT NULL,
  last_seen_seq INTEGER NOT NULL DEFAULT 0);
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
  lease_token TEXT, run_id TEXT);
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
  meta TEXT NOT NULL DEFAULT '{}', run_id TEXT);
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
  cost_usd REAL NOT NULL DEFAULT 0, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_topics(
  agent TEXT NOT NULL REFERENCES agents(name), topic TEXT NOT NULL,
  PRIMARY KEY(agent, topic));
CREATE TABLE IF NOT EXISTS agent_files(
  agent TEXT NOT NULL REFERENCES agents(name), pattern TEXT NOT NULL,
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
]

EVENT_TYPES = {"discovery", "blocker", "question", "decision",
               "interface-change", "test-result", "delivery", "note",
               "finding", "claim", "source", "hypothesis", "experiment",
               "reproduction", "measurement", "attempt", "parity-result",
               "approval", "approval-request", "incident", "mode-change",
               "integration", "contract", "phase0", "placement",
               "redemption", "protocol", "final-report", "security-scope",
               "poc", "disclosure"}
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
# Estados que cuentan como placement realizado (no solo planificado).
PLACEMENT_REALIZED = {"published", "pending", "removed", "expired",
                      "warning"}
LEVELS = {"expres", "estandar", "profundo"}
# Modo seguridad: estados de divulgacion responsable. "no-finding" cierra
# una busqueda negativa honesta (sin hallazgo confirmado que divulgar).
DISCLOSURE_STATUSES = {"draft", "sent", "acknowledged", "cve-assigned",
                       "published", "no-finding"}
DISCLOSURE_DONE = {"sent", "acknowledged", "cve-assigned", "published",
                   "no-finding"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
OUTCOMES = {"success", "failed", "dissolved", "abandoned"}
VERDICT_STATUSES = {"confirmed", "uncertain", "rejected"}
FINAL_SEVERITIES = {"critica", "alta", "media", "baja"}
# Meta que solo escribe la pizarra: se elimina de lo que publica el usuario.
RESERVED_META = {"verdict", "verifier", "verdict_at", "verdict_reason",
                 "verdict_evidence", "verdict_history", "final_severity",
                 "status", "verified_by", "confirmed_by", "rejected_by",
                 "_board", "lease_token", "run_id"}
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
FAILURE_EVIDENCE = ("fallaron", "fallo", "failed", "failure", "en rojo",
                    "tests rojos", "no pasa", "no pasan", "sin probar",
                    "no probado", "pendiente de probar")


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
    try:
        yield
        db.execute("COMMIT")
    except Exception:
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
]
SCHEMA_TABLES = {"run", "agents", "tasks", "events", "deliveries",
                 "reservations", "agent_topics", "agent_files", "agent_seen",
                 "usage", "verdicts"}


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


def _norm_word(s):
    t = unicodedata.normalize("NFKD", (s or "").strip().lower())
    return "".join(c for c in t if not unicodedata.combining(c))


def norm_topic(t):
    return _norm_word(t).strip("/")


def norm_path(p):
    """Ruta normalizada: sin ./, barras unificadas, sin barra final,
    segmentos . resueltos, minusculas (matching insensible a caso)."""
    p = (p or "").strip().replace("\\", "/")
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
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


def _glob_regex(pattern, kind):
    """Glob a regex: * no cruza / en rutas (en temas si), ** cruza,
    ? un caracter que no sea /, [..] clase de caracteres."""
    i, out = 0, []
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                # **/ = cero o mas directorios; /** final = todo debajo
                if pattern[i:i + 3] == "**/":
                    out.append("(?:.*/)?")
                    i += 3
                elif i > 0 and pattern[i - 1] == "/" and i + 2 == n:
                    out.append(".*")
                    i += 2
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append(".*" if kind == "topic" else "[^/]*")
                i += 1
        elif c == "?":
            out.append("." if kind == "topic" else "[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                stuff = pattern[i + 1:j].replace("\\", "\\\\")
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                out.append("[" + stuff + "]")
                i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _has_glob(p):
    return any(c in p for c in "*?[")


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
    if _glob_regex(pattern, kind).match(value):
        return True
    if kind == "file" and not _has_glob(value):
        # El evento habla de un directorio: afecta a suscritos bajo el.
        static = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
        static_dir = static.rsplit("/", 1)[0] if "/" in static else ""
        if static_dir == value or static_dir.startswith(value + "/"):
            return True
        if static.startswith(value + "/"):
            return True
    return False


def match_any(patterns, values, kind="file"):
    return any(pattern_match(p, v, kind) for p in patterns for v in values)


def _segment_overlap(a, b):
    if a == b or a == "*" or b == "*":
        return True
    if not _has_glob(a):
        return bool(_glob_regex(b, "file").match(a))
    if not _has_glob(b):
        return bool(_glob_regex(a, "file").match(b))
    # Ambos glob: prefijos/sufijos literales deben ser compatibles.
    def parts(p):
        pre = re.split(r"[*?\[]", p, maxsplit=1)[0]
        suf = re.split(r"[*?\]]", p)[-1] if not p.endswith(("]", "*")) else ""
        return pre, suf
    pa, sa = parts(a)
    pb, sb = parts(b)
    if pa and pb and not (pa.startswith(pb) or pb.startswith(pa)):
        return False
    if sa and sb and not (sa.endswith(sb) or sb.endswith(sa)):
        return False
    return True


def patterns_overlap(p1, p2):
    """Solape entre dos patrones de ruta (reservas/suscripciones):
    glob-glob, directorio y rutas equivalentes incluidos."""
    a, b = norm_path(p1), norm_path(p2)
    if not a or not b:
        return False
    if a == b:
        return True
    if not _has_glob(a):
        return pattern_match(b, a) or pattern_match(a, _static_prefix(b))
    if not _has_glob(b):
        return pattern_match(a, b) or pattern_match(b, _static_prefix(a))
    sa, sb = a.split("/"), b.split("/")

    def rec(i, j):
        if i == len(sa) and j == len(sb):
            return True
        if i < len(sa) and sa[i] == "**":
            return any(rec(k, j) for k in range(i, len(sa) + 1)) or \
                (j < len(sb) and rec(i, j + 1))
        if j < len(sb) and sb[j] == "**":
            return any(rec(i, k) for k in range(j, len(sb) + 1)) or \
                (i < len(sa) and rec(i + 1, j))
        if i >= len(sa) or j >= len(sb):
            return False
        return _segment_overlap(sa[i], sb[j]) and rec(i + 1, j + 1)

    return rec(0, 0)


def _static_prefix(pattern):
    static = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
    return static.rsplit("/", 1)[0] if "/" in static else static


def relevant(agent, topics, files, recipients):
    if recipients:
        return agent["name"] in recipients
    if match_any(jlist(agent["topics"]), topics, "topic"):
        return True
    if match_any(jlist(agent["files"]), files, "file"):
        return True
    return False


def _tables(db):
    return {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(db, table):
    return [r[1] for r in db.execute(f"PRAGMA table_info({table})")]


def _reconcile_needed(db):
    """Deriva de versiones mezcladas: suscripciones JSON sin normalizar,
    agent_seen por detras, reservas inmortales, lease sin token,
    entregas duplicadas o criticas perdidas."""
    try:
        for ag in db.execute("SELECT name,topics,files FROM agents"):
            want_t = set(norm_topics(jlist(ag["topics"])))
            have_t = {r[0] for r in db.execute(
                "SELECT topic FROM agent_topics WHERE agent=?", (ag["name"],))}
            want_f = set(norm_files(jlist(ag["files"])))
            have_f = {r[0] for r in db.execute(
                "SELECT pattern FROM agent_files WHERE agent=?",
                (ag["name"],))}
            if want_t != have_t or want_f != have_f:
                return True
            if jlist(ag["topics"]) != sorted(want_t) or \
                    jlist(ag["files"]) != sorted(want_f):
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
        if db.execute("SELECT 1 FROM tasks WHERE status='running'"
                      " AND owner IS NOT NULL AND (lease_token IS NULL"
                      " OR lease_token='') LIMIT 1").fetchone():
            return True
        if db.execute("SELECT 1 FROM deliveries GROUP BY event_seq,recipient"
                      " HAVING COUNT(*)>1 LIMIT 1").fetchone():
            return True
        # Entrega important/critical (o explicita) que falta a un suscrito
        # activo: se reconcilia en _migrate/backfill.
        subs = _subscriptions(db)
        superseded = {r[0] for r in db.execute(
            "SELECT supersedes FROM events WHERE supersedes IS NOT NULL")}
        for e in db.execute(
                "SELECT * FROM events WHERE status<>'rejected'"
                " AND (severity IN ('important','critical')"
                " OR meta LIKE '%\"recipients\"%')"):
            if e["seq"] in superseded:
                continue
            want = _event_recipients(db, e, subs)
            have = {r[0] for r in db.execute(
                "SELECT recipient FROM deliveries WHERE event_seq=?",
                (e["seq"],))}
            if want - have:
                return True
    except sqlite3.Error:
        return True
    return False


def _migration_needed(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        return True
    if not SCHEMA_TABLES <= _tables(db):
        return True
    indexes = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    if not {name for name, _ in INDEXES} <= indexes:
        return True
    for table, col, _ddl in MIGRATION_COLUMNS:
        if col not in _cols(db, table):
            return True
    return _reconcile_needed(db)


def _subscriptions(db):
    subs = {}
    for ag in db.execute("SELECT name,status FROM agents"):
        subs[ag["name"]] = {"status": ag["status"], "topics": [],
                            "files": []}
    for r in db.execute("SELECT agent,topic FROM agent_topics"):
        if r["agent"] in subs:
            subs[r["agent"]]["topics"].append(r["topic"])
    for r in db.execute("SELECT agent,pattern FROM agent_files"):
        if r["agent"] in subs:
            subs[r["agent"]]["files"].append(r["pattern"])
    return subs


def _event_recipients(db, e, subs):
    """Destinatarios que deberia tener un evento ya publicado, segun su
    routing registrado (meta._board) o, en legado, suscripciones."""
    meta = meta_of(e)
    routing = (meta.get("_board") or {}) if isinstance(
        meta.get("_board"), dict) else {}
    explicit = routing.get("recipients")
    if explicit is not None:
        return {r for r in explicit if r in subs and r != e["author"]}
    if e["severity"] == "info":
        return set()  # info sin destinatarios explicitos no se entrega
    topics, files = jlist(e["topics"]), jlist(e["files"])
    out = set()
    for name, s in subs.items():
        if name == e["author"] or s["status"] != "active":
            continue
        if not topics and not files:
            out.add(name)  # broadcast important/critical sin routing
        elif match_any(s["topics"], topics, "topic") or \
                any(patterns_overlap(p, f) if _has_glob(f)
                    else pattern_match(p, f) for p in s["files"]
                    for f in files):
            out.add(name)
    return out


def _backfill_deliveries(db, only_agent=None):
    """Entregas que faltan (suscriptor tardio, publish interrumpido,
    version mezclada). Idempotente por indice unico. Devuelve cuantas."""
    subs = _subscriptions(db)
    superseded = {r[0] for r in db.execute(
        "SELECT supersedes FROM events WHERE supersedes IS NOT NULL")}
    created = 0
    for e in db.execute(
            "SELECT * FROM events WHERE status<>'rejected' ORDER BY seq"):
        if e["seq"] in superseded:
            continue
        for name in sorted(_event_recipients(db, e, subs)):
            if only_agent and name != only_agent:
                continue
            cur = db.execute(
                "INSERT OR IGNORE INTO deliveries(event_seq,recipient,"
                "created_at) VALUES(?,?,?)", (e["seq"], name, now()))
            created += cur.rowcount
    return created


def _migrate(db):
    """Migracion idempotente y reconciliada; dentro de BEGIN IMMEDIATE.
    Se puede repetir: cada paso comprueba antes de escribir."""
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
    # Suscripciones: union JSON legado + normalizadas, normalizada.
    for ag in db.execute("SELECT name,topics,files FROM agents").fetchall():
        topics = set(norm_topics(jlist(ag["topics"]))) | {
            norm_topic(r[0]) for r in db.execute(
                "SELECT topic FROM agent_topics WHERE agent=?",
                (ag["name"],))}
        files = set(norm_files(jlist(ag["files"]))) | {
            norm_path(r[0]) for r in db.execute(
                "SELECT pattern FROM agent_files WHERE agent=?",
                (ag["name"],))}
        topics.discard("")
        files.discard("")
        db.execute("UPDATE agents SET topics=?,files=? WHERE name=?",
                   (json.dumps(sorted(topics)), json.dumps(sorted(files)),
                    ag["name"]))
        db.execute("DELETE FROM agent_topics WHERE agent=?", (ag["name"],))
        db.execute("DELETE FROM agent_files WHERE agent=?", (ag["name"],))
        for t in sorted(topics):
            db.execute("INSERT OR IGNORE INTO agent_topics VALUES(?,?)",
                       (ag["name"], t))
        for f in sorted(files):
            db.execute("INSERT OR IGNORE INTO agent_files VALUES(?,?)",
                       (ag["name"], f))
    # agent_seen hereda el marcador legado agents.last_seen_seq.
    for ag in db.execute(
            "SELECT name,last_seen_seq FROM agents"
            " WHERE last_seen_seq>0").fetchall():
        db.execute(
            "INSERT INTO agent_seen(agent,namespace,last_seen_seq)"
            " VALUES(?,'',?) ON CONFLICT(agent,namespace) DO UPDATE SET"
            " last_seen_seq=MAX(last_seen_seq,excluded.last_seen_seq)",
            (ag["name"], ag["last_seen_seq"]))
    # Reservas inmortales legadas reciben TTL; leases sin token, token.
    db.execute("UPDATE reservations SET expires_at=? WHERE expires_at IS NULL",
               (_plus_minutes(RESERVATION_TTL_MINUTES),))
    for t in db.execute(
            "SELECT id FROM tasks WHERE status='running' AND owner IS NOT NULL"
            " AND (lease_token IS NULL OR lease_token='')").fetchall():
        db.execute("UPDATE tasks SET lease_token=? WHERE id=?",
                   (new_token(), t["id"]))
    run = db.execute("SELECT run_id FROM run WHERE id=1").fetchone()
    if run and not run["run_id"]:
        rid = uuid.uuid4().hex[:12]
        db.execute("UPDATE run SET run_id=? WHERE id=1", (rid,))
        run = db.execute("SELECT run_id FROM run WHERE id=1").fetchone()
    if run and run["run_id"]:
        db.execute("UPDATE events SET run_id=? WHERE run_id IS NULL",
                   (run["run_id"],))
        db.execute("UPDATE tasks SET run_id=? WHERE run_id IS NULL",
                   (run["run_id"],))
    # Entregas duplicadas fuera antes del indice unico (queda la primera,
    # o la confirmada si alguna lo esta).
    db.execute(
        "DELETE FROM deliveries WHERE id NOT IN"
        " (SELECT COALESCE(MIN(CASE WHEN ack_at IS NOT NULL THEN id END),"
        " MIN(id)) FROM deliveries GROUP BY event_seq,recipient)")
    for _name, ddl in INDEXES:
        db.execute(ddl)
    _backfill_deliveries(db)
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


class BoardConn(sqlite3.Connection):
    recreated = False
    db_path = None


def _marker_path(path):
    return path + ".board-marker.json"


def _write_marker(path):
    try:
        with open(_marker_path(path), "w", encoding="utf-8") as f:
            json.dump({"board": os.path.basename(path), "created_at": now(),
                       "schema_version": SCHEMA_VERSION}, f)
    except OSError:
        pass


def connect(path, allow_create=False):
    """Abre la pizarra. Una db borrada/vaciada NO renace en silencio:
    si hay marcador y falta el archivo (o esta vacio) solo `init`
    explicito la recrea. Corrupta o de version futura: error claro."""
    recreated = False
    if path != ":memory:":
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
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
    try:
        db = sqlite3.connect(path, timeout=5, isolation_level=None,
                             factory=BoardConn)
        db.row_factory = sqlite3.Row
        db.db_path = path
        db.recreated = recreated
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA busy_timeout=1000")
        db.execute("PRAGMA foreign_keys=ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            db.close()
            raise SystemExit(
                f"pizarra de version futura (user_version={version} >"
                f" {SCHEMA_VERSION}); downgrade rechazado, actualiza board.py")
        if _migration_needed(db):
            with write_txn(db):
                if _migration_needed(db):
                    _migrate(db)
    except sqlite3.DatabaseError as e:
        raise SystemExit(
            f"pizarra ilegible/corrupta: {path}: {e}; restaura un backup"
            " con restore --yes <backup> o recreala con init en otra ruta")
    if path != ":memory:" and not os.path.exists(_marker_path(path)):
        _write_marker(path)
    return db


def out(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def parse_meta(raw, what="--meta"):
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    try:
        meta = json.loads(raw)
    except (ValueError, TypeError):
        raise SystemExit(f"{what} no es JSON valido: {raw!r}")
    if not isinstance(meta, dict):
        raise SystemExit(f"{what} debe ser un objeto JSON, no {type(meta).__name__}")
    return meta


def strip_reserved(meta):
    return {k: v for k, v in meta.items() if k not in RESERVED_META}


def meta_of(row):
    try:
        m = json.loads(row["meta"] or "{}")
        return m if isinstance(m, dict) else {}
    except (ValueError, TypeError, KeyError, IndexError):
        return {}


def public_meta(row):
    return {k: v for k, v in meta_of(row).items() if k != "_board"}


def current_run(db):
    return db.execute("SELECT * FROM run WHERE id=1").fetchone()


def require_run(db):
    run = current_run(db)
    if not run:
        raise SystemExit("sin run: init --objective ... --mode <modo> primero")
    return run


def require_agent(db, name, what="agente"):
    if not name or not str(name).strip():
        raise SystemExit(f"{what} vacio")
    row = db.execute("SELECT * FROM agents WHERE name=?", (name,)).fetchone()
    if not row:
        raise SystemExit(f"{what} no registrado: {name} (registralo con agent)")
    return row


def require_task(db, task_id):
    row = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        raise SystemExit(f"tarea no existe: {task_id}")
    return row


def require_event(db, seq, what="evento"):
    row = db.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
    if not row:
        raise SystemExit(f"{what} no existe: #{seq}")
    return row


def _req_str(meta, type_, *keys):
    for k in keys:
        if not isinstance(meta.get(k), str) or not meta[k].strip():
            raise SystemExit(
                f"evento {type_}: meta.{k} obligatorio (texto no vacio)")


def _req_list(meta, type_, key, minimum=1):
    v = meta.get(key)
    if not isinstance(v, list) or len([x for x in v
                                       if isinstance(x, str) and x.strip()]) < minimum:
        raise SystemExit(
            f"evento {type_}: meta.{key} lista de >={minimum} textos obligatoria")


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


def _opt_wave(meta, type_):
    """meta.wave opcional (ola de campana): entero >=1 si viene."""
    if "wave" in meta:
        w = meta["wave"]
        if isinstance(w, bool) or not isinstance(w, int) or w < 1:
            raise SystemExit(
                f"evento {type_}: meta.wave entero >=1 obligatorio si viene")


def validate_event(type_, meta, reply_to):
    """Validacion por tipo, falla cerrado."""
    if type_ == "finding":
        _req_str(meta, type_, "location", "scenario", "evidence", "fix", "check")
    elif type_ == "source":
        _req_str(meta, type_, "url", "date", "independence_group")
        if not isinstance(meta.get("primary"), bool):
            raise SystemExit("evento source: meta.primary obligatorio (true/false)")
        if not reply_to:
            raise SystemExit("evento source: --reply-to al claim obligatorio")
    elif type_ == "claim":
        if not reply_to:
            raise SystemExit("evento claim: --reply-to a la subpregunta obligatorio")
    elif type_ == "hypothesis":
        _req_str(meta, type_, "prediction", "experiment")
    elif type_ == "experiment":
        if not reply_to:
            raise SystemExit("evento experiment: --reply-to a la hypothesis obligatorio")
    elif type_ == "reproduction":
        _req_str(meta, type_, "command", "rate")
    elif type_ == "measurement":
        _req_str(meta, type_, "metric", "unit")
        v = meta.get("value")
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise SystemExit("evento measurement: meta.value numerico obligatorio")
        if meta.get("phase") not in {"baseline", "aa", "after"}:
            raise SystemExit("evento measurement: meta.phase debe ser "
                             "baseline|aa|after")
        if meta.get("direction") not in (None, "lower", "higher"):
            raise SystemExit("evento measurement: meta.direction lower|higher")
    elif type_ == "attempt":
        _req_str(meta, type_, "change")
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
    elif type_ == "final-report":
        _req_str(meta, type_, "resultado", "evidencia", "pendiente")
    elif type_ == "phase0":
        _req_str(meta, type_, "scope", "decision")
        _req_list(meta, type_, "options", minimum=2)
        if meta.get("kind") not in {"existente", "desde-cero", "hibrido"}:
            raise SystemExit("evento phase0: meta.kind debe ser "
                             "existente|desde-cero|hibrido")
        _req_list(meta, type_, "reuse", minimum=0) if "reuse" in meta else None
    elif type_ == "contract":
        _req_str(meta, type_, "interface", "version")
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
                     and meta["hash"].strip()):
            raise SystemExit("evento delivery: meta.sha o meta.hash obligatorio")
    elif type_ == "interface-change":
        _req_str(meta, type_, "interface")
        if not isinstance(meta.get("breaking"), bool):
            raise SystemExit("evento interface-change: meta.breaking "
                             "obligatorio (true/false)")
    elif type_ == "approval":
        _req_str(meta, type_, "scope", "hash", "expires")
    elif type_ == "approval-request":
        _req_str(meta, type_, "scope")
    elif type_ == "incident":
        if meta.get("state") not in {"open", "mitigated", "resolved"}:
            raise SystemExit("evento incident: meta.state debe ser "
                             "open|mitigated|resolved")
    elif type_ == "mode-change":
        _req_str(meta, type_, "from", "to", "reason")
        for key in ("from", "to"):
            parts = str(meta[key]).split("/")
            if _norm_word(parts[0]) not in MODES:
                raise SystemExit(f"evento mode-change: meta.{key} modo invalido:"
                                 f" {meta[key]} (validos: {sorted(MODES)})")
            if len(parts) > 1 and parts[1].strip() and \
                    _norm_word(parts[1]) not in LEVELS:
                raise SystemExit(f"evento mode-change: meta.{key} nivel invalido:"
                                 f" {meta[key]} (validos: {sorted(LEVELS)})")
    elif type_ == "placement":
        # Registro maestro de campana: sin disclosure textual (el que va
        # junto al codigo/enlace) no entra; falla cerrado.
        _req_str(meta, type_, "url", "channel", "disclosure")
        url = meta["url"].strip()
        host = url.split("://", 1)[1].split("/", 1)[0] \
            if "://" in url else ""
        if not url.startswith(("http://", "https://")) or not host \
                or any(c.isspace() for c in url):
            raise SystemExit("evento placement: meta.url debe ser una URL"
                             " http(s) completa, sin espacios")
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
        # Canjes medidos: count = total acumulado observado, delta =
        # incremento desde la ultima medicion. Exactamente uno.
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
        # Alcance autorizado escrito antes de tocar nada: objetivo y
        # version exactos, base de autorizacion, laboratorio local,
        # fuera de alcance, contacto de divulgacion y reglas de parada.
        _req_str(meta, type_, "target", "version", "authorization",
                 "lab", "out_of_scope", "disclosure_contact",
                 "stop_rules")
    elif type_ == "poc":
        # PoC segura enlazada al finding: comando, entorno de laboratorio,
        # resultado e impacto demostrado. safe_poc debe ser true: sin
        # dano ni exfiltracion real, o no entra en la pizarra.
        if not reply_to:
            raise SystemExit("evento poc: --reply-to al finding obligatorio")
        _req_str(meta, type_, "command", "environment", "impact")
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
        if "cve" in meta and not (isinstance(meta["cve"], str)
                                  and CVE_RE.match(meta["cve"].strip())):
            raise SystemExit("evento disclosure: meta.cve debe ser "
                             "CVE-AAAA-NNNN si viene")
        if meta.get("status") == "cve-assigned" and "cve" not in meta:
            raise SystemExit("evento disclosure: cve-assigned exige meta.cve")
        if "embargo_until" in meta and \
                _expiry_dt(meta["embargo_until"]) is None:
            raise SystemExit("evento disclosure: meta.embargo_until debe "
                             "ser fecha ISO valida si viene")
    elif type_ == "protocol":
        # Protocolo pre-registrado de investigacion: pregunta, umbral que
        # cambiaria la decision y regla de decision, antes de buscar.
        _req_str(meta, type_, "question", "decision")
        th = meta.get("threshold")
        if not ((isinstance(th, str) and th.strip())
                or (isinstance(th, (int, float))
                    and not isinstance(th, bool))):
            raise SystemExit("evento protocol: meta.threshold obligatorio"
                             " (texto no vacio o numero)")
        for key in ("queries", "inclusion", "exclusion"):
            if key in meta:
                _req_list(meta, type_, key, minimum=1)


def _norm_summary(text):
    t = unicodedata.normalize("NFKD", text or "")
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    t = re.sub(r"\d+", "#", t)
    t = re.sub(r"[^a-z# ]+", " ", t)
    return " ".join(t.split())


def publish(db, author, type_, summary, severity="info", confidence="suspected",
            detail="", evidence="", topics=None, files=None, task_id=None,
            recipients=None, supersedes=None, namespace=None,
            expect_version=None, reply_to=None, meta=None):
    """Dos fases: (1) fanout calculado FUERA del lock de escritura con
    lecturas agrupadas (sin N+1); (2) insercion corta evento+entregas.
    Referencias validadas: autor/destinatarios registrados, tarea,
    reply-to y supersedes existentes."""
    run = require_run(db)
    require_agent(db, author, "autor")
    if type_ not in EVENT_TYPES:
        raise SystemExit(f"tipo invalido: {type_} (validos: {sorted(EVENT_TYPES)})")
    if severity not in SEVERITIES:
        raise SystemExit(f"severidad invalida: {severity}")
    if confidence not in CONFIDENCES:
        raise SystemExit(f"confianza invalida: {confidence}")
    if not summary or not summary.strip():
        raise SystemExit("summary vacio")
    topics = norm_topics(topics or [])
    files = norm_files(files or [])
    recipients = sorted({r.strip() for r in (recipients or []) if r.strip()})
    for r in recipients:
        require_agent(db, r, "destinatario")
    if task_id:
        require_task(db, task_id)
    if reply_to:
        require_event(db, reply_to, "reply-to")
    if supersedes:
        old = require_event(db, supersedes, "supersedes")
        if reply_to and supersedes == reply_to:
            raise SystemExit("supersedes y reply-to no pueden ser el mismo evento")
        # Cadena de supersedes sin ciclos (solo apunta al pasado, pero un
        # legado corrupto podria ciclar).
        seen, cur = set(), old
        while cur is not None and cur["supersedes"]:
            if cur["supersedes"] in seen:
                raise SystemExit("ciclo en cadena supersedes")
            seen.add(cur["supersedes"])
            cur = db.execute("SELECT * FROM events WHERE seq=?",
                             (cur["supersedes"],)).fetchone()
    raw_meta = parse_meta(meta)
    meta = strip_reserved(raw_meta)
    if type_ == "attempt" and "verdict" in raw_meta:
        meta["verdict"] = raw_meta["verdict"]  # keep|revert, no es verdict de finding
    if type_ in ("placement", "disclosure") and "status" in raw_meta:
        # Estado del placement (published/warning/...), no el status del
        # evento: la validacion lo acota a PLACEMENT_STATUSES.
        meta["status"] = raw_meta["status"]
    validate_event(type_, meta, reply_to)
    if type_ in {"finding", "claim"}:
        confidence = "suspected"  # nadie se autoverifica
    if type_ == "test-result" and meta.get("exit_code") != 0:
        confidence = "suspected"  # en rojo no nace verified
    duplicates = []
    if type_ == "finding":
        huella = _norm_summary(summary)
        for e in db.execute("SELECT seq,summary,meta FROM events"
                            " WHERE type='finding' AND status<>'rejected'"):
            if (meta_of(e).get("location") == meta.get("location")
                    and _norm_summary(e["summary"]) == huella):
                duplicates.append(e["seq"])
    # --- Fase 1: fanout fuera del lock ---
    subs = _subscriptions(db)
    if recipients:
        routing = "explicit"
        delivered = [r for r in recipients if r != author]
    elif severity == "info":
        routing = "info-sin-destinatarios"
        delivered = []  # info no se entrega salvo destinatarios explicitos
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
    stored_meta = dict(meta)
    stored_meta["_board"] = {"routing": routing,
                             "recipients": recipients or None}
    status = "verified" if confidence == "verified" else "proposed"
    # --- Fase 2: escritura corta ---
    with write_txn(db):
        if expect_version is not None:
            version = db.execute(
                "SELECT COALESCE(MAX(seq),0) v FROM events").fetchone()["v"]
            if version != expect_version:
                raise SystemExit(
                    f"compare-and-set: version actual {version} != "
                    f"esperada {expect_version}; no se publica")
        cur = db.execute(
            "INSERT INTO events(ts,author,type,severity,confidence,summary,"
            "detail,evidence,topics,files,task_id,supersedes,status,reply_to,"
            "namespace,meta,run_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), author, type_, severity, confidence, summary.strip(),
             detail, evidence, json.dumps(topics), json.dumps(files), task_id,
             supersedes, status, reply_to, namespace,
             json.dumps(stored_meta), run["run_id"]))
        seq = cur.lastrowid
        if type_ == "mode-change":
            to = str(meta["to"]).split("/")
            db.execute("UPDATE run SET mode=? WHERE id=1",
                       (_norm_word(to[0]),))
            if len(to) > 1 and to[1].strip():
                db.execute("UPDATE run SET level=? WHERE id=1",
                           (_norm_word(to[1]),))
        if supersedes:
            db.execute("UPDATE deliveries SET ack_at=?,ack_impact='superado' "
                       "WHERE event_seq=? AND ack_at IS NULL",
                       (now(), supersedes))
        db.executemany(
            "INSERT OR IGNORE INTO deliveries(event_seq,recipient,created_at)"
            " VALUES(?,?,?)", [(seq, name, now()) for name in delivered])
    result = {"seq": seq, "delivered_to": delivered, "severity": severity,
              "status": status, "meta": meta, "routing": routing,
              "run_id": run["run_id"]}
    if severity in ("important", "critical") and not delivered:
        result["warning"] = ("evento important/critical sin destinatarios:"
                             " nadie suscrito a esos temas/archivos")
    if duplicates:
        result["possible_duplicates"] = duplicates
        result["warning"] = (f"posible hallazgo duplicado de {duplicates} "
                             "(misma ubicacion y resumen); no bloquea")
    return result


def cmd_init(db, a):
    """init exige modo (nivel por defecto estandar, registrado): un run
    sin modo no se puede medir ni cerrar con criterio."""
    mode = _norm_word(a.mode)
    level = _norm_word(a.level) or "estandar"
    if not mode:
        raise SystemExit(f"init exige --mode (validos: {sorted(MODES)})")
    if mode not in MODES:
        raise SystemExit(f"modo invalido: {a.mode} (validos: {sorted(MODES)})")
    if level not in LEVELS:
        raise SystemExit(f"nivel invalido: {a.level} (validos: {sorted(LEVELS)})")
    if mode == "seguridad" and level == "expres":
        raise SystemExit("seguridad nunca es expres: usa profundo "
                         "(alcance autorizado y verificacion independiente)")
    if not a.objective or not a.objective.strip():
        raise SystemExit("init exige --objective no vacio")
    existing = current_run(db)
    same = (existing and not a.force_new and not existing["finished_at"]
            and existing["objective"] == a.objective.strip()
            and existing["mode"] == mode and existing["level"] == level
            and existing["run_id"])
    run_id = existing["run_id"] if same else uuid.uuid4().hex[:12]
    with write_txn(db):
        db.execute(
            "INSERT OR REPLACE INTO run(id,objective,repo,acceptance,"
            "created_at,memory_path,mode,level,outcome,outcome_reason,"
            "finished_at,errors_before,errors_after,run_id)"
            " VALUES(1,?,?,?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,?)",
            (a.objective.strip(), a.repo, a.acceptance, now(),
             a.memory or None, mode, level, run_id))
    out({"ok": True, "objective": a.objective.strip(),
         "memory": a.memory or None, "mode": mode, "level": level,
         "run_id": run_id, "recreated": bool(getattr(db, "recreated", False))})


def _current_events(db, where="", params=()):
    run = current_run(db)
    rid = run["run_id"] if run else None
    sql = "SELECT * FROM events WHERE (run_id IS NULL OR run_id=?)"
    if where:
        sql += " AND " + where
    return db.execute(sql + " ORDER BY seq", (rid, *params))


def success_criteria(db, run, errors_after=None):
    """Criterio de exito por modo, comprobable en la pizarra."""
    mode = run["mode"] if run else None
    checks = {}
    open_tasks = db.execute(
        "SELECT COUNT(*) c FROM tasks WHERE status IN"
        " ('pending','running','blocked','review')").fetchone()["c"]
    checks["sin_tareas_abiertas"] = open_tasks == 0
    if mode == "crear":
        checks["phase0"] = _current_events(
            db, "type='phase0' AND status<>'rejected'").fetchone() is not None
    elif mode == "auditar":
        fv = findings_view(db)
        checks["findings_con_verdict"] = not fv["pending"] and not fv["uncertain"]
    elif mode == "refactorizar":
        zv = zones_view(db)
        checks["paridad_completa"] = zv["total"] >= 1 and \
            zv["migrated"] == zv["total"]
    elif mode == "optimizar":
        checks["baseline_y_after"] = _measurement_pair(db, None) is not None
    elif mode == "arreglar":
        ok_test = any(meta_of(e).get("exit_code") == 0
                      for e in _current_events(db, "type='test-result'"))
        checks["evidencia_test_o_errores"] = bool(
            ok_test or errors_after is not None
            or (run and run["errors_after"] is not None))
    elif mode == "investigar":
        rv = research_view(db)
        checks["claims_con_2_fuentes"] = bool(rv["claims"]) and all(
            c["independent_sources"] >= 2 or c["state"] == "rejected"
            for c in rv["claims"])
        if run and run["level"] == "profundo":
            # Profundo sin protocolo pre-registrado no cierra success:
            # sin umbral fijado antes, cualquier resultado "convence".
            checks["protocol"] = bool(rv["protocols"])
    elif mode == "campana":
        cv = campaign_view(db)
        checks["placements_con_disclosure"] = bool(cv["placements"]) and \
            not cv["without_disclosure"]
        checks["placements_realizados"] = any(
            p["meta"].get("status") in PLACEMENT_REALIZED
            for p in cv["placements"])
        checks["sin_warning_sin_resolver"] = not cv["warnings"]
    elif mode == "seguridad":
        sv = security_view(db)
        checks["alcance_autorizado"] = sv["scope"]
        checks["findings_con_verdict"] = not sv["pending"] and \
            not sv["uncertain"]
        # Confirmado sin PoC independiente reproducida no cierra; y sin
        # ningun confirmado solo cierra como busqueda negativa declarada.
        checks["poc_independiente"] = not sv["poc_missing"] and bool(
            sv["confirmed"] or sv["disclosure_status"] == "no-finding")
        checks["divulgacion"] = sv["disclosure_done"] and not (
            sv["confirmed"]
            and sv["disclosure_status"] == "no-finding")
    elif mode == "desplegar":
        incidents = {}
        for e in _current_events(db, "type='incident'"):
            m = meta_of(e)
            incidents[m.get("incident_id") or m.get("id")
                      or e["summary"]] = m.get("state")
        checks["sin_incidentes_abiertos"] = all(
            s != "open" for s in incidents.values())
        checks["aprobacion"] = _current_events(
            db, "type='approval'").fetchone() is not None
    return checks


def cmd_close(db, a):
    run = require_run(db)
    if a.outcome not in OUTCOMES:
        raise SystemExit(f"outcome invalido: {a.outcome} "
                         f"(validos: {sorted(OUTCOMES)})")
    if run["finished_at"] and not a.force:
        raise SystemExit(
            f"run ya cerrado ({run['outcome']} en {run['finished_at']});"
            " re-cerrar exige --force con --reason")
    if a.outcome != "success" and not (a.reason or "").strip():
        raise SystemExit("close no-success exige --reason")
    if not run["mode"]:
        raise SystemExit("run sin modo registrado: init --mode o mode-change"
                         " antes de cerrar")
    for name, val in (("errors-before", a.errors_before),
                      ("errors-after", a.errors_after)):
        if val is not None and val < 0:
            raise SystemExit(f"--{name} no puede ser negativo")
    criteria = success_criteria(db, run, a.errors_after)
    rep = [getattr(a, "report_resultado", "") or "",
           getattr(a, "report_evidencia", "") or "",
           getattr(a, "report_pendiente", "") or ""]
    # Coste capturado en el propio cierre: sin paso manual aparte.
    in_tok = getattr(a, "input_tokens", None)
    out_tok = getattr(a, "output_tokens", None)
    usd = getattr(a, "cost_usd", None)
    for name, val in (("input-tokens", in_tok), ("output-tokens", out_tok),
                      ("cost-usd", usd)):
        if val is not None and val < 0:
            raise SystemExit(f"--{name} no puede ser negativo")
    cost_reason = (getattr(a, "cost_unknown_reason", "") or "").strip()
    usage_n = db.execute("SELECT COUNT(*) c FROM usage").fetchone()["c"]
    has_cost = usage_n > 0 or in_tok is not None or out_tok is not None \
        or usd is not None
    if a.outcome == "success":
        # Puerta ack: ningun important/critical sin confirmar.
        pending = [dict(r) for r in db.execute(
            "SELECT d.recipient, d.event_seq, e.severity FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.ack_at IS NULL"
            " AND e.severity IN ('important','critical')"
            " AND (e.run_id IS NULL OR e.run_id=?)"
            " AND COALESCE(d.ack_impact,'')<>'bloqueado'"
            " ORDER BY d.id", (run["run_id"],))]
        blocked = [dict(r) for r in db.execute(
            "SELECT d.recipient, d.event_seq FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq"
            " WHERE d.ack_impact='bloqueado'"
            " AND (e.run_id IS NULL OR e.run_id=?)", (run["run_id"],))]
        pending += blocked  # ack bloqueado no satisface success
        criteria["acks_important"] = not pending
        criteria["coste_registrado_o_motivo"] = has_cost or bool(cost_reason)
        # Puerta informe: sin reporte final en la pizarra no hay success.
        # El reporte vive en la pizarra, no en el mensaje final del agente:
        # aunque el coordinador termine sin responder, el padre lo lee aqui.
        has_report = db.execute(
            "SELECT COUNT(*) c FROM events WHERE type='final-report'"
            " AND (run_id IS NULL OR run_id=?)", (run["run_id"],)
        ).fetchone()["c"] > 0
        criteria["informe_final"] = has_report or all(
            x.strip() for x in rep)
        failed = [k for k, v in criteria.items() if not v]
        if failed:
            extra = ""
            if pending:
                extra = ("; sin ack: " + ", ".join(
                    f"{x['recipient']} #{x['event_seq']} ({x['severity']})"
                    for x in pending[:10])
                    + " -> inbox + ack <agente> <seq> <impacto>")
            if not criteria["coste_registrado_o_motivo"]:
                extra += ("; coste desconocido sin motivo -> close"
                          " --input-tokens/--output-tokens o"
                          " --cost-unknown-reason '<motivo>'")
            if not criteria["informe_final"]:
                extra += ("; sin informe final -> close"
                          " --report-resultado '<que quedo hecho>'"
                          " --report-evidencia '<tests/CI/enlaces>'"
                          " --report-pendiente '<lo que falta o ninguno>'"
                          " --agent <coordinador>")
            raise SystemExit(
                f"close success bloqueado en modo {run['mode']}: criterios"
                f" sin cumplir {failed}{extra} (cierra failed/abandoned con"
                " --reason si no se cumplieron)")
    if a.outcome == "success" and all(x.strip() for x in rep):
        author = getattr(a, "agent", None) or "lider"
        publish(db, author, "final-report",
                "Informe final: " + rep[0].strip()[:200],
                severity="info", confidence="verified",
                detail=rep[0].strip(), evidence=rep[1].strip(),
                meta={"resultado": rep[0].strip(),
                      "evidencia": rep[1].strip(),
                      "pendiente": rep[2].strip()})
    with write_txn(db):
        if in_tok is not None or out_tok is not None or usd is not None:
            agent = getattr(a, "agent", None)
            if agent:
                require_agent(db, agent)
            db.execute(
                "INSERT INTO usage(task_id,agent,provider,model,phase,"
                "input_tokens,output_tokens,cost_usd,ts)"
                " VALUES(NULL,?,?,NULL,?,?,?,?,?)",
                (agent, _norm_word(getattr(a, "provider", "claude"))
                 or "claude", run["mode"], in_tok or 0, out_tok or 0,
                 usd or 0, now()))
        db.execute(
            "UPDATE run SET outcome=?,outcome_reason=?,finished_at=?,"
            "errors_before=?,errors_after=?,cost_unknown_reason=?"
            " WHERE id=1",
            (a.outcome, a.reason or None, now(), a.errors_before,
             a.errors_after, cost_reason or None))
    run = current_run(db)
    usage_n = db.execute("SELECT COUNT(*) c FROM usage").fetchone()["c"]
    out({"ok": True, "mode": run["mode"], "level": run["level"],
         "run_id": run["run_id"], "outcome": a.outcome,
         "reason": a.reason or None, "finished_at": run["finished_at"],
         "errors_before": a.errors_before, "errors_after": a.errors_after,
         "success_criteria": criteria, "cost_known": usage_n > 0,
         "cost_unknown_reason": run["cost_unknown_reason"]})


def cmd_remember(db, a):
    import os
    run = current_run(db)
    path = a.path or (run["memory_path"] if run else None)
    if not path:
        raise SystemExit("sin ruta de memoria: init --memory o remember --path")
    path = os.path.expanduser(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"- [{now()[:10]}] {a.text}\n")
    out({"ok": True, "memory": path})


def cmd_wait(db, a):
    require_agent(db, a.agent)
    with write_txn(db):
        _backfill_deliveries(db, only_agent=a.agent)
    severities = ("important", "critical", "info") if a.include_info \
        else ("important", "critical")
    deadline = time.time() + a.seconds
    while True:
        rows = [r for r in unacked(db, a.agent, severities)
                if r["event_seq"] > a.since]
        if rows:
            out({"avisos": rows})
            return
        if time.time() >= deadline:
            out({"timeout": True, "avisos": []})
            return
        time.sleep(0.05)


def cmd_agent(db, a):
    if a.status not in {"planned", "active"}:
        raise SystemExit("estado de agente invalido: planned | active")
    if not a.name.strip() or not a.role.strip():
        raise SystemExit("agente y rol no vacios")
    topics, files = norm_topics(csv(a.topics)), norm_files(csv(a.files))
    with write_txn(db):
        db.execute(
            "INSERT INTO agents(name,role,topics,files,status,heartbeat_at,"
            "created_at) VALUES(?,?,?,?,?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET role=excluded.role,"
            " topics=excluded.topics, files=excluded.files,"
            " status=excluded.status, heartbeat_at=excluded.heartbeat_at",
            (a.name, a.role, json.dumps(topics), json.dumps(files),
             a.status, now(), now()))
        db.execute("DELETE FROM agent_topics WHERE agent=?", (a.name,))
        db.execute("DELETE FROM agent_files WHERE agent=?", (a.name,))
        db.executemany("INSERT OR IGNORE INTO agent_topics VALUES(?,?)",
                       [(a.name, t) for t in topics])
        db.executemany("INSERT OR IGNORE INTO agent_files VALUES(?,?)",
                       [(a.name, f) for f in files])
        # Suscriptor tardio: recibe important/critical previos que le tocan.
        backfilled = _backfill_deliveries(db, only_agent=a.name) \
            if a.status == "active" else 0
    out({"ok": True, "agent": a.name, "status": a.status,
         "topics": topics, "files": files, "backfilled": backfilled})


def cmd_agent_status(db, a):
    require_agent(db, a.name)
    if a.status not in {"planned", "active", "done"}:
        raise SystemExit("estado de agente invalido: planned | active | done")
    with write_txn(db):
        db.execute("UPDATE agents SET status=?,heartbeat_at=? WHERE name=?",
                   (a.status, now(), a.name))
        backfilled = _backfill_deliveries(db, only_agent=a.name) \
            if a.status == "active" else 0
    out({"ok": True, "agent": a.name, "status": a.status,
         "backfilled": backfilled})


def cmd_heartbeat(db, a):
    """Renueva leases SOLO con fencing token vigente y antes de caducar:
    un heartbeat tardio no resucita una tarea caducada (hay que reclamar)
    y un zombie con token viejo no renueva nada."""
    require_agent(db, a.name)
    with write_txn(db):
        db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?",
                   (now(), a.name))
        running = db.execute(
            "SELECT * FROM tasks WHERE owner=? AND status='running'",
            (a.name,)).fetchall()
        if a.task:
            running = [t for t in running if t["id"] == a.task]
            if not running:
                raise SystemExit(f"tarea no corriendo por {a.name}: {a.task}")
        renewed, expired = 0, []
        if a.token:
            matched = [t for t in running if t["lease_token"] == a.token]
            if not matched:
                raise SystemExit(
                    "fencing: token no vigente para ninguna tarea de"
                    f" {a.name} (lease reclamado por otro o token viejo)")
            for t in matched:
                if t["lease_expires_at"] and t["lease_expires_at"] < now():
                    expired.append(t["id"])  # caducada: no resucita
                else:
                    db.execute(
                        "UPDATE tasks SET lease_expires_at=? WHERE id=?"
                        " AND lease_token=?",
                        (lease_until(), t["id"], a.token))
                    renewed += 1
            reservations = db.execute(
                "UPDATE reservations SET expires_at=MAX(expires_at,?)"
                " WHERE owner=? AND expires_at>=?",
                (_plus_minutes(RESERVATION_TTL_MINUTES), a.name, now())
            ).rowcount if renewed else 0
        else:
            reservations = 0
            expired = [t["id"] for t in running
                       if t["lease_expires_at"]
                       and t["lease_expires_at"] < now()]
    result = {"ok": True, "leases_renewed": renewed,
              "reservations_renewed": reservations,
              "expired_tasks": expired}
    if not a.token and running:
        result["warning"] = ("sin --token no se renuevan leases ni reservas"
                             " (fencing); usa el token de claim")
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
    run = require_run(db)
    if not a.id.strip() or not a.title.strip():
        raise SystemExit("tarea y titulo no vacios")
    meta = strip_reserved(parse_meta(a.meta))
    depends = sorted(set(csv(a.depends)))
    if a.id in depends:
        raise SystemExit("tarea no puede depender de si misma")
    for dep in depends:
        require_task(db, dep)
    if _dep_cycle(db, a.id, depends):
        raise SystemExit(f"ciclo de dependencias con {a.id}: {depends}")
    if a.parent:
        if a.parent == a.id:
            raise SystemExit("tarea no puede ser su propio padre")
        require_task(db, a.parent)
        cur, seen = a.parent, set()
        while cur:
            if cur == a.id or cur in seen:
                raise SystemExit("ciclo en cadena de padres")
            seen.add(cur)
            row = db.execute("SELECT parent_id FROM tasks WHERE id=?",
                             (cur,)).fetchone()
            cur = row["parent_id"] if row else None
    files = norm_files(csv(a.files))
    with write_txn(db):
        db.execute(
            "INSERT INTO tasks(id,title,detail,depends_on,files,created_at,"
            "namespace,parent_id,meta,run_id) VALUES(?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(id) DO UPDATE SET"
            " title=excluded.title, detail=excluded.detail,"
            " depends_on=excluded.depends_on, files=excluded.files,"
            " namespace=excluded.namespace, parent_id=excluded.parent_id,"
            " meta=excluded.meta, run_id=excluded.run_id",
            (a.id, a.title.strip(), a.detail, json.dumps(depends),
             json.dumps(files), now(), a.namespace, a.parent,
             json.dumps(meta), run["run_id"]))
    out({"ok": True, "task": a.id, "parent": a.parent, "meta": meta,
         "depends_on": depends})


def deps_done(db, task):
    """Dependencias solo desbloquean en done (review ya no basta)."""
    pending = []
    for dep in jlist(task["depends_on"]):
        row = db.execute("SELECT status FROM tasks WHERE id=?",
                         (dep,)).fetchone()
        if not row or row["status"] != "done":
            pending.append(dep)
    return pending


def _release_task_reservations(db, owner, task_id):
    if not owner:
        return 0
    return db.execute(
        "DELETE FROM reservations WHERE owner=? AND task_id=?",
        (owner, task_id)).rowcount


def cmd_claim(db, a):
    run = require_run(db)
    require_agent(db, a.agent)
    with write_txn(db):
        task = require_task(db, a.task)
        if run["mode"] == "crear" and not meta_of(task).get("phase0"):
            if _current_events(db, "type='phase0' AND status<>'rejected'"
                               ).fetchone() is None:
                raise SystemExit(
                    "modo crear: sin evento phase0 no se reclama trabajo de"
                    " implementacion (publica phase0 o marca la tarea"
                    " meta.phase0=true)")
        pending = deps_done(db, task)
        if pending:
            raise SystemExit(f"dependencias sin terminar (done): {pending}")
        owner, status = task["owner"], task["status"]
        lease = task["lease_expires_at"]
        expired = bool(lease and lease < now())
        if owner and owner != a.agent and status == "running" and not expired:
            raise SystemExit(f"tarea ya reclamada por {owner}")
        if owner == a.agent and status == "running" and not expired \
                and task["lease_token"]:
            token = task["lease_token"]  # idempotente: mismo fencing token
            db.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?",
                       (lease_until(), a.task))
            released = 0
        else:
            token = new_token()
            released = _release_task_reservations(db, owner, a.task) \
                if owner and owner != a.agent else 0
            reopen = 1 if status in ("review", "done") else 0
            db.execute(
                "UPDATE tasks SET owner=?,status='running',started_at=?,"
                "lease_expires_at=?,lease_token=?,reopens=reopens+?,"
                "evidence=CASE WHEN ? THEN '' ELSE evidence END,"
                "result=CASE WHEN ? THEN '' ELSE result END,"
                "finished_at=NULL WHERE id=?",
                (a.agent, now(), lease_until(), token, reopen, reopen,
                 reopen, a.task))
        db.execute("UPDATE agents SET status='active',heartbeat_at=?"
                   " WHERE name=?", (now(), a.agent))
        backfilled = _backfill_deliveries(db, only_agent=a.agent)
    out({"ok": True, "task": a.task, "owner": a.agent,
         "lease_token": token, "lease_expires_at": lease_until(),
         "released_reservations": released, "backfilled": backfilled})


def unacked(db, agent, severities=("important", "critical")):
    q = ("SELECT d.id, d.event_seq, e.severity, e.summary, e.author, e.type "
         "FROM deliveries d JOIN events e ON e.seq=d.event_seq "
         "WHERE d.recipient=? AND d.ack_at IS NULL AND e.severity IN (%s) "
         "ORDER BY d.id" % ",".join("?" * len(severities)))
    return [dict(r) for r in db.execute(q, (agent, *severities))]


def _measurement_pair(db, task_id):
    phases = {}
    for e in _current_events(db, "type='measurement'"):
        if task_id is not None and e["task_id"] != task_id:
            continue  # mediciones globales no cierran una tarea
        m = meta_of(e)
        phases.setdefault((m.get("metric"), m.get("unit")), {}) \
            .setdefault(m.get("phase"), []).append((e["seq"], m))
    for (metric, unit), ph in phases.items():
        if "baseline" in ph and "after" in ph:
            base = ph["baseline"][0]
            after = [x for x in ph["after"] if x[0] > base[0]]
            if not after:
                continue
            direction = base[1].get("direction") or after[-1][1].get("direction")
            if direction == "lower" and not after[-1][1]["value"] < base[1]["value"]:
                continue
            if direction == "higher" and not after[-1][1]["value"] > base[1]["value"]:
                continue
            return {"metric": metric, "unit": unit}
    return None


def done_gates(db, task):
    run = current_run(db)
    mode = run["mode"] if run else None
    if mode == "optimizar" and _measurement_pair(db, task["id"]) is None:
        raise SystemExit(
            "modo optimizar: cerrar exige measurement baseline y after de la"
            " misma metrica/unidad ligados a ESTA tarea (no globales)")
    if mode == "crear" and not meta_of(task).get("phase0"):
        if _current_events(db, "type='phase0' AND status<>'rejected'"
                           ).fetchone() is None:
            raise SystemExit("modo crear: sin phase0 no se cierra tarea")
    zone = meta_of(task).get("zone")
    if mode == "refactorizar" and not zone and \
            not meta_of(task).get("parity_exempt"):
        raise SystemExit(
            "modo refactorizar: tarea sin meta.zone no se cierra (paridad no"
            " evadible; o meta.parity_exempt con motivo)")
    if zone:
        latest = None
        for e in _current_events(db, "type='parity-result'"):
            if meta_of(e).get("zone") == zone:
                latest = meta_of(e)
        if latest is None:
            raise SystemExit(
                f"zona {zone}: sin parity-result; no se cierra sin paridad")
        if not latest.get("green"):
            raise SystemExit(f"zona {zone}: paridad en rojo; no se cierra")
        if (latest.get("old_remaining") or 0) > 0:
            raise SystemExit(
                f"zona {zone}: paridad incompleta, quedan "
                f"{latest['old_remaining']} usos de lo viejo; no se cierra")


def _check_actor(db, task, by, token, action):
    """--by dueno + fencing token vigente para tocar una tarea con dueno."""
    if not by:
        raise SystemExit(f"{action} exige --by <agente>")
    require_agent(db, by)
    owner = task["owner"]
    if owner:
        if by != owner:
            raise SystemExit(
                f"{action}: {by} no es el dueno de {task['id']} ({owner})")
        if task["status"] == "running":
            if not token or token != task["lease_token"]:
                raise SystemExit(
                    "fencing: --lease-token no vigente (usa el token de"
                    " claim; un lease reclamado invalida el anterior)")
            if task["lease_expires_at"] and \
                    task["lease_expires_at"] < now():
                raise SystemExit(
                    "lease caducado: reclama la tarea de nuevo (claim) antes"
                    " de cerrarla; el heartbeat no la resucita")


def _structured_evidence(db, task, by):
    """test-result estructurado y fresco de la tarea: command/exit_code=0/
    sha validados al publicar, posterior al inicio, del dueno/actor."""
    rows = [e for e in _current_events(
        db, "type='test-result' AND task_id=?", (task["id"],))]
    ok = []
    for e in rows:
        m = meta_of(e)
        if m.get("exit_code") != 0 or not SHA_RE.match(str(m.get("sha", ""))):
            continue
        if e["author"] not in {by, task["owner"]}:
            continue
        if task["started_at"] and e["ts"] < task["started_at"]:
            continue  # evidencia heredada de antes de reclamar
        ok.append(e)
    if not ok:
        raise SystemExit(
            "done exige evidencia estructurada: publica test-result ligado a"
            " la tarea con meta command, exit_code=0 y sha (fresco, del"
            " dueno) antes de cerrar")
    return ok[-1]


def cmd_task_status(db, a):
    require_run(db)
    if a.status not in TASK_STATUSES:
        raise SystemExit(f"estado invalido: {a.status}")
    task = require_task(db, a.task)
    _check_actor(db, task, a.by, a.lease_token, "task-status")
    if a.status == "done":
        evidence = (a.evidence or "").strip()
        if len(evidence) < 2 or not any(c.isalnum() for c in evidence):
            raise SystemExit("no se puede cerrar sin evidencia (texto real,"
                             " no ' ' ni 'x')")
        if any(w in _norm_word(evidence) for w in FAILURE_EVIDENCE):
            raise SystemExit(
                f"evidencia declara fallo ({evidence!r}); no se cierra done")
        ev_event = _structured_evidence(db, task, a.by)
        owner = task["owner"] or a.by
        pending = unacked(db, owner)
        if pending:
            raise SystemExit(
                "avisos importantes/criticos sin confirmar por %s: %s"
                % (owner, [p["event_seq"] for p in pending]))
        done_gates(db, task)
        with write_txn(db):
            db.execute(
                "UPDATE tasks SET status='done',evidence=?,result=?,"
                "finished_at=?,lease_expires_at=NULL WHERE id=?",
                (evidence, a.result, now(), a.task))
            released = _release_task_reservations(db, owner, a.task)
            running = db.execute(
                "SELECT COUNT(*) c FROM tasks WHERE owner=?"
                " AND status='running'", (owner,)).fetchone()["c"]
            if not running:
                db.execute("UPDATE agents SET status='done' WHERE name=?",
                           (owner,))
        out({"ok": True, "task": a.task, "status": "done", "by": a.by,
             "evidence_event": ev_event["seq"],
             "released_reservations": released})
        return
    if a.status == "running":
        if not task["owner"]:
            raise SystemExit("tarea sin dueno: usa claim, no task-status running")
        reopen = 1 if task["status"] in ("review", "done") else 0
        token = new_token() if reopen else task["lease_token"]
        with write_txn(db):
            db.execute(
                "UPDATE tasks SET status='running',reopens=reopens+?,"
                "started_at=?,lease_expires_at=?,lease_token=?,"
                "finished_at=NULL,"
                "evidence=CASE WHEN ? THEN '' ELSE evidence END,"
                "result=CASE WHEN ? THEN '' ELSE result END WHERE id=?",
                (reopen, now(), lease_until(), token, reopen, reopen,
                 a.task))
        out({"ok": True, "task": a.task, "status": "running", "by": a.by,
             "lease_token": token})
        return
    if a.status == "review" and len((a.evidence or "").strip()) < 2:
        raise SystemExit("review exige --evidence (que se revisa)")
    with write_txn(db):
        db.execute(
            "UPDATE tasks SET status=?,"
            "evidence=CASE WHEN ?<>'' THEN ? ELSE evidence END,"
            "result=CASE WHEN ?<>'' THEN ? ELSE result END WHERE id=?",
            (a.status, a.evidence, a.evidence, a.result, a.result, a.task))
    out({"ok": True, "task": a.task, "status": a.status, "by": a.by})


def cmd_publish(db, a):
    out(publish(db, a.author, a.type, a.summary, a.severity, a.confidence,
                a.detail, a.evidence, csv(a.topics), csv(a.files), a.task,
                csv(a.to), a.supersedes, namespace=a.namespace,
                expect_version=a.expect_version, reply_to=a.reply_to,
                meta=parse_meta(a.meta)))


def apply_verdict(db, seq, by, status, final_severity, reason, evidence=""):
    """Veredicto solo de agente registrado distinto del autor, con
    historial completo; cambiar un veredicto terminal exige evidencia
    nueva y otro verificador."""
    if status not in VERDICT_STATUSES:
        raise SystemExit(f"veredicto invalido: {status} "
                         f"(validos: {sorted(VERDICT_STATUSES)})")
    if final_severity and _norm_word(final_severity) not in FINAL_SEVERITIES:
        raise SystemExit(f"severidad final invalida: {final_severity} "
                         f"(validas: {sorted(FINAL_SEVERITIES)})")
    if not (reason or "").strip() or len(reason.strip()) < 2:
        raise SystemExit("verdict exige --reason real")
    require_agent(db, by, "verificador")
    with write_txn(db):
        e = require_event(db, seq)
        if by == e["author"]:
            raise SystemExit(
                f"verdict prohibido: {by} es el autor del {e['type']} "
                f"#{seq}; verifica otro agente registrado")
        meta = meta_of(e)
        history = meta.get("verdict_history") or []
        prev = history[-1] if history else None
        if prev and prev["status"] in ("confirmed", "rejected") \
                and status != prev["status"]:
            if not (evidence or "").strip():
                raise SystemExit(
                    "re-verdict sobre veredicto terminal exige --evidence"
                    " nueva (no se resucita ni se tumba sin prueba)")
            if by == prev["by"]:
                raise SystemExit(
                    "re-verdict terminal exige otro verificador distinto de"
                    f" {prev['by']}")
        entry = {"by": by, "status": status,
                 "final_severity": _norm_word(final_severity)
                 if final_severity else None,
                 "reason": reason.strip(), "evidence": evidence or "",
                 "at": now()}
        history = history + [entry]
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
            (new_status, json.dumps(meta), status, by, status,
             reason.strip(), seq))
        db.execute(
            "INSERT INTO verdicts(event_seq,by_agent,status,final_severity,"
            "reason,evidence,ts) VALUES(?,?,?,?,?,?,?)",
            (seq, by, status, entry["final_severity"], reason.strip(),
             evidence or "", entry["at"]))
        if status == "rejected":
            db.execute("UPDATE deliveries SET ack_at=?,ack_impact='rechazado'"
                       " WHERE event_seq=? AND ack_at IS NULL", (now(), seq))
    return {"ok": True, "seq": seq, "verdict": status, "status": new_status,
            "verifier": by, "final_severity": meta.get("final_severity"),
            "verdict_history": history}


def cmd_verdict(db, a):
    out(apply_verdict(db, a.seq, a.by, a.status, a.final_severity,
                      a.reason, a.evidence))


def cmd_reject(db, a):
    out(apply_verdict(db, a.seq, a.by, "rejected", None, a.reason,
                      a.evidence))


def cmd_answer(db, a):
    q = require_event(db, a.seq, "pregunta")
    if q["type"] != "question":
        raise SystemExit(f"pregunta no existe: {a.seq}")
    out(publish(db, a.author, "note", a.text, severity="important",
                confidence="verified", topics=jlist(q["topics"]),
                task_id=q["task_id"], recipients=[q["author"]],
                namespace=q["namespace"], reply_to=a.seq))


def expired_tasks(db):
    return [dict(r) for r in db.execute(
        "SELECT * FROM tasks WHERE status='running'"
        " AND lease_expires_at IS NOT NULL AND lease_expires_at<?"
        " ORDER BY id", (now(),))]


def cmd_reclaim(db, a):
    if a.by:
        require_agent(db, a.by)
    expired = expired_tasks(db)
    claimed, tokens, released = [], {}, 0
    with write_txn(db):
        for t in expired:
            task = require_task(db, t["id"])
            if task["status"] != "running" or not task["lease_expires_at"] \
                    or task["lease_expires_at"] >= now():
                continue  # renovada entre lectura y transaccion
            if a.by and not deps_done(db, task):
                token = new_token()
                released += _release_task_reservations(
                    db, task["owner"], task["id"])
                db.execute(
                    "UPDATE tasks SET owner=?,started_at=?,"
                    "lease_expires_at=?,lease_token=?,evidence='',result=''"
                    " WHERE id=?",
                    (a.by, now(), lease_until(), token, task["id"]))
                claimed.append(task["id"])
                tokens[task["id"]] = token
            elif not a.by:
                released += _release_task_reservations(
                    db, task["owner"], task["id"])
        if a.by:
            db.execute("UPDATE agents SET status='active',heartbeat_at=?"
                       " WHERE name=?", (now(), a.by))
            _backfill_deliveries(db, only_agent=a.by)
    out({"expired": [{"task": t["id"], "owner": t["owner"],
                      "lease_expires_at": t["lease_expires_at"]}
                     for t in expired],
         "claimed_by": a.by, "claimed": claimed, "lease_tokens": tokens,
         "released_reservations": released})


def cmd_inbox(db, a):
    require_agent(db, a.agent)
    if a.digest:
        rows = db.execute(
            "SELECT e.severity, e.seq, e.author, e.summary FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=?"
            " AND d.ack_at IS NULL ORDER BY d.id", (a.agent,))
        counts, important = {}, []
        for r in rows:
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
            if r["severity"] in ("important", "critical"):
                important.append({"seq": r["seq"], "severity": r["severity"],
                                  "author": r["author"], "summary": r["summary"]})
        out({"agent": a.agent, "counts": counts, "important": important})
        return
    rows = db.execute(
        "SELECT d.id AS delivery_id, d.event_seq, d.created_at, e.ts, e.author,"
        " e.type, e.severity, e.confidence, e.summary, e.detail, e.evidence,"
        " e.topics, e.files, e.task_id FROM deliveries d"
        " JOIN events e ON e.seq=d.event_seq"
        " WHERE d.recipient=? AND d.ack_at IS NULL ORDER BY d.id", (a.agent,))
    result = []
    for r in rows:
        d = dict(r)
        if d["severity"] in ("important", "critical"):
            d["ack_required"] = True
            d["ack_command"] = (f"ack {a.agent} {d['event_seq']}"
                                " <no-afecta|ajusto|bloqueado>")
        result.append(d)
    out(result)


def cmd_ack(db, a):
    require_agent(db, a.agent)
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    cur = db.execute(
        "UPDATE deliveries SET ack_at=?,ack_impact=? WHERE recipient=? AND "
        "event_seq=? AND ack_at IS NULL", (now(), a.impact, a.agent, a.seq))
    if not cur.rowcount:
        raise SystemExit(f"sin entrega pendiente de #{a.seq} para {a.agent}")
    out({"ok": True, "acked": cur.rowcount})


def cmd_ack_all(db, a):
    """Ack en masa solo de info por defecto: important/critical se
    confirman uno a uno o con --include-important explicito."""
    require_agent(db, a.agent)
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    severities = ("info", "important", "critical") if a.include_important \
        else ("info",)
    with write_txn(db):
        counts = {r["severity"]: r["c"] for r in db.execute(
            "SELECT e.severity, COUNT(*) c FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=?"
            " AND d.ack_at IS NULL GROUP BY e.severity", (a.agent,))}
        cur = db.execute(
            "UPDATE deliveries SET ack_at=?,ack_impact=? WHERE recipient=?"
            " AND ack_at IS NULL AND event_seq IN"
            " (SELECT seq FROM events WHERE severity IN (%s))"
            % ",".join("?" * len(severities)),
            (now(), a.impact, a.agent, *severities))
    out({"ok": True, "acked": cur.rowcount,
         "acked_by_severity": {s: counts.get(s, 0) for s in severities},
         "pending_by_severity": {s: counts.get(s, 0)
                                 for s in counts if s not in severities}})


def cmd_reserve(db, a):
    require_agent(db, a.agent)
    if a.task:
        require_task(db, a.task)
    patterns = norm_files(csv(a.files))
    if not patterns:
        raise SystemExit("reserve exige --files con patrones")
    ttl = a.ttl_min if a.ttl_min is not None else RESERVATION_TTL_MINUTES
    if ttl <= 0:
        raise SystemExit("--ttl-min debe ser positivo")
    expires = _plus_minutes(ttl)
    with write_txn(db):
        db.execute("DELETE FROM reservations WHERE expires_at IS NOT NULL"
                   " AND expires_at<?", (now(),))
        conflicts = []
        for row in db.execute("SELECT * FROM reservations WHERE owner<>?",
                              (a.agent,)):
            if any(patterns_overlap(row["pattern"], p) for p in patterns):
                conflicts.append({"pattern": row["pattern"],
                                  "owner": row["owner"],
                                  "expires_at": row["expires_at"]})
        if conflicts:
            raise SystemExit(f"conflicto de reserva: {conflicts}")
        for p in patterns:
            db.execute(
                "INSERT INTO reservations(pattern,owner,created_at,task_id,"
                "expires_at) VALUES(?,?,?,?,?)"
                " ON CONFLICT(pattern,owner) DO UPDATE SET"
                " task_id=excluded.task_id, expires_at=excluded.expires_at",
                (p, a.agent, now(), a.task, expires))
    out({"ok": True, "reserved": patterns, "task": a.task,
         "expires_at": expires, "ttl_min": ttl})


def cmd_release(db, a):
    require_agent(db, a.agent)
    if a.task:
        cur = db.execute("DELETE FROM reservations WHERE owner=? AND task_id=?",
                         (a.agent, a.task))
    else:
        cur = db.execute("DELETE FROM reservations WHERE owner=?", (a.agent,))
    out({"ok": True, "released": cur.rowcount, "task": a.task})


def board_state(db):
    run = current_run(db)
    version = db.execute(
        "SELECT COALESCE(MAX(seq),0) v FROM events").fetchone()["v"]
    tasks = []
    for r in db.execute("SELECT * FROM tasks ORDER BY id"):
        d = dict(r)
        d.pop("lease_token", None)  # el token solo lo recibe el dueno
        tasks.append(d)
    reservations = [dict(r) for r in db.execute(
        "SELECT * FROM reservations WHERE expires_at IS NULL"
        " OR expires_at>=? ORDER BY owner,pattern", (now(),))]
    return {
        "version": version,
        "run": dict(run) if run else None,
        "agents": [dict(r) for r in db.execute(
            "SELECT * FROM agents ORDER BY name")],
        "tasks": tasks,
        "decisions": [dict(r) for r in _current_events(
            db, "type='decision'")],
        "open_blockers": [dict(r) for r in db.execute(
            "SELECT * FROM events WHERE type='blocker'"
            " ORDER BY seq DESC LIMIT 20")],
        "recent_events": [dict(r) for r in _current_events(db)][-30:],
        "open_questions": [dict(r) for r in _current_events(
            db, "type='question' AND status<>'rejected' AND NOT EXISTS"
            " (SELECT 1 FROM events r WHERE r.reply_to=events.seq)")],
        "reservations": reservations,
        "unacked": [dict(r) for r in db.execute(
            "SELECT d.recipient, d.event_seq, e.severity, e.summary"
            " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
            " WHERE d.ack_at IS NULL"
            " AND e.severity IN ('important','critical') ORDER BY d.id")],
    }


BUCKET_ORDER = {"hacer-ya": 0, "hacer ya": 0, "planificar": 1,
                "vigilar": 2, "no-hacer": 3, "no hacer": 3}


def _event_view(e):
    d = dict(e)
    d["meta"] = public_meta(e)
    return d


def findings_view(db):
    confirmed, uncertain, rejected, pending = [], [], [], []
    for e in _current_events(db, "type='finding'"):
        d = _event_view(e)
        if e["status"] == "verified":
            confirmed.append(d)
        elif e["status"] == "rejected":
            rejected.append(d)
        elif d["meta"].get("verdict") == "uncertain":
            uncertain.append(d)
        else:
            pending.append(d)

    def score(d):
        m = d["meta"]
        num = lambda k: m[k] if isinstance(m.get(k), (int, float)) else 0
        return num("impact") + num("risk") + num("exposure") - num("effort")
    confirmed.sort(key=lambda d: (
        BUCKET_ORDER.get(str(d["meta"].get("bucket", "")).lower(), 4),
        -score(d), d["seq"]))
    for d in confirmed:
        d["score"] = score(d)
    return {"confirmed": confirmed, "uncertain": uncertain,
            "rejected": rejected, "pending": pending}


def audit_view(db):
    """Pipeline de auditoria: bruto -> verdict -> prioridad -> retest."""
    fv = findings_view(db)
    total = sum(len(fv[k]) for k in fv)
    decided = len(fv["confirmed"]) + len(fv["rejected"])
    by_severity, by_bucket = {}, {}
    for d in fv["confirmed"]:
        sev = d["meta"].get("final_severity") or "sin-severidad"
        by_severity[sev] = by_severity.get(sev, 0) + 1
        bucket = d["meta"].get("bucket") or "sin-cubo"
        by_bucket[bucket] = by_bucket.get(bucket, 0) + 1
    retests = [dict(e) for e in _current_events(
        db, "type='test-result'")]
    return {
        "pipeline": {"brutos": total, "pending": len(fv["pending"]),
                     "uncertain": len(fv["uncertain"]),
                     "confirmed": len(fv["confirmed"]),
                     "rejected": len(fv["rejected"])},
        "verdict_coverage": round(decided / total, 3) if total else None,
        "precision_decided": (round(len(fv["confirmed"]) / decided, 3)
                              if decided else None),
        "precision_total": (round(len(fv["confirmed"]) / total, 3)
                            if total else None),
        "confirmed_by_final_severity": by_severity,
        "confirmed_by_bucket": by_bucket,
        "sin_verdict": [d["seq"] for d in fv["pending"] + fv["uncertain"]],
        "retests": len(retests),
        "findings": fv,
    }


def research_view(db):
    questions = []
    for q in _current_events(db, "type='question' AND status<>'rejected'"):
        d = _event_view(q)
        d["answered"] = bool(db.execute(
            "SELECT 1 FROM events WHERE reply_to=? AND type='note'",
            (q["seq"],)).fetchone())
        questions.append(d)
    claims = []
    for c in _current_events(db, "type='claim'"):
        d = _event_view(c)
        groups, sources = set(), 0
        for s in db.execute("SELECT * FROM events WHERE type='source'"
                            " AND reply_to=? AND status<>'rejected'",
                            (c["seq"],)):
            sources += 1
            g = meta_of(s).get("independence_group")
            if g:
                groups.add(g)
        d["sources"] = sources
        d["independent_sources"] = len(groups)
        d["state"] = ("confirmed" if c["status"] == "verified" else
                      "rejected" if c["status"] == "rejected" else
                      d["meta"].get("verdict") or "pending")
        claims.append(d)
    by_state = {}
    for c in claims:
        by_state[c["state"]] = by_state.get(c["state"], 0) + 1
    protocols = [_event_view(e) for e in _current_events(
        db, "type='protocol' AND status<>'rejected'")]
    return {"questions": questions,
            "questions_answered": sum(1 for q in questions if q["answered"]),
            "questions_total": len(questions),
            "claims": claims, "claims_by_state": by_state,
            "protocols": protocols, "protocol": bool(protocols)}


def _superseded_seqs(db):
    """Seqs superados por un evento vigente (no rechazado)."""
    return {e["supersedes"] for e in _current_events(
        db, "supersedes IS NOT NULL AND status<>'rejected'")}


def campaign_view(db):
    """Registro maestro de campana: estado vigente por URL (el ultimo
    placement de cada URL manda; el historial queda en los eventos) y
    canjes por ola. Un warning se resuelve publicando un placement
    posterior de la misma URL en otro estado (o supersedes)."""
    superseded = _superseded_seqs(db)
    latest = {}
    for e in _current_events(db, "type='placement' AND status<>'rejected'"):
        if e["seq"] in superseded:
            continue
        d = _event_view(e)
        url = str(d["meta"].get("url") or "").strip()
        latest[url] = d  # orden por seq: el ultimo de la URL es el vigente
    now_dt = datetime.now(timezone.utc)
    placements, by_status, by_channel, by_wave = [], {}, {}, {}
    expired, warnings, without_disclosure = [], [], []
    for url, d in sorted(latest.items()):
        m = d["meta"]
        status = m.get("status")
        exp_dt = _expiry_dt(m.get("expires")) if m.get("expires") else None
        d["expired"] = bool(exp_dt and exp_dt < now_dt
                            and status in ("planned", "published", "pending"))
        d["warning"] = status == "warning"
        d["disclosure_ok"] = isinstance(m.get("disclosure"), str) \
            and bool(m["disclosure"].strip())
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
    # Canjes: delta suma; count es checkpoint absoluto (manda el ultimo
    # observado y la diferencia positiva se atribuye a su ola). Un count
    # menor que el total previo se marca regresion, no se disimula.
    redemptions, by_wave_red, regressions = [], {}, []
    total = 0
    for e in _current_events(db, "type='redemption' AND status<>'rejected'"):
        if e["seq"] in superseded:
            continue
        d = _event_view(e)
        m = d["meta"]
        wave = str(m["wave"]) if isinstance(m.get("wave"), int) else "sin-ola"
        if isinstance(m.get("delta"), int):
            gained = m["delta"]
            total += gained
        elif isinstance(m.get("count"), int):
            gained = m["count"] - total
            if gained < 0:
                regressions.append(d["seq"])
                gained = 0
            total = m["count"]
        else:
            continue  # legado sin count/delta: no suma ni se inventa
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
            "redemptions": redemptions,
            "redemptions_total": total,
            "redemptions_by_wave": by_wave_red,
            "count_regressions": regressions}


def security_view(db):
    """Modo seguridad: alcance, findings, PoC independientes y estado de
    divulgacion. Un finding confirmado sin PoC reproducida por OTRO
    agente no cuenta como demostrado."""
    superseded = _superseded_seqs(db)
    scopes = [_event_view(e) for e in _current_events(
        db, "type='security-scope' AND status<>'rejected'")
        if e["seq"] not in superseded]
    fv = findings_view(db)
    pocs = [_event_view(e) for e in _current_events(
        db, "type='poc' AND status<>'rejected'")
        if e["seq"] not in superseded]
    confirmed = fv["confirmed"]
    poc_ok, poc_missing = [], []
    for f in confirmed:
        ok = any(p["reply_to"] == f["seq"] and p["author"] != f["author"]
                 and p["meta"].get("result") == "reproduced"
                 and p["meta"].get("safe_poc") is True for p in pocs)
        (poc_ok if ok else poc_missing).append(f["seq"])
    disclosures = [_event_view(e) for e in _current_events(
        db, "type='disclosure' AND status<>'rejected'")
        if e["seq"] not in superseded]
    latest = disclosures[-1] if disclosures else None
    return {"scopes": scopes, "scope": bool(scopes),
            "confirmed": [f["seq"] for f in confirmed],
            "pending": [f["seq"] for f in fv["pending"]],
            "uncertain": [f["seq"] for f in fv["uncertain"]],
            "pocs": pocs, "poc_ok": poc_ok, "poc_missing": poc_missing,
            "disclosures": disclosures,
            "disclosure_status": (latest["meta"].get("status")
                                  if latest else None),
            "disclosure_done": bool(latest) and latest["meta"].get(
                "status") in DISCLOSURE_DONE,
            "cves": sorted({d["meta"]["cve"].upper() for d in disclosures
                            if d["meta"].get("cve")})}


def attempts_view(db):
    measurements = [_event_view(e) for e in _current_events(
        db, "type='measurement'")]
    attempts = [_event_view(e) for e in _current_events(db, "type='attempt'")]
    deltas = []
    metrics = sorted({m["meta"].get("metric") for m in measurements},
                     key=str)
    for metric in metrics:
        ms = [m for m in measurements if m["meta"].get("metric") == metric]
        base = next((m for m in ms if m["meta"].get("phase") == "baseline"),
                    None)
        if not base:
            continue
        bv = base["meta"]["value"]
        aa = next((m for m in ms if m["meta"].get("phase") == "aa"), None)
        dispersion = None
        for m in (aa, base):
            if m and isinstance(m["meta"].get("dispersion"), (int, float)):
                dispersion = m["meta"]["dispersion"]
                break
        for m in ms:
            if m["meta"].get("phase") != "after":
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
                "baseline_seq": base["seq"], "after_seq": m["seq"]})
    return {"measurements": measurements, "attempts": attempts,
            "deltas": deltas}


def zones_view(db):
    latest = {}
    for e in _current_events(db, "type='parity-result'"):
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


def cmd_snapshot(db, a):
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
                    f"{d['summary']} ({m.get('location')})")
            for name in ("uncertain", "pending", "rejected"):
                lines.append(f"## Hallazgos {name}")
                for d in v[name]:
                    lines.append(f"- #{d['seq']} {d['summary']} "
                                 f"({d['meta'].get('location')})")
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
                             f"{q['summary']}")
            for c in v["claims"]:
                lines.append(f"- claim #{c['seq']} [{c['state']}] "
                             f"{c['summary']} (fuentes independientes: "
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
        print("\n".join(lines))
        return
    st = board_state(db)
    if a.json:
        out(st)
        return
    lines = [f"# Pizarra del equipo (version {st['version']})", ""]
    if st["run"]:
        lines += [f"Objetivo: {st['run']['objective']}",
                  f"Repo: {st['run']['repo'] or '-'}",
                  f"Aceptacion: {st['run']['acceptance'] or '-'}"]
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
        lines.append(f"- [{t['status']}] {t['id']}: {t['title']} "
                     f"(dueno: {t['owner'] or '-'}; depende de: {t['depends_on']})")
        if t["evidence"]:
            lines.append(f"  evidencia: {t['evidence']}")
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
            lines.append(f"- #{q['seq']} ({q['author']}): {q['summary']}")
    lines += ["", "## Decisiones"]
    for e in st["decisions"]:
        mark = " [SUPERADA]" if e["seq"] in superseded else ""
        lines.append(f"- #{e['seq']} ({e['author']}, {e['confidence']}){mark}: "
                     f"{e['summary']}")
    lines += ["", "## Eventos recientes"]
    for e in st["recent_events"]:
        lines.append(f"- #{e['seq']} [{e['severity']}/{e['type']}] {e['author']}: "
                     f"{e['summary']}")
    if st["unacked"]:
        lines += ["", "## Avisos sin confirmar"]
        if a.full:
            for u in st["unacked"]:
                lines.append(f"- {u['recipient']} <- #{u['event_seq']} "
                             f"[{u['severity']}]: {u['summary']}")
        else:
            from collections import Counter
            counts = Counter(u["recipient"] for u in st["unacked"])
            for name, n in sorted(counts.items()):
                seqs = [u["event_seq"] for u in st["unacked"]
                        if u["recipient"] == name]
                lines.append(f"- {name}: {n} avisos {seqs}")
    print("\n".join(lines))


def cmd_context(db, a):
    st = board_state(db)
    agent = require_agent(db, a.agent)
    task = None
    if a.task:
        task = dict(require_task(db, a.task))
    topics = jlist(agent["topics"])
    files = jlist(agent["files"])
    if task:
        files += jlist(task["files"])
    superseded = {r[0] for r in db.execute(
        "SELECT supersedes FROM events WHERE supersedes IS NOT NULL")}
    ns_key = a.namespace or ""
    since = 0
    if a.delta:
        row = db.execute(
            "SELECT last_seen_seq FROM agent_seen WHERE agent=? AND namespace=?",
            (a.agent, ns_key)).fetchone()
        since = row[0] if row else 0
    relevant_events = []
    for e in _current_events(db):
        if e["seq"] in superseded or e["status"] == "rejected":
            continue
        if e["seq"] <= since:
            continue
        if a.namespace and e["namespace"] not in (None, a.namespace):
            continue
        if (e["type"] in {"decision", "interface-change"}
                or match_any(topics, jlist(e["topics"]), "topic")
                or any(patterns_overlap(p, f) if _has_glob(f)
                       else pattern_match(p, f)
                       for p in files for f in jlist(e["files"]))
                or (task and e["task_id"] == task["id"])):
            relevant_events.append(dict(e))
    inbox = [dict(r) for r in db.execute(
        "SELECT d.event_seq, e.severity, e.summary, e.author FROM deliveries d"
        " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=? AND d.ack_at IS NULL"
        " ORDER BY d.id", (a.agent,))]
    lines = [f"# Contexto para {a.agent} (pizarra version {st['version']})", ""]
    if st["run"]:
        lines += [f"Objetivo: {st['run']['objective']}",
                  f"Modo: {st['run'].get('mode') or '-'} /"
                  f" {st['run'].get('level') or '-'}",
                  f"Aceptacion: {st['run']['acceptance'] or '-'}", ""]
    if task:
        lines += [f"Tu tarea {task['id']}: {task['title']}", task["detail"] or "",
                  f"Archivos en tu zona: {task['files']}"]
        if task["owner"] == a.agent and task["status"] == "running" \
                and task.get("lease_token"):
            lines.append(f"Tu lease token (fencing) para {task['id']}:"
                         f" {task['lease_token']}"
                         f" (caduca {task['lease_expires_at']})")
        lines.append("")
    own_res = [r for r in st["reservations"] if r["owner"] == a.agent]
    if own_res:
        lines.append("## Tus reservas")
        for r in own_res:
            lines.append(f"- {r['pattern']} (caduca {r['expires_at']})")
        lines.append("")
    if st["run"] and st["run"].get("memory_path"):
        mp = os.path.expanduser(st["run"]["memory_path"])
        if os.path.exists(mp):
            mem = open(mp, encoding="utf-8").read()[-4000:]
            lines += ["## Memoria del proyecto (trabajos anteriores)", mem, ""]
    if len(relevant_events) > 20:
        if a.delta:
            lines.append(f"(delta recortado a los primeros 20 de "
                         f"{len(relevant_events)}; repite --delta para seguir)")
            relevant_events = relevant_events[:20]
        else:
            lines.append(f"(eventos recortados a los ultimos 20 de "
                         f"{len(relevant_events)}; el resto esta en la pizarra)")
            relevant_events = relevant_events[-20:]
    lines.append("## Decisiones y eventos que te afectan")
    for e in relevant_events:
        line = (f"- #{e['seq']} [{e['type']}/{e['confidence']}] "
                f"{e['author']}: {e['summary']}"
                + (f" | evidencia: {e['evidence']}" if e["evidence"] else ""))
        if e["detail"]:
            line += f" | detalle: {e['detail']}"
        meta = public_meta(e)
        if meta:
            line += " | meta: " + json.dumps(meta, ensure_ascii=False)
        lines.append(line)
    lines += ["", "## Tu buzon sin confirmar"]
    for i in inbox:
        lines.append(f"- #{i['event_seq']} [{i['severity']}] {i['author']}: {i['summary']}")
    imp = [i for i in inbox if i["severity"] in ("important", "critical")]
    if imp:
        lines += ["", "OBLIGATORIO antes de seguir trabajando: confirma"
                  " cada important/critical con ack (no-afecta|ajusto|"
                  "bloqueado). Sin ack, el cierre success queda bloqueado:"]
        for i in imp:
            lines.append(f"- ack {a.agent} {i['event_seq']} <impacto>")
    print("\n".join(lines))
    if a.delta and relevant_events:
        db.execute(
            "INSERT INTO agent_seen(agent,namespace,last_seen_seq)"
            " VALUES(?,?,?) ON CONFLICT(agent,namespace) DO UPDATE SET"
            " last_seen_seq=MAX(last_seen_seq, excluded.last_seen_seq)",
            (a.agent, ns_key, relevant_events[-1]["seq"]))
        db.execute(
            "UPDATE agents SET last_seen_seq=MAX(last_seen_seq,?)"
            " WHERE name=? AND ?=''",
            (relevant_events[-1]["seq"], a.agent, ns_key))


def cmd_watch(db, a):
    last = a.since
    deadline = time.time() + a.seconds if a.seconds else None
    while True:
        q = "SELECT * FROM events WHERE seq>?"
        if a.important_only:
            q += " AND severity IN ('important','critical')"
        for r in db.execute(q + " ORDER BY seq", (last,)):
            d = dict(r)
            d["meta"] = public_meta(r)
            d["delivered_to"] = [x["recipient"] for x in db.execute(
                "SELECT recipient FROM deliveries WHERE event_seq=?",
                (r["seq"],))]
            print(json.dumps(d, ensure_ascii=False), flush=True)
            last = r["seq"]
        if deadline and time.time() >= deadline:
            return
        time.sleep(0.05)


def stuck_actions(db):
    actions = []
    groups = {}
    for e in db.execute("SELECT seq,author,summary FROM events ORDER BY seq"):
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
            "SELECT t.id,t.owner,ag.heartbeat_at FROM tasks t"
            " LEFT JOIN agents ag ON ag.name=t.owner"
            " WHERE t.status='running' ORDER BY t.id"):
        if t["owner"] and (not t["heartbeat_at"]
                           or t["heartbeat_at"] < cutoff):
            actions.append({"action": "stuck-no-heartbeat",
                            "task": t["id"], "agent": t["owner"],
                            "heartbeat_at": t["heartbeat_at"]})
    for r in db.execute(
            "SELECT e.author, COUNT(*) c FROM events e"
            " WHERE EXISTS (SELECT 1 FROM tasks t WHERE t.owner=e.author"
            "  AND t.status='running')"
            " AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.owner=e.author"
            "  AND t.status IN ('done','review'))"
            " GROUP BY e.author HAVING c>=20 ORDER BY e.author"):
        actions.append({"action": "stuck-many-events", "agent": r["author"],
                        "events": r["c"]})
    return actions


def cmd_next_actions(db, a):
    actions = []
    run = current_run(db)
    if not run or not run["mode"]:
        actions.append({"action": "modo-sin-registrar",
                        "detail": "init --mode o mode-change"})
    elif run["mode"] == "crear" and _current_events(
            db, "type='phase0' AND status<>'rejected'").fetchone() is None:
        actions.append({"action": "phase0-pendiente",
                        "detail": "modo crear sin phase0: no se reclama ni"
                                  " se cierra"})
    cv = campaign_view(db)
    for p in cv["placements"]:
        if p["warning"]:
            actions.append({"action": "placement-warning", "seq": p["seq"],
                            "url": p["meta"].get("url"),
                            "channel": p["meta"].get("channel"),
                            "detail": "parada dura de ese canal: no publicar"
                                      " mas ahi hasta resolver y registrar"
                                      " el nuevo estado de la misma URL"})
        elif p["expired"]:
            actions.append({"action": "placement-caducado", "seq": p["seq"],
                            "url": p["meta"].get("url"),
                            "channel": p["meta"].get("channel"),
                            "expires": p["meta"].get("expires"),
                            "detail": "renovar si sigue rindiendo y las"
                                      " reglas vigentes lo permiten, o"
                                      " retirar/actualizar el registro"})
    if run and run["mode"] == "campana" and not cv["placements"]:
        actions.append({"action": "campana-sin-placements",
                        "detail": "modo campana sin registro maestro: cada"
                                  " placement entra como evento placement"
                                  " con disclosure al publicar"})
    if run and run["mode"] == "investigar" and run["level"] == "profundo" \
            and _current_events(db, "type='protocol'"
                                " AND status<>'rejected'").fetchone() is None:
        actions.append({"action": "protocol-pendiente",
                        "detail": "investigar profundo sin protocolo"
                                  " pre-registrado (question/threshold/"
                                  "decision): registrar antes de buscar"})
    if run and run["mode"] == "seguridad":
        sv = security_view(db)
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
                            "detail": "falta disclosure sent/acknowledged/"
                                      "cve-assigned/published, o no-finding"
                                      " si la busqueda fue negativa"})
    for t in db.execute("SELECT * FROM tasks WHERE status='review' ORDER BY id"):
        actions.append({"action": "review", "task": t["id"],
                        "owner": t["owner"], "namespace": t["namespace"]})
    for t in expired_tasks(db):
        actions.append({"action": "reclaim-expired", "task": t["id"],
                        "owner": t["owner"],
                        "lease_expires_at": t["lease_expires_at"]})
    st = board_state(db)
    for q in st["open_questions"]:
        actions.append({"action": "answer-question", "seq": q["seq"],
                        "author": q["author"], "summary": q["summary"]})
    for t in db.execute("SELECT * FROM tasks WHERE status='blocked' ORDER BY id"):
        actions.append({"action": "unblock", "task": t["id"],
                        "owner": t["owner"]})
    cutoff = (datetime.now(timezone.utc)
              - timedelta(minutes=10)).isoformat(timespec="milliseconds")
    for r in db.execute(
            "SELECT d.recipient, d.event_seq, d.created_at, e.summary"
            " FROM deliveries d JOIN events e ON e.seq=d.event_seq"
            " WHERE d.ack_at IS NULL AND e.severity IN ('important','critical')"
            " AND d.created_at<? ORDER BY d.id", (cutoff,)):
        actions.append({"action": "ack-overdue", "agent": r["recipient"],
                        "seq": r["event_seq"], "since": r["created_at"],
                        "summary": r["summary"]})
    for e in _current_events(db, "type='finding' AND status='proposed'"):
        if not meta_of(e).get("verdict"):
            actions.append({"action": "finding-sin-verdict", "seq": e["seq"],
                            "author": e["author"], "summary": e["summary"],
                            "location": meta_of(e).get("location")})
        elif meta_of(e).get("verdict") == "uncertain":
            actions.append({"action": "finding-uncertain", "seq": e["seq"],
                            "author": e["author"], "summary": e["summary"]})
    for c in research_view(db)["claims"]:
        if c["state"] not in ("rejected",) and c["independent_sources"] < 2:
            actions.append({"action": "claim-fuentes-insuficientes",
                            "seq": c["seq"], "summary": c["summary"],
                            "independent_sources": c["independent_sources"]})
    experiments = set()
    for e in db.execute("SELECT * FROM events WHERE type='experiment'"):
        if e["reply_to"]:
            experiments.add(e["reply_to"])
    for e in _current_events(db, "type='hypothesis' AND status<>'rejected'"):
        if e["seq"] not in experiments:
            actions.append({"action": "hypothesis-sin-experiment",
                            "seq": e["seq"], "summary": e["summary"]})
    phases = {}
    for e in _current_events(db, "type='measurement'"):
        m = meta_of(e)
        phases.setdefault(m.get("metric"), set()).add(m.get("phase"))
    for metric, ph in sorted(phases.items(), key=lambda kv: str(kv[0])):
        if "baseline" in ph and "after" not in ph:
            actions.append({"action": "measurement-sin-after",
                            "metric": metric})
    for z in zones_view(db)["zones"]:
        if not z["migrated"]:
            actions.append({"action": "parity-viejo-restante",
                            "zone": z["zone"], "green": z["green"],
                            "old_remaining": z["old_remaining"]})
    if run and run["mode"] == "refactorizar":
        for t in db.execute(
                "SELECT * FROM tasks WHERE status NOT IN ('done','failed')"
                " ORDER BY id"):
            if not meta_of(t).get("zone") and \
                    not meta_of(t).get("parity_exempt"):
                actions.append({"action": "tarea-sin-zona-paridad",
                                "task": t["id"]})
    approvals = [meta_of(e) for e in _current_events(db, "type='approval'")]
    for e in _current_events(db, "type='approval-request'"):
        scope = meta_of(e).get("scope")
        if not any(ap.get("scope") == scope for ap in approvals):
            actions.append({"action": "approval-pendiente", "seq": e["seq"],
                            "scope": scope, "summary": e["summary"]})
    for e in _current_events(db, "type='approval'"):
        exp = str(meta_of(e).get("expires") or "")
        try:
            exp_dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            expired = exp_dt < datetime.now(timezone.utc)
        except ValueError:
            expired = bool(exp) and exp < now()[:10]
        if expired:
            actions.append({"action": "approval-caducada", "seq": e["seq"],
                            "scope": meta_of(e).get("scope"),
                            "expires": exp})
    incidents = {}
    for e in _current_events(db, "type='incident'"):
        m = meta_of(e)
        key = m.get("incident_id") or m.get("id") or e["summary"]
        incidents[key] = (e, m)
    for key, (e, m) in incidents.items():
        if m.get("state") == "open":
            actions.append({"action": "incident-sin-mitigar", "seq": e["seq"],
                            "incident": key, "summary": e["summary"],
                            "since": e["ts"]})
    for t in db.execute("SELECT * FROM tasks WHERE reopens>=2"
                        " AND status NOT IN ('done','failed') ORDER BY id"):
        actions.append({"action": "tarea-reabierta", "task": t["id"],
                        "reopens": t["reopens"], "owner": t["owner"]})
    for r in db.execute(
            "SELECT * FROM reservations WHERE expires_at IS NOT NULL"
            " AND expires_at<? ORDER BY owner", (now(),)):
        actions.append({"action": "reserva-caducada", "pattern": r["pattern"],
                        "owner": r["owner"], "expires_at": r["expires_at"]})
    undelivered = db.execute(
        "SELECT COUNT(*) c FROM events e WHERE"
        " e.severity IN ('important','critical')"
        " AND e.status<>'rejected' AND NOT EXISTS"
        " (SELECT 1 FROM deliveries d WHERE d.event_seq=e.seq)"
    ).fetchone()["c"]
    if undelivered:
        actions.append({"action": "important-sin-entregar",
                        "events": undelivered})
    usage_n = db.execute("SELECT COUNT(*) c FROM usage").fetchone()["c"]
    n_events = db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    if not usage_n and n_events:
        actions.append({"action": "coste-sin-registrar",
                        "detail": "usage vacio: el coste real es desconocido"
                                  " (null), registra con cost"})
    n_tasks = db.execute("SELECT COUNT(*) c FROM tasks").fetchone()["c"]
    n_del = db.execute("SELECT COUNT(*) c FROM deliveries").fetchone()["c"]
    if n_tasks and n_del >= 20 and n_del / n_tasks > 10:
        actions.append({"action": "impuesto-coordinacion",
                        "deliveries": n_del, "tasks": n_tasks,
                        "deliveries_per_task": round(n_del / n_tasks, 2)})
    actions.extend(stuck_actions(db))
    out({"actions": actions})


def cmd_cost(db, a):
    """Coste con auto-registro: agente = dueno si no se dice, fase = modo
    vigente si no se dice. Sin filas usage el coste es desconocido."""
    run = require_run(db)
    if a.input_tokens < 0 or a.output_tokens < 0 or a.usd < 0:
        raise SystemExit("coste negativo no permitido")
    provider = _norm_word(a.provider) or "claude"
    task_id = None if a.task in ("-", "none") else a.task
    if a.agent:
        require_agent(db, a.agent)
    phase = a.phase or run["mode"]
    with write_txn(db):
        owner = None
        if task_id:
            task = require_task(db, task_id)
            owner = task["owner"]
            db.execute(
                "UPDATE tasks SET input_tokens=input_tokens+?,"
                " output_tokens=output_tokens+?, cost_usd=cost_usd+?"
                " WHERE id=?",
                (a.input_tokens, a.output_tokens, a.usd, task_id))
            t = db.execute("SELECT input_tokens,output_tokens,cost_usd"
                           " FROM tasks WHERE id=?", (task_id,)).fetchone()
            totals = (t["input_tokens"], t["output_tokens"], t["cost_usd"])
        else:
            totals = (a.input_tokens, a.output_tokens, a.usd)
        agent = a.agent or owner
        db.execute(
            "INSERT INTO usage(task_id,agent,provider,model,phase,"
            "input_tokens,output_tokens,cost_usd,ts) VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, agent, provider, a.model or None, phase or None,
             a.input_tokens, a.output_tokens, a.usd, now()))
    out({"ok": True, "task": task_id, "provider": provider, "agent": agent,
         "model": a.model or None, "phase": phase or None,
         "gen_ai.usage.input_tokens": totals[0],
         "gen_ai.usage.output_tokens": totals[1],
         "gen_ai.usage.total_tokens": totals[0] + totals[1],
         "cost_usd": round(totals[2], 6)})


def cmd_report(db, a):
    st = board_state(db)
    run = st["run"] or {}
    ack = db.execute(
        "SELECT COUNT(*) total, SUM(ack_at IS NOT NULL) acked FROM deliveries"
    ).fetchone()
    lat = db.execute(
        "SELECT AVG((julianday(d.ack_at)-julianday(d.created_at))*86400) s"
        " FROM deliveries d JOIN agents ag ON ag.name=d.recipient"
        " WHERE d.ack_at IS NOT NULL AND ag.status<>'planned'"
        " AND d.ack_impact<>'superado'").fetchone()["s"]
    dur = db.execute(
        "SELECT (julianday(MAX(ts))-julianday(MIN(ts)))*86400 s FROM events"
    ).fetchone()["s"]
    # important_findings real: discovery/finding important+ o finding
    # confirmado alta/critica, sin duplicar seq.
    important_seqs = {r[0] for r in db.execute(
        "SELECT seq FROM events WHERE type IN ('discovery','finding')"
        " AND severity IN ('important','critical')")}
    fv = findings_view(db)
    for d in fv["confirmed"]:
        if d["meta"].get("final_severity") in ("alta", "critica"):
            important_seqs.add(d["seq"])
    wall = None
    if run.get("created_at"):
        end = run.get("finished_at") or db.execute(
            "SELECT MAX(ts) m FROM events").fetchone()["m"]
        if end:
            wall = round((datetime.fromisoformat(end)
                          - datetime.fromisoformat(run["created_at"]))
                         .total_seconds(), 1)
    agent_time = 0.0
    for t in st["tasks"]:
        if t["started_at"]:
            end = t["finished_at"] or now()
            agent_time += max(0.0, (datetime.fromisoformat(end)
                                    - datetime.fromisoformat(t["started_at"]))
                              .total_seconds())
    usage_rows = db.execute("SELECT COUNT(*) c FROM usage").fetchone()["c"]
    cost_known = usage_rows > 0
    by_provider, by_phase, by_agent = {}, {}, {}
    for key, dest in (("provider", by_provider), ("phase", by_phase),
                      ("agent", by_agent)):
        for r in db.execute(
                f"SELECT {key} k, SUM(input_tokens) i, SUM(output_tokens) o,"
                f" SUM(cost_usd) c FROM usage GROUP BY {key}"):
            dest[r["k"] or "sin-registrar"] = {
                "input_tokens": r["i"] or 0, "output_tokens": r["o"] or 0,
                "total_tokens": (r["i"] or 0) + (r["o"] or 0),
                "cost_usd": round(r["c"] or 0, 6)}
    task_in = sum(t["input_tokens"] or 0 for t in st["tasks"])
    task_out = sum(t["output_tokens"] or 0 for t in st["tasks"])
    task_usd = sum(t["cost_usd"] or 0 for t in st["tasks"])
    loose = db.execute(
        "SELECT SUM(input_tokens) i, SUM(output_tokens) o, SUM(cost_usd) c"
        " FROM usage WHERE task_id IS NULL").fetchone()
    total_in = task_in + (loose["i"] or 0)
    total_out = task_out + (loose["o"] or 0)
    total_usd = task_usd + (loose["c"] or 0)
    done_n = sum(1 for t in st["tasks"] if t["status"] == "done")
    decided = len(fv["confirmed"]) + len(fv["rejected"])
    total_findings = sum(len(fv[k]) for k in fv)
    rv = research_view(db)
    claims_ok = sum(1 for c in rv["claims"]
                    if c["independent_sources"] >= 2)
    n_events = db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    info_n = db.execute("SELECT COUNT(*) c FROM events WHERE severity='info'"
                        ).fetchone()["c"]
    del_by_sev = {r["severity"]: {"total": r["total"], "acked": r["acked"] or 0}
                  for r in db.execute(
                      "SELECT e.severity, COUNT(*) total,"
                      " SUM(d.ack_at IS NOT NULL) acked FROM deliveries d"
                      " JOIN events e ON e.seq=d.event_seq"
                      " GROUP BY e.severity")}
    undelivered_important = db.execute(
        "SELECT COUNT(*) c FROM events e WHERE"
        " e.severity IN ('important','critical')"
        " AND e.status<>'rejected' AND NOT EXISTS"
        " (SELECT 1 FROM deliveries d WHERE d.event_seq=e.seq)"
    ).fetchone()["c"]
    fanout = db.execute(
        "SELECT COALESCE(MAX(c),0) mx, COALESCE(AVG(c),0) av FROM"
        " (SELECT COUNT(*) c FROM deliveries GROUP BY event_seq)").fetchone()
    criteria = success_criteria(db, current_run(db)) if run else {}
    fr = db.execute(
        "SELECT seq,author,summary,detail,evidence,meta,ts FROM events"
        " WHERE type='final-report' ORDER BY seq DESC LIMIT 1").fetchone()
    final_report = None
    if fr:
        fm = meta_of(fr)
        final_report = {"seq": fr["seq"], "author": fr["author"],
                        "resultado": fm.get("resultado") or fr["detail"],
                        "evidencia": fm.get("evidencia") or fr["evidence"],
                        "pendiente": fm.get("pendiente"), "ts": fr["ts"]}
    cv = campaign_view(db)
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
            "confirmed": len(fv["confirmed"]),
            "rejected": len(fv["rejected"]),
            "uncertain": len(fv["uncertain"]),
            "pending": len(fv["pending"]),
            "total": total_findings,
            "decided": decided,
            "precision": (round(len(fv["confirmed"]) / total_findings, 3)
                          if total_findings else None),
            "precision_decided": (round(len(fv["confirmed"]) / decided, 3)
                                  if decided else None),
            "verdict_coverage": (round(decided / total_findings, 3)
                                 if total_findings else None)},
        "audit_pipeline": {k: v for k, v in audit_view(db).items()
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
        "security": {k: security_view(db)[k] for k in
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
        "important_findings": len(important_seqs),
        "unacked_important": len(st["unacked"]),
        "task_durations": {
            t["id"]: (round((datetime.fromisoformat(t["finished_at"])
                             - datetime.fromisoformat(t["started_at"]))
                            .total_seconds(), 1)
                      if t["started_at"] and t["finished_at"] else None)
            for t in st["tasks"]},
        "task_costs": {
            t["id"]: {
                "gen_ai.usage.input_tokens": t["input_tokens"] or 0,
                "gen_ai.usage.output_tokens": t["output_tokens"] or 0,
                "gen_ai.usage.total_tokens": (t["input_tokens"] or 0)
                                             + (t["output_tokens"] or 0),
                "cost_usd": round(t["cost_usd"] or 0, 6),
            } for t in st["tasks"]},
        "cost_totals": ({
            "gen_ai.usage.input_tokens": total_in,
            "gen_ai.usage.output_tokens": total_out,
            "gen_ai.usage.total_tokens": total_in + total_out,
            "cost_usd": round(total_usd, 6),
        } if cost_known else None),
        "agents": {
            r["name"]: {
                "events": db.execute(
                    "SELECT COUNT(*) c FROM events WHERE author=?",
                    (r["name"],)).fetchone()["c"],
                "acks": db.execute(
                    "SELECT COUNT(*) c FROM deliveries WHERE recipient=?"
                    " AND ack_at IS NOT NULL", (r["name"],)).fetchone()["c"],
                "deliveries": db.execute(
                    "SELECT COUNT(*) c FROM deliveries WHERE recipient=?",
                    (r["name"],)).fetchone()["c"],
            } for r in st["agents"]},
    })


def _integrity(db):
    rows = [r[0] for r in db.execute("PRAGMA integrity_check")]
    fk = [dict(r) for r in db.execute("PRAGMA foreign_key_check")]
    counts = {}
    for t in sorted(_tables(db) & SCHEMA_TABLES):
        counts[t] = db.execute(f"SELECT COUNT(*) c FROM {t}").fetchone()["c"]
    return {"ok": rows == ["ok"] and not fk,
            "integrity_check": rows, "foreign_key_violations": fk,
            "user_version": db.execute("PRAGMA user_version").fetchone()[0],
            "schema_version": SCHEMA_VERSION, "counts": counts}


def cmd_integrity(db, a):
    result = _integrity(db)
    out(result)
    if not result["ok"]:
        raise SystemExit(1)


def cmd_backup(db, a):
    dest = os.path.expanduser(a.path)
    if os.path.exists(dest) and not a.force:
        raise SystemExit(f"backup ya existe: {dest} (usa --force)")
    result = _integrity(db)
    if not result["ok"]:
        raise SystemExit(f"no se respalda una pizarra corrupta: {result}")
    parent = os.path.dirname(os.path.abspath(dest))
    os.makedirs(parent, exist_ok=True)
    tmp = dest + ".tmp-" + secrets.token_hex(4)
    try:
        db.execute("VACUUM INTO ?", (tmp,))
        with open(tmp, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    out({"ok": True, "backup": dest, "sha256": digest,
         "bytes": os.path.getsize(dest), "counts": result["counts"]})


def cmd_restore(db, a):
    """Restore validado: la fuente pasa integrity_check y version antes
    de tocar la actual; reemplazo atomico sin sidecars rancios."""
    if not a.yes:
        raise SystemExit("restore reemplaza la pizarra actual: exige --yes")
    src = os.path.expanduser(a.path)
    target = db.db_path
    if not target or target == ":memory:":
        raise SystemExit("restore necesita una pizarra en archivo")
    if not os.path.exists(src):
        raise SystemExit(f"backup no existe: {src}")
    if os.path.abspath(src) == os.path.abspath(target):
        raise SystemExit("restore: origen y destino son el mismo archivo")
    try:
        sdb = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        sdb.row_factory = sqlite3.Row
        try:
            check = [r[0] for r in sdb.execute("PRAGMA integrity_check")]
            version = sdb.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in sdb.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if check != ["ok"]:
                raise SystemExit(f"backup corrupto (integrity_check): {check}")
            if version > SCHEMA_VERSION:
                raise SystemExit(
                    f"backup de version futura (user_version={version})")
            if not {"run", "agents", "tasks", "events"} <= tables:
                raise SystemExit("backup no es una pizarra (faltan tablas)")
            tmp = target + ".restore-" + secrets.token_hex(4)
            tdb = sqlite3.connect(tmp)
            try:
                sdb.backup(tdb)
            finally:
                tdb.close()
        finally:
            sdb.close()
    except sqlite3.DatabaseError as e:
        raise SystemExit(f"backup ilegible: {src}: {e}")
    db.close()
    for suffix in ("-wal", "-shm"):
        with contextlib.suppress(OSError):
            os.unlink(target + suffix)
    os.replace(tmp, target)
    _write_marker(target)
    ndb = connect(target)  # migra/valida lo restaurado
    try:
        result = _integrity(ndb)
    finally:
        ndb.close()
    out({"ok": True, "restored_from": src, "db": target,
         "integrity": result})


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init"); s.add_argument("--objective", required=True)
    s.add_argument("--repo", default=""); s.add_argument("--acceptance", default="")
    s.add_argument("--memory", default="")
    s.add_argument("--mode", default=""); s.add_argument("--level", default="")
    s.add_argument("--force-new", action="store_true")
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
    s.set_defaults(fn=cmd_close)

    s = sub.add_parser("agent"); s.add_argument("name")
    s.add_argument("--role", required=True)
    s.add_argument("--topics", default=""); s.add_argument("--files", default="")
    s.add_argument("--status", default="active")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("agent-status"); s.add_argument("name")
    s.add_argument("status"); s.set_defaults(fn=cmd_agent_status)

    s = sub.add_parser("heartbeat"); s.add_argument("name")
    s.add_argument("--token", default=None)
    s.add_argument("--task", default=None)
    s.set_defaults(fn=cmd_heartbeat)

    s = sub.add_parser("task"); s.add_argument("id")
    s.add_argument("--title", required=True)
    s.add_argument("--detail", default=""); s.add_argument("--depends", default="")
    s.add_argument("--files", default=""); s.add_argument("--namespace", default=None)
    s.add_argument("--parent", default=None); s.add_argument("--meta", default="")
    s.set_defaults(fn=cmd_task)

    s = sub.add_parser("claim"); s.add_argument("task"); s.add_argument("agent")
    s.set_defaults(fn=cmd_claim)

    s = sub.add_parser("task-status"); s.add_argument("task"); s.add_argument("status")
    s.add_argument("--evidence", default=""); s.add_argument("--result", default="")
    s.add_argument("--by", default=None)
    s.add_argument("--lease-token", default=None)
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
    s.set_defaults(fn=cmd_publish)

    s = sub.add_parser("reject"); s.add_argument("seq", type=int)
    s.add_argument("--by", required=True); s.add_argument("--reason", default="")
    s.add_argument("--evidence", default="")
    s.set_defaults(fn=cmd_reject)

    s = sub.add_parser("verdict"); s.add_argument("seq", type=int)
    s.add_argument("--by", required=True)
    s.add_argument("--status", required=True, choices=sorted(VERDICT_STATUSES))
    s.add_argument("--final-severity", required=True,
                   choices=sorted(FINAL_SEVERITIES))
    s.add_argument("--reason", required=True)
    s.add_argument("--evidence", default="")
    s.set_defaults(fn=cmd_verdict)

    s = sub.add_parser("answer"); s.add_argument("seq", type=int)
    s.add_argument("author"); s.add_argument("text")
    s.set_defaults(fn=cmd_answer)

    s = sub.add_parser("reclaim"); s.add_argument("--by", default=None)
    s.set_defaults(fn=cmd_reclaim)

    s = sub.add_parser("next-actions"); s.set_defaults(fn=cmd_next_actions)

    s = sub.add_parser("inbox"); s.add_argument("agent")
    s.add_argument("--digest", action="store_true"); s.set_defaults(fn=cmd_inbox)

    s = sub.add_parser("ack"); s.add_argument("agent")
    s.add_argument("seq", type=int); s.add_argument("impact")
    s.set_defaults(fn=cmd_ack)

    s = sub.add_parser("ack-all"); s.add_argument("agent")
    s.add_argument("impact")
    s.add_argument("--include-important", action="store_true")
    s.set_defaults(fn=cmd_ack_all)

    s = sub.add_parser("reserve"); s.add_argument("agent")
    s.add_argument("--files", required=True)
    s.add_argument("--task", default=None)
    s.add_argument("--ttl-min", type=float, default=None)
    s.set_defaults(fn=cmd_reserve)

    s = sub.add_parser("release"); s.add_argument("agent")
    s.add_argument("--task", default=None); s.set_defaults(fn=cmd_release)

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
    s.add_argument("--namespace", default=None); s.set_defaults(fn=cmd_context)

    s = sub.add_parser("watch"); s.add_argument("--since", type=int, default=0)
    s.add_argument("--seconds", type=float, default=0)
    s.add_argument("--important-only", action="store_true")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("remember"); s.add_argument("text")
    s.add_argument("--path", default=""); s.set_defaults(fn=cmd_remember)

    s = sub.add_parser("wait"); s.add_argument("agent")
    s.add_argument("--seconds", type=float, default=60)
    s.add_argument("--since", type=int, default=0)
    s.add_argument("--include-info", action="store_true")
    s.set_defaults(fn=cmd_wait)

    s = sub.add_parser("cost"); s.add_argument("task")
    s.add_argument("--input-tokens", type=int, default=0)
    s.add_argument("--output-tokens", type=int, default=0)
    s.add_argument("--usd", type=float, default=0.0)
    s.add_argument("--provider", default="")
    s.add_argument("--agent", default="")
    s.add_argument("--model", default="")
    s.add_argument("--phase", default="")
    s.set_defaults(fn=cmd_cost)

    s = sub.add_parser("report"); s.set_defaults(fn=cmd_report)

    s = sub.add_parser("backup"); s.add_argument("path")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_backup)

    s = sub.add_parser("restore"); s.add_argument("path")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_restore)

    s = sub.add_parser("integrity"); s.set_defaults(fn=cmd_integrity)

    s = sub.add_parser("batch"); s.set_defaults(fn=cmd_batch)

    s = sub.add_parser("serve"); s.add_argument("--socket", required=True)
    s.set_defaults(fn=cmd_serve)
    return p


def run_argv(argv, default_db=None):
    """Ejecuta un comando capturando salida; devuelve (texto, codigo).
    SQLITE_BUSY se reintenta con backoff (el comando no llego a aplicar:
    las escrituras van en transaccion) en vez de perder el evento."""
    if default_db and "--db" not in argv:
        argv = ["--db", default_db] + list(argv)
    delay = 0.05
    for attempt in range(4):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), \
                    contextlib.redirect_stderr(buf):
                a = build_parser().parse_args(argv)
                db = connect(a.db, allow_create=(a.cmd == "init"))
                try:
                    a.fn(db, a)
                finally:
                    with contextlib.suppress(Exception):
                        db.close()
            return buf.getvalue(), 0
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
            if e.code and not isinstance(e.code, int):
                buf.write(str(e.code) + "\n")
            return buf.getvalue(), code or 1
        except sqlite3.OperationalError as e:
            if _is_busy(e) and attempt < 3:
                time.sleep(delay + random.uniform(0, delay))
                delay = min(delay * 2, 2.0)
                continue
            buf.write(f"error sqlite: {e}\n")
            return buf.getvalue(), 1
        except sqlite3.DatabaseError as e:
            buf.write(f"error sqlite: {e}\n")
            return buf.getvalue(), 1


def cmd_batch(db, a):
    path = db.execute("PRAGMA database_list").fetchone()["file"]
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            argv = req["argv"] if isinstance(req, dict) else req
            text, code = run_argv(argv, default_db=path)
            print(json.dumps({"ok": code == 0, "code": code,
                              "output": text}, ensure_ascii=False), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "code": 1, "output": str(e)},
                             ensure_ascii=False), flush=True)


def cmd_serve(db, a):
    import socketserver
    path = db.execute("PRAGMA database_list").fetchone()["file"]
    if os.path.exists(a.socket):
        os.unlink(a.socket)
    blocked = {"serve", "batch", "watch", "wait", "remember",
               "backup", "restore"}

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            for line in self.rfile:
                line = line.strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                    argv = req["argv"] if isinstance(req, dict) else req
                    argv = [str(x) for x in argv]
                    if "--db" in argv or "--socket" in argv:
                        raise ValueError(
                            "daemon: --db/--socket no aceptados; la db es la servida")
                    if argv and argv[0] in blocked:
                        raise ValueError(
                            f"daemon: comando no permitido via socket: {argv[0]}")
                    text, code = run_argv(argv, default_db=path)
                    resp = {"ok": code == 0, "code": code, "output": text}
                except Exception as e:
                    resp = {"ok": False, "code": 1, "output": str(e)}
                self.wfile.write((json.dumps(resp, ensure_ascii=False)
                                  + "\n").encode())

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    with Server(a.socket, Handler) as srv:
        os.chmod(a.socket, 0o600)
        print(json.dumps({"ok": True, "socket": a.socket, "db": path}),
              flush=True)
        srv.serve_forever()


def socket_client(sock_path, argv):
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sk:
        sk.connect(sock_path)
        sk.sendall((json.dumps({"argv": argv}) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = sk.recv(65536)
            if not chunk:
                break
            data += chunk
    resp = json.loads(data.decode())
    sys.stdout.write(resp["output"])
    return resp["code"]


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["--socket"]:
        code = socket_client(argv[1], argv[2:])
        raise SystemExit(code)
    text, code = run_argv(argv)
    sys.stdout.write(text)
    raise SystemExit(code)


if __name__ == "__main__":
    main()

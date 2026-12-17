#!/usr/bin/env python3
"""Pizarra compartida para un equipo de agentes de programacion.

Memoria comun persistente (SQLite, WAL) con sincronizacion instantanea por
eventos: en cuanto un agente publica un descubrimiento, el evento queda en la
pizarra y se crean entregas para los agentes suscritos a esos temas/archivos.
El coordinador empuja las entregas importantes/criticas al agente afectado en
su siguiente paso (o lo interrumpe si es critico); nadie espera a una ronda.

Solo biblioteca estandar. Uso: board.py --db <ruta> <comando> ...
Todos los comandos imprimen JSON (excepto snapshot/context en markdown).
"""
import argparse
import contextlib
import fnmatch
import io
import json
import re
import unicodedata
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS run(
  id INTEGER PRIMARY KEY CHECK(id=1),
  objective TEXT NOT NULL, repo TEXT, acceptance TEXT,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agents(
  name TEXT PRIMARY KEY, role TEXT NOT NULL,
  topics TEXT NOT NULL DEFAULT '[]', files TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active', heartbeat_at TEXT,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, detail TEXT DEFAULT '',
  owner TEXT, status TEXT NOT NULL DEFAULT 'pending',
  depends_on TEXT NOT NULL DEFAULT '[]',
  files TEXT NOT NULL DEFAULT '[]',
  evidence TEXT DEFAULT '', result TEXT DEFAULT '',
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, author TEXT NOT NULL, type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  confidence TEXT NOT NULL DEFAULT 'suspected',
  summary TEXT NOT NULL, detail TEXT DEFAULT '', evidence TEXT DEFAULT '',
  topics TEXT NOT NULL DEFAULT '[]', files TEXT NOT NULL DEFAULT '[]',
  task_id TEXT);
CREATE TABLE IF NOT EXISTS deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_seq INTEGER NOT NULL REFERENCES events(seq),
  recipient TEXT NOT NULL, created_at TEXT NOT NULL,
  ack_at TEXT, ack_impact TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS reservations(
  pattern TEXT NOT NULL, owner TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(pattern, owner));
CREATE INDEX IF NOT EXISTS idx_deliveries_recipient ON deliveries(recipient, ack_at);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
CREATE TABLE IF NOT EXISTS agent_topics(
  agent TEXT NOT NULL, topic TEXT NOT NULL, PRIMARY KEY(agent, topic));
CREATE TABLE IF NOT EXISTS agent_files(
  agent TEXT NOT NULL, pattern TEXT NOT NULL, PRIMARY KEY(agent, pattern));
CREATE INDEX IF NOT EXISTS idx_agent_topics_topic ON agent_topics(topic);
CREATE INDEX IF NOT EXISTS idx_agent_files_agent ON agent_files(agent);
CREATE TABLE IF NOT EXISTS agent_seen(
  agent TEXT NOT NULL, namespace TEXT NOT NULL DEFAULT '',
  last_seen_seq INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(agent, namespace));
"""

LEASE_MINUTES = 15

EVENT_TYPES = {"discovery", "blocker", "question", "decision",
               "interface-change", "test-result", "delivery", "note"}
SEVERITIES = {"info", "important", "critical"}
CONFIDENCES = {"suspected", "verified"}
TASK_STATUSES = {"pending", "running", "blocked", "review", "done", "failed"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def lease_until():
    return (datetime.now(timezone.utc)
            + timedelta(minutes=LEASE_MINUTES)).isoformat(timespec="milliseconds")


@contextlib.contextmanager
def write_txn(db):
    """Escritura con BEGIN IMMEDIATE: evita SQLITE_BUSY de transacciones
    diferidas que leen y luego intentan escribir."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except Exception:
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
    ("tasks", "namespace", "TEXT"),
    ("tasks", "lease_expires_at", "TEXT"),
    ("agents", "last_seen_seq", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "input_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "output_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "cost_usd", "REAL NOT NULL DEFAULT 0"),
]
SCHEMA_TABLES = {"run", "agents", "tasks", "events", "deliveries",
                 "reservations", "agent_topics", "agent_files", "agent_seen"}


def _migration_needed(db):
    """Solo lectura: True si faltan tablas/columnas (pizarra vieja o nueva)."""
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if not SCHEMA_TABLES <= tables:
        return True
    for table, col, _ddl in MIGRATION_COLUMNS:
        cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
        if col not in cols:
            return True
    return False


def _migrate(db):
    """Migracion/backfill; llamar solo dentro de BEGIN IMMEDIATE."""
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    fresh_subs = not {"agent_topics", "agent_files"} <= tables
    for stmt in SCHEMA.split(";"):
        if stmt.strip():
            db.execute(stmt)
    status_added = False
    for table, col, ddl in MIGRATION_COLUMNS:
        cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
        if col not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            status_added = status_added or (table, col) == ("events", "status")
    if status_added:
        db.execute("UPDATE events SET status='verified'"
                   " WHERE confidence='verified' AND status='proposed'")
    if fresh_subs:
        # Backfill unico de suscripciones normalizadas desde el JSON historico.
        for ag in db.execute("SELECT name,topics,files FROM agents"):
            for t in jlist(ag["topics"]):
                db.execute("INSERT OR IGNORE INTO agent_topics VALUES(?,?)",
                           (ag["name"], t))
            for f in jlist(ag["files"]):
                db.execute("INSERT OR IGNORE INTO agent_files VALUES(?,?)",
                           (ag["name"], f))


def connect(path):
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=30000")
    db.execute("PRAGMA foreign_keys=ON")
    # Sin escrituras en el camino normal (lecturas incluidas): migrar solo
    # si falta algo, y entonces dentro de BEGIN IMMEDIATE re-comprobando,
    # para que dos procesos abriendo una pizarra vieja no choquen en ALTER.
    if _migration_needed(db):
        with write_txn(db):
            if _migration_needed(db):
                _migrate(db)
    return db


def out(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def jlist(s):
    return json.loads(s or "[]")


def csv(s):
    return [x.strip() for x in (s or "").split(",") if x.strip()]


def match_any(patterns, values):
    """True si algun patron coincide con algun valor (glob o igualdad)."""
    for p in patterns:
        for v in values:
            if p == v or fnmatch.fnmatch(v, p) or fnmatch.fnmatch(p, v):
                return True
    return False


def relevant(agent, topics, files, recipients):
    if recipients:
        return agent["name"] in recipients
    if match_any(jlist(agent["topics"]), topics):
        return True
    if match_any(jlist(agent["files"]), files):
        return True
    return False


def publish(db, author, type_, summary, severity="info", confidence="suspected",
            detail="", evidence="", topics=None, files=None, task_id=None,
            recipients=None, supersedes=None, namespace=None,
            expect_version=None, reply_to=None):
    topics, files, recipients = topics or [], files or [], recipients or []
    if type_ not in EVENT_TYPES:
        raise SystemExit(f"tipo invalido: {type_} (validos: {sorted(EVENT_TYPES)})")
    if severity not in SEVERITIES:
        raise SystemExit(f"severidad invalida: {severity}")
    if confidence not in CONFIDENCES:
        raise SystemExit(f"confianza invalida: {confidence}")
    with write_txn(db):
        if expect_version is not None:
            version = db.execute(
                "SELECT COALESCE(MAX(seq),0) v FROM events").fetchone()["v"]
            if version != expect_version:
                raise SystemExit(
                    f"compare-and-set: version actual {version} != "
                    f"esperada {expect_version}; no se publica")
        status = "verified" if confidence == "verified" else "proposed"
        cur = db.execute(
            "INSERT INTO events(ts,author,type,severity,confidence,summary,"
            "detail,evidence,topics,files,task_id,supersedes,status,reply_to,"
            "namespace) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), author, type_, severity, confidence, summary, detail,
             evidence, json.dumps(topics), json.dumps(files), task_id,
             supersedes, status, reply_to, namespace))
        seq = cur.lastrowid
        if supersedes:
            db.execute("UPDATE deliveries SET ack_at=?,ack_impact='superado' "
                       "WHERE event_seq=? AND ack_at IS NULL",
                       (now(), supersedes))
        delivered = []
        # Candidatos por SQL (temas normalizados / destinatarios); el glob
        # de archivos se comprueba en memoria solo sobre candidatos.
        cand = {}
        if recipients:
            q = ("SELECT * FROM agents WHERE status='active' AND name IN (%s)"
                 % ",".join("?" * len(recipients)))
            for agent in db.execute(q, recipients):
                cand[agent["name"]] = agent
        else:
            if topics:
                q = ("SELECT a.* FROM agents a JOIN agent_topics t"
                     " ON t.agent=a.name WHERE a.status='active'"
                     " AND t.topic IN (%s)" % ",".join("?" * len(topics)))
                for agent in db.execute(q, topics):
                    cand[agent["name"]] = agent
                # Suscripciones con glob (p. ej. issue*): candidatas por
                # patron y comprobacion en memoria, como hacia relevant().
                for agent in db.execute(
                        "SELECT DISTINCT a.* FROM agents a"
                        " JOIN agent_topics t ON t.agent=a.name"
                        " WHERE a.status='active' AND (t.topic LIKE '%*%'"
                        " OR t.topic LIKE '%?%' OR t.topic LIKE '%[%'"
                        " ESCAPE '\\')"):
                    pats = [r["topic"] for r in db.execute(
                        "SELECT topic FROM agent_topics WHERE agent=?",
                        (agent["name"],))]
                    if match_any(pats, topics):
                        cand[agent["name"]] = agent
            if files:
                for agent in db.execute(
                        "SELECT DISTINCT a.* FROM agents a"
                        " JOIN agent_files f ON f.agent=a.name"
                        " WHERE a.status='active'"):
                    pats = [r["pattern"] for r in db.execute(
                        "SELECT pattern FROM agent_files WHERE agent=?",
                        (agent["name"],))]
                    if match_any(pats, files):
                        cand[agent["name"]] = agent
        for name in sorted(cand):
            if name == author:
                continue
            db.execute(
                "INSERT INTO deliveries(event_seq,recipient,created_at) "
                "VALUES(?,?,?)", (seq, name, now()))
            delivered.append(name)
    return {"seq": seq, "delivered_to": delivered, "severity": severity,
            "status": status}


def cmd_init(db, a):
    db.execute("INSERT OR REPLACE INTO run(id,objective,repo,acceptance,created_at,"
               "memory_path) VALUES(1,?,?,?,?,?)",
               (a.objective, a.repo, a.acceptance, now(), a.memory or None))
    out({"ok": True, "objective": a.objective, "memory": a.memory or None})


def cmd_remember(db, a):
    """Memoria entre trabajos: leccion durable del proyecto, fuera de la pizarra."""
    import os
    run = db.execute("SELECT memory_path FROM run WHERE id=1").fetchone()
    path = a.path or (run["memory_path"] if run else None)
    if not path:
        raise SystemExit("sin ruta de memoria: init --memory o remember --path")
    path = os.path.expanduser(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"- [{now()[:10]}] {a.text}\n")
    out({"ok": True, "memory": path})


def cmd_wait(db, a):
    """Espera bloqueante de avisos importantes/criticos para un agente.

    Pensado para lanzarlo en segundo plano: su finalizacion despierta al
    agente con el aviso, sin esperar a que revise el buzon por rutina."""
    deadline = time.time() + a.seconds
    while True:
        rows = unacked(db, a.agent)
        rows = [r for r in rows if r["event_seq"] > a.since]
        if rows:
            out({"avisos": rows})
            return
        if time.time() >= deadline:
            out({"timeout": True, "avisos": []})
            return
        time.sleep(0.2)


def cmd_agent(db, a):
    if a.status not in {"planned", "active"}:
        raise SystemExit("estado de agente invalido: planned | active")
    with write_txn(db):
        db.execute(
            "INSERT INTO agents(name,role,topics,files,status,heartbeat_at,"
            "created_at) VALUES(?,?,?,?,?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET role=excluded.role,"
            " topics=excluded.topics, files=excluded.files,"
            " status=excluded.status, heartbeat_at=excluded.heartbeat_at",
            (a.name, a.role, json.dumps(csv(a.topics)),
             json.dumps(csv(a.files)), a.status, now(), now()))
        db.execute("DELETE FROM agent_topics WHERE agent=?", (a.name,))
        db.execute("DELETE FROM agent_files WHERE agent=?", (a.name,))
        for t in csv(a.topics):
            db.execute("INSERT OR IGNORE INTO agent_topics VALUES(?,?)", (a.name, t))
        for f in csv(a.files):
            db.execute("INSERT OR IGNORE INTO agent_files VALUES(?,?)", (a.name, f))
    out({"ok": True, "agent": a.name, "status": a.status})


def cmd_agent_status(db, a):
    if a.status not in {"planned", "active", "done"}:
        raise SystemExit("estado de agente invalido: planned | active | done")
    cur = db.execute("UPDATE agents SET status=?,heartbeat_at=? WHERE name=?",
                     (a.status, now(), a.name))
    out({"ok": cur.rowcount > 0, "agent": a.name, "status": a.status})


def cmd_heartbeat(db, a):
    db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?", (now(), a.name))
    cur = db.execute(
        "UPDATE tasks SET lease_expires_at=? WHERE owner=? AND status='running'",
        (lease_until(), a.name))
    out({"ok": True, "leases_renewed": cur.rowcount})


def cmd_task(db, a):
    db.execute(
        "INSERT INTO tasks(id,title,detail,depends_on,files,created_at,namespace)"
        " VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
        " title=excluded.title, detail=excluded.detail,"
        " depends_on=excluded.depends_on, files=excluded.files,"
        " namespace=excluded.namespace",
        (a.id, a.title, a.detail, json.dumps(csv(a.depends)),
         json.dumps(csv(a.files)), now(), a.namespace))
    out({"ok": True, "task": a.id})


def deps_done(db, task):
    pending = []
    for dep in jlist(task["depends_on"]):
        row = db.execute("SELECT status FROM tasks WHERE id=?", (dep,)).fetchone()
        if not row or row["status"] not in ("done", "review"):
            pending.append(dep)
    return pending


def cmd_claim(db, a):
    db.execute("BEGIN IMMEDIATE")
    try:
        task = db.execute("SELECT * FROM tasks WHERE id=?", (a.task,)).fetchone()
        if not task:
            raise SystemExit(f"tarea no existe: {a.task}")
        if task["owner"] and task["owner"] != a.agent and task["status"] == "running":
            lease = task["lease_expires_at"]
            if not lease or lease > now():
                raise SystemExit(f"tarea ya reclamada por {task['owner']}")
            # Lease caducado: el dueno murio o abandono; se reclama.
        pending = deps_done(db, task)
        if pending:
            raise SystemExit(f"dependencias sin terminar: {pending}")
        db.execute("UPDATE tasks SET owner=?,status='running',started_at=?,"
                   "lease_expires_at=? WHERE id=?",
                   (a.agent, now(), lease_until(), a.task))
        db.execute("UPDATE agents SET status='active',heartbeat_at=? WHERE name=?",
                   (now(), a.agent))
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    out({"ok": True, "task": a.task, "owner": a.agent})


def unacked(db, agent, severities=("important", "critical")):
    q = ("SELECT d.id, d.event_seq, e.severity, e.summary, e.author, e.type "
         "FROM deliveries d JOIN events e ON e.seq=d.event_seq "
         "WHERE d.recipient=? AND d.ack_at IS NULL AND e.severity IN (%s) "
         "ORDER BY d.id" % ",".join("?" * len(severities)))
    return [dict(r) for r in db.execute(q, (agent, *severities))]


def cmd_task_status(db, a):
    if a.status not in TASK_STATUSES:
        raise SystemExit(f"estado invalido: {a.status}")
    task = db.execute("SELECT * FROM tasks WHERE id=?", (a.task,)).fetchone()
    if not task:
        raise SystemExit(f"tarea no existe: {a.task}")
    if a.status == "done":
        evidence = a.evidence or task["evidence"]
        if not evidence:
            raise SystemExit("no se puede cerrar sin evidencia (tests/comprobacion)")
        owner = task["owner"]
        if owner:
            pending = unacked(db, owner)
            if pending:
                raise SystemExit(
                    "avisos importantes/criticos sin confirmar por %s: %s"
                    % (owner, [p["event_seq"] for p in pending]))
        db.execute("UPDATE tasks SET status='done',evidence=?,result=?,finished_at=?"
                   " WHERE id=?", (evidence, a.result, now(), a.task))
        if owner:
            running = db.execute(
                "SELECT COUNT(*) c FROM tasks WHERE owner=? AND status='running'",
                (owner,)).fetchone()["c"]
            if not running:
                # Agente sin trabajo: deja de recibir entregas (ruido en
                # pruebas con muchos agentes que ya terminaron).
                db.execute("UPDATE agents SET status='done' WHERE name=?", (owner,))
    else:
        db.execute("UPDATE tasks SET status=?,evidence=CASE WHEN ?<>'' THEN ? "
                   "ELSE evidence END,result=CASE WHEN ?<>'' THEN ? ELSE result END"
                   " WHERE id=?",
                   (a.status, a.evidence, a.evidence, a.result, a.result, a.task))
    out({"ok": True, "task": a.task, "status": a.status})


def cmd_publish(db, a):
    out(publish(db, a.author, a.type, a.summary, a.severity, a.confidence,
                a.detail, a.evidence, csv(a.topics), csv(a.files), a.task,
                csv(a.to), a.supersedes, namespace=a.namespace,
                expect_version=a.expect_version))


def cmd_reject(db, a):
    with write_txn(db):
        cur = db.execute(
            "UPDATE events SET status='rejected',rejected_by=?,reject_reason=?"
            " WHERE seq=?", (a.by, a.reason, a.seq))
        if not cur.rowcount:
            raise SystemExit(f"evento no existe: {a.seq}")
        db.execute("UPDATE deliveries SET ack_at=?,ack_impact='rechazado'"
                   " WHERE event_seq=? AND ack_at IS NULL", (now(), a.seq))
    out({"ok": True, "seq": a.seq, "status": "rejected"})


def cmd_answer(db, a):
    q = db.execute("SELECT * FROM events WHERE seq=?", (a.seq,)).fetchone()
    if not q or q["type"] != "question":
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
    expired = expired_tasks(db)
    claimed = []
    if a.by:
        for t in expired:
            if deps_done(db, t):
                continue
            with write_txn(db):
                # Revalidar dentro de la transaccion: un heartbeat entre la
                # lectura y aqui renueva el lease y la tarea ya no se roba.
                cur = db.execute(
                    "UPDATE tasks SET owner=?,started_at=?,lease_expires_at=?"
                    " WHERE id=? AND status='running' AND owner=?"
                    " AND lease_expires_at IS NOT NULL AND lease_expires_at<?",
                    (a.by, now(), lease_until(), t["id"], t["owner"], now()))
            if cur.rowcount:
                claimed.append(t["id"])
        db.execute("UPDATE agents SET status='active',heartbeat_at=?"
                   " WHERE name=?", (now(), a.by))
    out({"expired": [{"task": t["id"], "owner": t["owner"],
                      "lease_expires_at": t["lease_expires_at"]}
                     for t in expired],
         "claimed_by": a.by, "claimed": claimed})


def cmd_inbox(db, a):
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
    out([dict(r) for r in rows])


def cmd_ack(db, a):
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    cur = db.execute(
        "UPDATE deliveries SET ack_at=?,ack_impact=? WHERE recipient=? AND "
        "event_seq=? AND ack_at IS NULL", (now(), a.impact, a.agent, a.seq))
    out({"ok": cur.rowcount > 0, "acked": cur.rowcount})


def cmd_ack_all(db, a):
    if a.impact not in {"no-afecta", "ajusto", "bloqueado"}:
        raise SystemExit("impacto invalido: no-afecta | ajusto | bloqueado")
    cur = db.execute(
        "UPDATE deliveries SET ack_at=?,ack_impact=? WHERE recipient=? "
        "AND ack_at IS NULL", (now(), a.impact, a.agent))
    out({"ok": True, "acked": cur.rowcount})


def cmd_reserve(db, a):
    patterns = csv(a.files)
    db.execute("BEGIN IMMEDIATE")
    try:
        conflicts = []
        for row in db.execute("SELECT * FROM reservations WHERE owner<>?", (a.agent,)):
            if match_any([row["pattern"]], patterns):
                conflicts.append({"pattern": row["pattern"], "owner": row["owner"]})
        if conflicts:
            raise SystemExit(f"conflicto de reserva: {conflicts}")
        for p in patterns:
            db.execute("INSERT OR IGNORE INTO reservations(pattern,owner,created_at)"
                       " VALUES(?,?,?)", (p, a.agent, now()))
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    out({"ok": True, "reserved": patterns})


def cmd_release(db, a):
    cur = db.execute("DELETE FROM reservations WHERE owner=?", (a.agent,))
    out({"ok": True, "released": cur.rowcount})


def board_state(db):
    run = db.execute("SELECT * FROM run WHERE id=1").fetchone()
    version = db.execute("SELECT COALESCE(MAX(seq),0) v FROM events").fetchone()["v"]
    return {
        "version": version,
        "run": dict(run) if run else None,
        "agents": [dict(r) for r in db.execute("SELECT * FROM agents ORDER BY name")],
        "tasks": [dict(r) for r in db.execute("SELECT * FROM tasks ORDER BY id")],
        "decisions": [dict(r) for r in db.execute(
            "SELECT * FROM events WHERE type='decision' ORDER BY seq")],
        "open_blockers": [dict(r) for r in db.execute(
            "SELECT * FROM events WHERE type='blocker' ORDER BY seq DESC LIMIT 20")],
        "recent_events": [dict(r) for r in db.execute(
            "SELECT * FROM events ORDER BY seq DESC LIMIT 30")][::-1],
        "open_questions": [dict(r) for r in db.execute(
            "SELECT q.* FROM events q WHERE q.type='question'"
            " AND q.status<>'rejected' AND NOT EXISTS"
            " (SELECT 1 FROM events r WHERE r.reply_to=q.seq) ORDER BY q.seq")],
        "reservations": [dict(r) for r in db.execute("SELECT * FROM reservations")],
        "unacked": [dict(r) for r in db.execute(
            "SELECT d.recipient, d.event_seq, e.severity, e.summary FROM deliveries d"
            " JOIN events e ON e.seq=d.event_seq WHERE d.ack_at IS NULL"
            " AND e.severity IN ('important','critical') ORDER BY d.id")],
    }


def cmd_snapshot(db, a):
    st = board_state(db)
    if a.json:
        out(st)
        return
    lines = [f"# Pizarra del equipo (version {st['version']})", ""]
    if st["run"]:
        lines += [f"Objetivo: {st['run']['objective']}",
                  f"Repo: {st['run']['repo'] or '-'}",
                  f"Aceptacion: {st['run']['acceptance'] or '-'}", ""]
    lines.append("## Tareas")
    tasks = st["tasks"]
    if any(t.get("namespace") for t in tasks):
        tasks = sorted(tasks, key=lambda t: (t.get("namespace") or "", t["id"]))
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
    superseded = {e["supersedes"] for e in st["recent_events"] if e.get("supersedes")}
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
    """Paquete de contexto minimo para un agente/tarea."""
    st = board_state(db)
    agent = db.execute("SELECT * FROM agents WHERE name=?", (a.agent,)).fetchone()
    task = None
    if a.task:
        row = db.execute("SELECT * FROM tasks WHERE id=?", (a.task,)).fetchone()
        task = dict(row) if row else None
    topics = jlist(agent["topics"]) if agent else []
    files = jlist(agent["files"]) if agent else []
    if task:
        files += jlist(task["files"])
    superseded = {r[0] for r in db.execute(
        "SELECT supersedes FROM events WHERE supersedes IS NOT NULL")}
    ns_key = a.namespace or ""
    since = 0
    if a.delta and agent:
        row = db.execute(
            "SELECT last_seen_seq FROM agent_seen WHERE agent=? AND namespace=?",
            (a.agent, ns_key)).fetchone()
        since = row[0] if row else 0
    relevant_events = []
    for e in db.execute("SELECT * FROM events ORDER BY seq"):
        if e["seq"] in superseded or e["status"] == "rejected":
            continue
        if e["seq"] <= since:
            continue
        if a.namespace and e["namespace"] not in (None, a.namespace):
            continue
        if (e["type"] in {"decision", "interface-change"}
                or match_any(topics, jlist(e["topics"]))
                or match_any(files, jlist(e["files"]))
                or (task and e["task_id"] == task["id"])):
            relevant_events.append(dict(e))
    inbox = [dict(r) for r in db.execute(
        "SELECT d.event_seq, e.severity, e.summary, e.author FROM deliveries d"
        " JOIN events e ON e.seq=d.event_seq WHERE d.recipient=? AND d.ack_at IS NULL"
        " ORDER BY d.id", (a.agent,))]
    lines = [f"# Contexto para {a.agent} (pizarra version {st['version']})", ""]
    if st["run"]:
        lines += [f"Objetivo: {st['run']['objective']}",
                  f"Aceptacion: {st['run']['acceptance'] or '-'}", ""]
    if task:
        lines += [f"Tu tarea {task['id']}: {task['title']}", task["detail"] or "",
                  f"Archivos en tu zona: {task['files']}", ""]
    if st["run"] and st["run"].get("memory_path"):
        import os
        mp = os.path.expanduser(st["run"]["memory_path"])
        if os.path.exists(mp):
            mem = open(mp, encoding="utf-8").read()[-4000:]
            lines += ["## Memoria del proyecto (trabajos anteriores)", mem, ""]
    if len(relevant_events) > 20:
        if a.delta:
            # Delta: mostrar los mas viejos y avanzar solo hasta el ultimo
            # mostrado; el resto llega en el siguiente delta, no se pierde.
            lines.append(f"(delta recortado a los primeros 20 de "
                         f"{len(relevant_events)}; repite --delta para seguir)")
            relevant_events = relevant_events[:20]
        else:
            lines.append(f"(eventos recortados a los ultimos 20 de "
                         f"{len(relevant_events)}; el resto esta en la pizarra)")
            relevant_events = relevant_events[-20:]
    lines.append("## Decisiones y eventos que te afectan")
    for e in relevant_events:
        lines.append(f"- #{e['seq']} [{e['type']}/{e['confidence']}] "
                     f"{e['author']}: {e['summary']}"
                     + (f" | evidencia: {e['evidence']}" if e["evidence"] else ""))
    lines += ["", "## Tu buzon sin confirmar"]
    for i in inbox:
        lines.append(f"- #{i['event_seq']} [{i['severity']}] {i['author']}: {i['summary']}")
    print("\n".join(lines))
    if agent and a.delta and relevant_events:
        # Solo el delta avanza el marcador, por namespace y hasta el ultimo
        # evento realmente mostrado: ver un namespace no marca vistos los
        # eventos de otro, y sin --delta no se marca nada.
        db.execute(
            "INSERT INTO agent_seen(agent,namespace,last_seen_seq)"
            " VALUES(?,?,?) ON CONFLICT(agent,namespace) DO UPDATE SET"
            " last_seen_seq=MAX(last_seen_seq, excluded.last_seen_seq)",
            (a.agent, ns_key, relevant_events[-1]["seq"]))


def cmd_watch(db, a):
    """Vigilante: imprime cada evento nuevo en cuanto aparece (JSON por linea)."""
    last = a.since
    deadline = time.time() + a.seconds if a.seconds else None
    while True:
        q = "SELECT * FROM events WHERE seq>?"
        if a.important_only:
            q += " AND severity IN ('important','critical')"
        rows = db.execute(q + " ORDER BY seq", (last,))
        for r in rows:
            d = dict(r)
            d["delivered_to"] = [x["recipient"] for x in db.execute(
                "SELECT recipient FROM deliveries WHERE event_seq=?", (r["seq"],))]
            print(json.dumps(d, ensure_ascii=False), flush=True)
            last = r["seq"]
        if deadline and time.time() >= deadline:
            return
        time.sleep(0.2)


def _norm_summary(text):
    """Resumen normalizado para detectar repeticiones: sin acentos,
    minusculas, sin numeros ni puntuacion, espacios colapsados."""
    t = unicodedata.normalize("NFKD", text or "")
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    t = re.sub(r"\d+", "#", t)
    t = re.sub(r"[^a-z# ]+", " ", t)
    return " ".join(t.split())


def stuck_actions(db):
    """Detector de agentes atascados (literatura MAST: deteccion
    estructural barata gana al juez LLM). Tres senales:
    - mismo autor publica resumen casi identico 3+ veces (bucle)
    - tarea running sin heartbeat reciente del dueno (>10 min)
    - agente con 20+ eventos y tarea running sin cerrar ninguna
      (presupuesto de pasos agotado sin entregar)"""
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
    actions.extend(stuck_actions(db))
    out({"actions": actions})


def cmd_cost(db, a):
    """Acumula coste de una tarea (tokens/USD). Nombres OpenTelemetry GenAI
    en la salida para poder exportar a cualquier observabilidad manana."""
    if a.input_tokens < 0 or a.output_tokens < 0 or a.usd < 0:
        raise SystemExit("coste negativo no permitido")
    with write_txn(db):
        cur = db.execute(
            "UPDATE tasks SET input_tokens=input_tokens+?,"
            " output_tokens=output_tokens+?, cost_usd=cost_usd+? WHERE id=?",
            (a.input_tokens, a.output_tokens, a.usd, a.task))
        if not cur.rowcount:
            raise SystemExit(f"tarea no existe: {a.task}")
        t = db.execute("SELECT input_tokens,output_tokens,cost_usd FROM tasks"
                       " WHERE id=?", (a.task,)).fetchone()
    out({"ok": True, "task": a.task,
         "gen_ai.usage.input_tokens": t["input_tokens"],
         "gen_ai.usage.output_tokens": t["output_tokens"],
         "gen_ai.usage.total_tokens": t["input_tokens"] + t["output_tokens"],
         "cost_usd": round(t["cost_usd"], 6)})


def cmd_report(db, a):
    st = board_state(db)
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
    findings = db.execute(
        "SELECT COUNT(*) c FROM events WHERE type='discovery'"
        " AND severity IN ('important','critical')").fetchone()["c"]
    out({
        "version": st["version"],
        "tasks": {s: sum(1 for t in st["tasks"] if t["status"] == s)
                  for s in sorted(TASK_STATUSES)},
        "events": db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"],
        "deliveries": ack["total"], "acked": ack["acked"] or 0,
        "avg_ack_seconds": round(lat, 2) if lat is not None else None,
        "duration_seconds": round(dur, 1) if dur is not None else None,
        "important_findings": findings,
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
        "cost_totals": {
            "gen_ai.usage.input_tokens": sum(t["input_tokens"] or 0
                                             for t in st["tasks"]),
            "gen_ai.usage.output_tokens": sum(t["output_tokens"] or 0
                                              for t in st["tasks"]),
            "gen_ai.usage.total_tokens": sum((t["input_tokens"] or 0)
                                             + (t["output_tokens"] or 0)
                                             for t in st["tasks"]),
            "cost_usd": round(sum(t["cost_usd"] or 0 for t in st["tasks"]), 6),
        },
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


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init"); s.add_argument("--objective", required=True)
    s.add_argument("--repo", default=""); s.add_argument("--acceptance", default="")
    s.add_argument("--memory", default="")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("agent"); s.add_argument("name"); s.add_argument("--role", required=True)
    s.add_argument("--topics", default=""); s.add_argument("--files", default="")
    s.add_argument("--status", default="active")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("agent-status"); s.add_argument("name")
    s.add_argument("status"); s.set_defaults(fn=cmd_agent_status)

    s = sub.add_parser("heartbeat"); s.add_argument("name"); s.set_defaults(fn=cmd_heartbeat)

    s = sub.add_parser("task"); s.add_argument("id"); s.add_argument("--title", required=True)
    s.add_argument("--detail", default=""); s.add_argument("--depends", default="")
    s.add_argument("--files", default=""); s.add_argument("--namespace", default=None)
    s.set_defaults(fn=cmd_task)

    s = sub.add_parser("claim"); s.add_argument("task"); s.add_argument("agent")
    s.set_defaults(fn=cmd_claim)

    s = sub.add_parser("task-status"); s.add_argument("task"); s.add_argument("status")
    s.add_argument("--evidence", default=""); s.add_argument("--result", default="")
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
    s.set_defaults(fn=cmd_publish)

    s = sub.add_parser("reject"); s.add_argument("seq", type=int)
    s.add_argument("--by", required=True); s.add_argument("--reason", default="")
    s.set_defaults(fn=cmd_reject)

    s = sub.add_parser("answer"); s.add_argument("seq", type=int)
    s.add_argument("author"); s.add_argument("text")
    s.set_defaults(fn=cmd_answer)

    s = sub.add_parser("reclaim"); s.add_argument("--by", default=None)
    s.set_defaults(fn=cmd_reclaim)

    s = sub.add_parser("next-actions"); s.set_defaults(fn=cmd_next_actions)

    s = sub.add_parser("inbox"); s.add_argument("agent")
    s.add_argument("--digest", action="store_true"); s.set_defaults(fn=cmd_inbox)

    s = sub.add_parser("ack"); s.add_argument("agent"); s.add_argument("seq", type=int)
    s.add_argument("impact"); s.set_defaults(fn=cmd_ack)

    s = sub.add_parser("ack-all"); s.add_argument("agent")
    s.add_argument("impact"); s.set_defaults(fn=cmd_ack_all)

    s = sub.add_parser("reserve"); s.add_argument("agent"); s.add_argument("--files", required=True)
    s.set_defaults(fn=cmd_reserve)

    s = sub.add_parser("release"); s.add_argument("agent"); s.set_defaults(fn=cmd_release)

    s = sub.add_parser("snapshot"); s.add_argument("--json", action="store_true")
    s.add_argument("--full", action="store_true")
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
    s.add_argument("--since", type=int, default=0); s.set_defaults(fn=cmd_wait)

    s = sub.add_parser("cost"); s.add_argument("task")
    s.add_argument("--input-tokens", type=int, default=0)
    s.add_argument("--output-tokens", type=int, default=0)
    s.add_argument("--usd", type=float, default=0.0)
    s.set_defaults(fn=cmd_cost)

    s = sub.add_parser("report"); s.set_defaults(fn=cmd_report)

    s = sub.add_parser("batch"); s.set_defaults(fn=cmd_batch)

    s = sub.add_parser("serve"); s.add_argument("--socket", required=True)
    s.set_defaults(fn=cmd_serve)
    return p


def run_argv(argv, default_db=None):
    """Ejecuta un comando capturando salida; devuelve (texto, codigo)."""
    if default_db and "--db" not in argv:
        argv = ["--db", default_db] + list(argv)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            a = build_parser().parse_args(argv)
            db = connect(a.db)
            try:
                a.fn(db, a)
            finally:
                db.close()
        return buf.getvalue(), 0
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 1
        if e.code and not isinstance(e.code, int):
            buf.write(str(e.code) + "\n")
        return buf.getvalue(), code or 1


def cmd_batch(db, a):
    """Lee lineas JSON de stdin: {"argv":[...]} o [...]. Un solo proceso."""
    # La conexion de batch solo fija la db por defecto; cada comando abre
    # la suya para no compartir transacciones entre lineas.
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
        except Exception as e:  # linea mala no mata el batch
            print(json.dumps({"ok": False, "code": 1, "output": str(e)},
                             ensure_ascii=False), flush=True)


def cmd_serve(db, a):
    """Proceso residente: socket unix, una linea JSON por peticion
    {"argv":[...]} -> {"ok":bool,"code":int,"output":str}.
    Evita arrancar Python por comando (~120 ms -> pocos ms)."""
    import os
    import socket
    import socketserver
    path = db.execute("PRAGMA database_list").fetchone()["file"]
    if os.path.exists(a.socket):
        os.unlink(a.socket)

    blocked = {"serve", "batch", "watch", "wait", "remember"}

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
                    # La db es la servida, fija: nada de --db ajeno, y los
                    # comandos que bloquean o escriben fuera quedan fuera.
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
    # Cliente del residente: board.py --socket <ruta> --db <db> <cmd>...
    # (serve lleva --socket despues del subcomando y no entra aqui)
    if argv[:1] == ["--socket"]:
        code = socket_client(argv[1], argv[2:])
        raise SystemExit(code)
    text, code = run_argv(argv)
    sys.stdout.write(text)
    raise SystemExit(code)


if __name__ == "__main__":
    main()

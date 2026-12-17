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
import fnmatch
import json
import sqlite3
import sys
import time
from datetime import datetime, timezone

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
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT);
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
"""

EVENT_TYPES = {"discovery", "blocker", "question", "decision",
               "interface-change", "test-result", "delivery", "note"}
SEVERITIES = {"info", "important", "critical"}
CONFIDENCES = {"suspected", "verified"}
TASK_STATUSES = {"pending", "running", "blocked", "review", "done", "failed"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def connect(path):
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=30000")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    cols = [r[1] for r in db.execute("PRAGMA table_info(events)")]
    if "supersedes" not in cols:
        db.execute("ALTER TABLE events ADD COLUMN supersedes INTEGER")
    cols = [r[1] for r in db.execute("PRAGMA table_info(run)")]
    if "memory_path" not in cols:
        db.execute("ALTER TABLE run ADD COLUMN memory_path TEXT")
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
            recipients=None, supersedes=None):
    topics, files, recipients = topics or [], files or [], recipients or []
    if type_ not in EVENT_TYPES:
        raise SystemExit(f"tipo invalido: {type_} (validos: {sorted(EVENT_TYPES)})")
    if severity not in SEVERITIES:
        raise SystemExit(f"severidad invalida: {severity}")
    if confidence not in CONFIDENCES:
        raise SystemExit(f"confianza invalida: {confidence}")
    db.execute("BEGIN IMMEDIATE")
    try:
        cur = db.execute(
            "INSERT INTO events(ts,author,type,severity,confidence,summary,"
            "detail,evidence,topics,files,task_id,supersedes) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), author, type_, severity, confidence, summary, detail,
             evidence, json.dumps(topics), json.dumps(files), task_id,
             supersedes))
        seq = cur.lastrowid
        if supersedes:
            db.execute("UPDATE deliveries SET ack_at=?,ack_impact='superado' "
                       "WHERE event_seq=? AND ack_at IS NULL",
                       (now(), supersedes))
        delivered = []
        for agent in db.execute("SELECT * FROM agents WHERE status='active'"):
            if agent["name"] == author:
                continue
            if relevant(agent, topics, files, recipients):
                db.execute(
                    "INSERT INTO deliveries(event_seq,recipient,created_at) "
                    "VALUES(?,?,?)", (seq, agent["name"], now()))
                delivered.append(agent["name"])
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return {"seq": seq, "delivered_to": delivered, "severity": severity}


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
    db.execute(
        "INSERT INTO agents(name,role,topics,files,status,heartbeat_at,created_at)"
        " VALUES(?,?,?,?,?,?,?)"
        " ON CONFLICT(name) DO UPDATE SET role=excluded.role,"
        " topics=excluded.topics, files=excluded.files, status=excluded.status,"
        " heartbeat_at=excluded.heartbeat_at",
        (a.name, a.role, json.dumps(csv(a.topics)), json.dumps(csv(a.files)),
         a.status, now(), now()))
    out({"ok": True, "agent": a.name, "status": a.status})


def cmd_agent_status(db, a):
    if a.status not in {"planned", "active", "done"}:
        raise SystemExit("estado de agente invalido: planned | active | done")
    cur = db.execute("UPDATE agents SET status=?,heartbeat_at=? WHERE name=?",
                     (a.status, now(), a.name))
    out({"ok": cur.rowcount > 0, "agent": a.name, "status": a.status})


def cmd_heartbeat(db, a):
    db.execute("UPDATE agents SET heartbeat_at=? WHERE name=?", (now(), a.name))
    out({"ok": True})


def cmd_task(db, a):
    db.execute(
        "INSERT INTO tasks(id,title,detail,depends_on,files,created_at)"
        " VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
        " title=excluded.title, detail=excluded.detail,"
        " depends_on=excluded.depends_on, files=excluded.files",
        (a.id, a.title, a.detail, json.dumps(csv(a.depends)),
         json.dumps(csv(a.files)), now()))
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
            raise SystemExit(f"tarea ya reclamada por {task['owner']}")
        pending = deps_done(db, task)
        if pending:
            raise SystemExit(f"dependencias sin terminar: {pending}")
        db.execute("UPDATE tasks SET owner=?,status='running',started_at=? WHERE id=?",
                   (a.agent, now(), a.task))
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
    else:
        db.execute("UPDATE tasks SET status=?,evidence=CASE WHEN ?<>'' THEN ? "
                   "ELSE evidence END,result=CASE WHEN ?<>'' THEN ? ELSE result END"
                   " WHERE id=?",
                   (a.status, a.evidence, a.evidence, a.result, a.result, a.task))
    out({"ok": True, "task": a.task, "status": a.status})


def cmd_publish(db, a):
    out(publish(db, a.author, a.type, a.summary, a.severity, a.confidence,
                a.detail, a.evidence, csv(a.topics), csv(a.files), a.task,
                csv(a.to), a.supersedes))


def cmd_inbox(db, a):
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
    for t in st["tasks"]:
        lines.append(f"- [{t['status']}] {t['id']}: {t['title']} "
                     f"(dueno: {t['owner'] or '-'}; depende de: {t['depends_on']})")
        if t["evidence"]:
            lines.append(f"  evidencia: {t['evidence']}")
    superseded = {e["supersedes"] for e in st["recent_events"] if e.get("supersedes")}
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
    relevant_events = []
    for e in db.execute("SELECT * FROM events ORDER BY seq"):
        if e["seq"] in superseded:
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
    })


def main():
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
    s.add_argument("--files", default=""); s.set_defaults(fn=cmd_task)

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
    s.set_defaults(fn=cmd_publish)

    s = sub.add_parser("inbox"); s.add_argument("agent"); s.set_defaults(fn=cmd_inbox)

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
    s.add_argument("--task", default=None); s.set_defaults(fn=cmd_context)

    s = sub.add_parser("watch"); s.add_argument("--since", type=int, default=0)
    s.add_argument("--seconds", type=float, default=0)
    s.add_argument("--important-only", action="store_true")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("remember"); s.add_argument("text")
    s.add_argument("--path", default=""); s.set_defaults(fn=cmd_remember)

    s = sub.add_parser("wait"); s.add_argument("agent")
    s.add_argument("--seconds", type=float, default=60)
    s.add_argument("--since", type=int, default=0); s.set_defaults(fn=cmd_wait)

    s = sub.add_parser("report"); s.set_defaults(fn=cmd_report)

    a = p.parse_args()
    db = connect(a.db)
    try:
        a.fn(db, a)
    finally:
        db.close()


if __name__ == "__main__":
    main()

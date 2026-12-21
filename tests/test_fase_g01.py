#!/usr/bin/env python3
"""Fase G01-F0: instrumentar sin cambiar comportamiento salvo lo
pedido (informe enjambre-siguiente-nivel, F0).

- Intencion de despacho antes que accion: outbox + evento en una
  txn, clave idempotencia run:task:attempt, epoch coordinador
  monotono, hash de brief, entregable y deadline obligatorios.
- assigned_at en tareas al reclamar/reasignar, NULL al liberar.
- parte <=12 lineas, <2 s, cifras con fuente, coste desconocido
  nunca cero.
- important sin destinatario/zona se degrada a info sin deuda de
  ack; critical intacto (broadcast y ack).
- agents.family nace muse (sin asumir otra familia).
- Migracion aditiva: pizarra pre-F0 (uv3 y uv2 sin tabla/columnas
  F0) abre, migra y conserva datos.
"""
import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


board = _load("board_fase_g01", "scripts/board.py")
mcp = _load("board_mcp_fase_g01", "scripts/board_mcp.py")

DEADLINE = "2027-06-01T00:00:00Z"
BRIEF = "brief del frente w1\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self, prefix="g01-")
        self.db = os.path.join(self.dir, "board.db")
        self.ok("init", "--objective=Objetivo F0 medible",
                "--mode=arreglar", "--level=estandar")
        self.ok("agent", "lider", "--role=lider")
        self.ok("agent", "w1", "--role=agente")
        self.ok("agent", "w2", "--role=agente")
        self.ok("task", "t1", "--title=Tarea uno real",
                "--files=scripts/board.py")
        self.brief = os.path.join(self.dir, "brief-w1.md")
        with open(self.brief, "w", encoding="utf-8") as fh:
            fh.write(BRIEF)
        self.brief_hash = hashlib.sha256(BRIEF.encode()).hexdigest()

    def ok(self, *args):
        return harness.ok(self, board, self.db, *args)

    def bad(self, *args, contiene=None):
        return harness.bad(self, board, self.db, *args,
                           contiene=contiene)

    def sql(self, query, params=()):
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        try:
            rows = [dict(r) for r in con.execute(query, params)]
            con.commit()
            return rows
        finally:
            con.close()

    def intent(self, *extra, task="t1", agent="w1"):
        return self.ok(
            "dispatch-intent", task, f"--agent={agent}", "--by=lider",
            f"--brief-path={self.brief}",
            f"--deliverable={self.dir}/informe-{agent}.md",
            f"--deadline={DEADLINE}", "--zone=wt5/g01", *extra)


class DispatchIntentTest(Base):
    def test_outbox_evento_e_idempotencia(self):
        r1 = self.intent()
        self.assertFalse(r1["idempotent"])
        self.assertEqual(r1["attempt"], 1)
        self.assertTrue(r1["idempotency_key"].endswith(":t1:1"))
        self.assertEqual(r1["brief_hash"], self.brief_hash)
        self.assertEqual(r1["coordinator_epoch"], 0)
        self.assertEqual(r1["status"], "intended")
        rows = self.sql("SELECT * FROM dispatch_outbox")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["deliverable"],
                         f"{self.dir}/informe-w1.md")
        self.assertTrue(rows[0]["deadline_at"].startswith("2027-06-01"))
        ev = self.sql("SELECT type,severity,task_id FROM events")
        self.assertEqual(ev, [{"type": "dispatch-intent",
                               "severity": "info", "task_id": "t1"}])
        # Repetir la misma intencion: misma clave, sin duplicar.
        r2 = self.intent("--attempt=1")
        self.assertTrue(r2["idempotent"])
        self.assertEqual(r2["event_seq"], r1["event_seq"])
        self.assertEqual(len(self.sql("SELECT * FROM dispatch_outbox")), 1)
        self.assertEqual(len(self.sql("SELECT * FROM events")), 1)
        # Sin attempt: siguiente intento automatico.
        r3 = self.intent()
        self.assertEqual(r3["attempt"], 2)
        self.assertFalse(r3["idempotent"])

    def test_clave_reusada_con_otro_payload_falla(self):
        self.intent()
        self.bad("dispatch-intent", "t1", "--agent=w2", "--by=lider",
                 f"--brief-hash={self.brief_hash}",
                 f"--deliverable={self.dir}/otro.md",
                 f"--deadline={DEADLINE}", "--attempt=1",
                 contiene="otro payload")
        self.assertEqual(len(self.sql("SELECT * FROM dispatch_outbox")), 1)

    def test_epoch_monotono_zombie_rechazado(self):
        self.intent("--coordinator-epoch=3")
        self.assertEqual(
            self.sql("SELECT coordinator_epoch FROM run")[0]
            ["coordinator_epoch"], 3)
        self.bad("dispatch-intent", "t1", "--agent=w2", "--by=lider",
                 f"--brief-hash={self.brief_hash}",
                 f"--deliverable={self.dir}/informe-w2.md",
                 f"--deadline={DEADLINE}", "--coordinator-epoch=2",
                 contiene="zombie")
        r = self.intent(agent="w2")  # sin epoch: usa el vigente
        self.assertEqual(r["coordinator_epoch"], 3)

    def test_validaciones(self):
        base = ["dispatch-intent", "t1", "--agent=w1", "--by=lider",
                f"--deliverable={self.dir}/informe.md"]
        self.bad(*base, f"--deadline={DEADLINE}",
                 contiene="brief-hash")
        self.bad(*base, f"--brief-hash={'0' * 64}",
                 f"--brief-path={self.brief}",
                 f"--deadline={DEADLINE}", contiene="no casa")
        self.bad(*base, f"--brief-hash={self.brief_hash}",
                 "--deadline=2020-01-01T00:00:00Z",
                 contiene="vencido")
        self.bad(*base, f"--brief-hash={self.brief_hash}",
                 "--deadline=no-es-fecha", contiene="ISO")
        self.bad("dispatch-intent", "t1", "--agent=w1", "--by=w1",
                 f"--brief-hash={self.brief_hash}",
                 f"--deliverable={self.dir}/informe.md",
                 f"--deadline={DEADLINE}", contiene="lider")
        self.bad("publish", "lider", "dispatch-intent", "a mano no",
                 contiene="no se publica a mano")
        self.assertEqual(self.sql("SELECT * FROM dispatch_outbox"), [])


class AssignedAtTest(Base):
    def test_claim_reclaim_y_liberar(self):
        self.assertIsNone(self.sql(
            "SELECT assigned_at FROM tasks WHERE id='t1'")[0]
            ["assigned_at"])
        self.ok("claim", "t1", "w1")
        a1 = self.sql("SELECT owner,assigned_at FROM tasks"
                      " WHERE id='t1'")[0]
        self.assertEqual(a1["owner"], "w1")
        self.assertTrue(a1["assigned_at"])
        # Lease vencido -> reclaim sin by libera owner y assigned_at.
        self.sql("UPDATE tasks SET lease_expires_at="
                 "'2020-01-01T00:00:00+00:00' WHERE id='t1'")
        self.ok("reclaim", "--task=t1")
        libre = self.sql("SELECT owner,assigned_at,status FROM tasks"
                         " WHERE id='t1'")[0]
        self.assertEqual(libre, {"owner": None, "assigned_at": None,
                                 "status": "pending"})
        # Reclaim con by reasigna y sella de nuevo.
        self.ok("claim", "t1", "w1")
        self.sql("UPDATE tasks SET lease_expires_at="
                 "'2020-01-01T00:00:00+00:00' WHERE id='t1'")
        self.ok("reclaim", "--task=t1", "--by=w2")
        a2 = self.sql("SELECT owner,assigned_at FROM tasks"
                      " WHERE id='t1'")[0]
        self.assertEqual(a2["owner"], "w2")
        self.assertTrue(a2["assigned_at"] >= a1["assigned_at"])

    def test_failed_a_pending_limpia_assigned(self):
        claim = self.ok("claim", "t1", "w1")
        self.ok("task-status", "t1", "failed", "--by=w1",
                f"--lease-token={claim['lease_token']}")
        self.ok("agent-status", "w1", "active", "--by=lider")
        self.ok("task-status", "t1", "pending", "--by=w1",
                f"--lease-token={claim['lease_token']}")
        row = self.sql("SELECT owner,assigned_at,status FROM tasks"
                       " WHERE id='t1'")[0]
        self.assertEqual(row, {"owner": None, "assigned_at": None,
                               "status": "pending"})


class DegradacionAckTest(Base):
    def test_important_sin_destino_se_degrada_sin_ack(self):
        r = self.ok("publish", "w1", "note", "aviso sin destino",
                    "--severity=important")
        self.assertEqual(r["severity"], "info")
        self.assertEqual(r["degraded_from"], "important")
        self.assertEqual(r["delivered_to"], [])
        self.assertIn("degradado a info", r["warning"])
        self.assertEqual(self.sql("SELECT * FROM deliveries"), [])
        ev = self.sql("SELECT severity,meta FROM events")[0]
        self.assertEqual(ev["severity"], "info")
        self.assertEqual(json.loads(ev["meta"])["_board"]
                         ["degraded_from"], "important")

    def test_critical_sin_destino_intacto(self):
        r = self.ok("publish", "w1", "note", "critico sin destino",
                    "--severity=critical")
        self.assertEqual(r["severity"], "critical")
        self.assertNotIn("degraded_from", r)
        self.assertEqual(sorted(r["delivered_to"]), ["lider", "w2"])
        pendientes = self.sql(
            "SELECT recipient FROM deliveries WHERE ack_at IS NULL")
        self.assertEqual(len(pendientes), 2)

    def test_important_dirigido_conserva_ack(self):
        r = self.ok("publish", "w1", "note", "para el lider",
                    "--severity=important", "--to=lider")
        self.assertEqual(r["severity"], "important")
        self.assertEqual(r["delivered_to"], ["lider"])
        r = self.ok("publish", "w1", "note", "zona declarada",
                    "--severity=important",
                    "--files=scripts/board.py")
        self.assertEqual(r["severity"], "important")
        self.assertTrue(r["delivered_to"])

    def test_important_con_zona_heredada_de_tarea(self):
        self.ok("claim", "t1", "w1")  # t1 declara scripts/board.py
        r = self.ok("publish", "w1", "test-result", "tests del frente",
                    "--severity=important",
                    '--meta={"command":"pytest -q","exit_code":0,'
                    '"sha":"abcdef1234567"}')
        self.assertEqual(r["severity"], "important")
        self.assertNotIn("degraded_from", r)


    def test_supersedes_hereda_audiencia_sin_degradar(self):
        r = self.ok("publish", "w1", "note", "aviso a corregir",
                    "--severity=important", "--to=lider")
        r2 = self.ok("publish", "w1", "note", "correccion del aviso",
                     "--severity=important",
                     f"--supersedes={r['seq']}")
        self.assertEqual(r2["severity"], "important")
        self.assertEqual(r2["delivered_to"], ["lider"])


class FamilyTest(Base):
    def test_family_nace_muse_y_se_conserva(self):
        rows = {r["name"]: r["family"] for r in
                self.sql("SELECT name,family FROM agents")}
        self.assertEqual(rows, {"lider": "muse", "w1": "muse",
                                "w2": "muse"})
        r = self.ok("agent", "w3", "--role=agente", "--family=Muse")
        self.assertEqual(r["family"], "muse")
        r = self.ok("agent", "w3", "--role=agente")
        self.assertEqual(r["family"], "muse")
        self.bad("agent", "w4", "--role=agente",
                 "--family=no vale!", contiene="family invalida")
        snap = self.ok("snapshot", "--json")
        fams = {a["name"]: a["family"] for a in snap["agents"]}
        self.assertTrue(all(v == "muse" for v in fams.values()))


class ParteTest(Base):
    def parte(self):
        text, code = harness.runb(board, self.db, "parte")
        self.assertEqual(code, 0, text)
        return text.strip("\n")

    def test_parte_lineas_fuentes_y_coste_desconocido(self):
        self.intent()
        self.ok("claim", "t1", "w1")
        t0 = time.perf_counter()
        texto = self.parte()
        dt = time.perf_counter() - t0
        lineas = texto.splitlines()
        self.assertLessEqual(len(lineas), 12)
        self.assertLess(dt, 2.0)
        for fuente in ("(run)", "(tasks)", "(findings_view)",
                       "(agents)", "(usage)", "(dispatch_outbox)",
                       "(events.ts)"):
            self.assertIn(fuente, texto)
        self.assertIn("Coste (usage): desconocido", texto)
        self.assertNotIn("$0", texto)
        self.assertIn("0/1 hechas", texto)
        self.assertIn("en curso 1", texto)
        self.assertIn("familias muse=3", texto)
        self.assertIn("1 intenciones (intended 1)", texto)
        self.assertIn("epoch coordinador 0", texto)

    def test_parte_lease_vencido_y_coste_conocido(self):
        self.ok("claim", "t1", "w1")
        self.sql("UPDATE tasks SET lease_expires_at="
                 "'2020-01-01T00:00:00+00:00' WHERE id='t1'")
        rid = self.sql("SELECT run_id FROM run")[0]["run_id"]
        self.sql(
            "INSERT INTO usage(task_id,agent,provider,model,"
            "input_tokens,output_tokens,cost_usd,ts,run_id)"
            " VALUES('t1','w1','muse','muse',100,50,1.5,"
            "'2026-12-20T00:00:00+00:00',?)", (rid,))
        texto = self.parte()
        self.assertIn("en curso 0", texto)
        self.assertIn("lease vencido 1", texto)
        self.assertIn("Coste (usage): $1.50 registrado", texto)
        self.assertNotIn("desconocido", texto)

    def test_parte_rapido_con_historial(self):
        rid = self.sql("SELECT run_id FROM run")[0]["run_id"]
        con = sqlite3.connect(self.db)
        try:
            con.executemany(
                "INSERT INTO events(ts,author,type,severity,"
                "confidence,summary,meta,run_id,status)"
                " VALUES('2026-12-20T00:00:00+00:00','lider',?,"
                "'info','suspected','evento historico','{}',?,"
                "'proposed')",
                [("finding" if i % 4 == 0 else "note", rid)
                 for i in range(4000)])
            con.commit()
        finally:
            con.close()
        t0 = time.perf_counter()
        texto = self.parte()
        dt = time.perf_counter() - t0
        self.assertLess(dt, 2.0)
        self.assertLessEqual(len(texto.splitlines()), 12)
        self.assertIn("Hallazgos (findings_view): 1000", texto)


class MigracionTest(Base):
    def _pre_f0(self, user_version):
        con = sqlite3.connect(self.db)
        try:
            con.execute("DROP TABLE dispatch_outbox")
            con.execute("ALTER TABLE agents DROP COLUMN family")
            con.execute("ALTER TABLE tasks DROP COLUMN assigned_at")
            con.execute(
                "ALTER TABLE run DROP COLUMN coordinator_epoch")
            con.execute(f"PRAGMA user_version={user_version}")
            con.commit()
        finally:
            con.close()

    def test_pizarra_vieja_migra_aditiva(self):
        for uv in (3, 2):
            with self.subTest(user_version=uv):
                self.setUp()
                self.ok("claim", "t1", "w1")
                self._pre_f0(uv)
                integ = self.ok("integrity")
                self.assertTrue(integ["ok"], integ)
                self.assertIn("dispatch_outbox",
                              integ["missing_tables"])
                # Cualquier comando RW migra sin perder datos.
                texto, code = harness.runb(board, self.db, "parte")
                self.assertEqual(code, 0, texto)
                self.assertIn("familias muse=3", texto)
                self.assertIn("0 intenciones", texto)
                rows = self.sql("SELECT name,family FROM agents")
                self.assertTrue(all(r["family"] == "muse"
                                    for r in rows))
                task = self.sql("SELECT owner,assigned_at FROM tasks"
                                " WHERE id='t1'")[0]
                self.assertEqual(task["owner"], "w1")
                self.assertIsNone(task["assigned_at"])
                self.assertEqual(self.sql(
                    "SELECT coordinator_epoch FROM run")[0]
                    ["coordinator_epoch"], 0)
                self.assertEqual(
                    self.sql("SELECT * FROM dispatch_outbox"), [])
                integ = self.ok("integrity")
                self.assertTrue(integ["ok"], integ)
                self.assertEqual(integ["missing_tables"], [])


class McpTest(Base):
    def test_tools_parte_dispatch_y_family(self):
        self.assertIn("board_parte", mcp.TOOL_NAMES)
        self.assertIn("board_dispatch_intent", mcp.TOOL_NAMES)
        r = mcp.call_tool(self.db, "board_dispatch_intent", {
            "task": "t1", "agent": "w1", "by": "lider",
            "brief_path": self.brief,
            "deliverable": f"{self.dir}/informe-w1.md",
            "deadline": DEADLINE, "zone": "wt5/g01"})
        self.assertFalse(r["isError"], r)
        r = mcp.call_tool(self.db, "board_parte", {})
        self.assertFalse(r["isError"], r)
        texto = r["structuredContent"].get("text", "")
        self.assertLessEqual(len(texto.strip().splitlines()), 12)
        self.assertIn("Coste (usage): desconocido", texto)
        r = mcp.call_tool(self.db, "board_agent", {
            "name": "w9", "role": "agente", "family": "muse"})
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["family"], "muse")


if __name__ == "__main__":
    unittest.main()

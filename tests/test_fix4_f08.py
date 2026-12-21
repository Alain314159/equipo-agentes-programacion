"""Regresion fix4 f08 (R4 799-802): rendimiento sin flakiness.

Presupuestos discriminantes por plan/conteo, no solo reloj:
- 799: EXPLAIN del escaneo de superados usa el indice parcial
  covering, no el escaneo del run.
- 800: report no materializa _event_view por finding/question y
  las deliveries se agregan en una pasada (recipient x severity).
- 801: shards equilibrados con pesos R4 y presupuesto CPU.
- 802: candidatos de reserva << patrones x reservas, sin falsos
  negativos contra el _overlap bruto.
"""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import board  # noqa: E402
import ci_local  # noqa: E402
import harness  # noqa: E402


def _db(case, mode="auditar"):
    d = harness.tempdir(case, prefix="f08-")
    path = os.path.join(d, "b.db")
    harness.ok(case, board, path, "init", "--objective", "bench",
               "--mode", mode)
    db = board.connect(path)
    for a in ("ag000", "ag001"):
        db.execute(
            "INSERT INTO agents(name,role,topics,files,status,"
            "created_at) VALUES(?,?,?,?,?,?)",
            (a, "worker", '["otro"]', "[]", "active", board.now()))
    return path, db


def _event(db, rid, type_, status="proposed", severity="info",
           meta="{}", supersedes=None, author="ag000"):
    cur = db.execute(
        "INSERT INTO events(ts,author,type,severity,summary,detail,"
        "topics,files,status,meta,run_id,supersedes)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (board.now(), author, type_, severity, "resumen de prueba",
         "detalle", '["otro"]', '["lib/x.py"]', status, meta, rid,
         supersedes))
    return cur.lastrowid


class Superseded799(unittest.TestCase):
    def test_plan_usa_indice_parcial_covering(self):
        _path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        db.execute("BEGIN")
        for _ in range(3000):
            _event(db, rid, "note", severity="important")
        vivo = _event(db, rid, "finding")
        _event(db, rid, "finding", supersedes=vivo)
        rechazado = _event(db, rid, "finding")
        _event(db, rid, "finding", status="rejected",
               supersedes=rechazado)
        legado = _event(db, None, "finding")
        _event(db, None, "finding", supersedes=legado)
        db.execute("COMMIT")
        plan = [r[3] for r in db.execute(
            "EXPLAIN QUERY PLAN SELECT supersedes FROM events"
            " WHERE supersedes IS NOT NULL AND status<>'rejected'"
            " AND run_id=? UNION SELECT supersedes FROM events"
            " WHERE supersedes IS NOT NULL AND status<>'rejected'"
            " AND run_id IS NULL", (rid,))]
        self.assertTrue(
            all("idx_events_supersedes_run" in p for p in plan
                if "SEARCH" in p), plan)
        self.assertFalse(any("idx_events_run_author" in p
                             for p in plan), plan)
        # Semantica: superado vigente fuera, el de superseding
        # rechazado resucita, el legado sin run cuenta.
        self.assertEqual(board._superseded_by_vigente(db, rid),
                         {vivo, legado})
        db.close()


class Report800(unittest.TestCase):
    def _sintetica(self):
        path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        db.execute("BEGIN")
        for _ in range(4000):
            _event(db, rid, "finding", severity="important")
        for _ in range(2000):
            _event(db, rid, "question")
        db.execute("UPDATE run SET reconciled_seq=6000")
        db.execute("COMMIT")
        db.close()
        return path

    def test_report_sin_event_view_por_finding(self):
        path = self._sintetica()
        calls = []
        orig = board._event_view
        board._event_view = lambda e: (calls.append(1), orig(e))[1]
        try:
            out, rc = board.run_argv(["--db", path, "report"])
        finally:
            board._event_view = orig
        self.assertEqual(rc, 0, out[:200])
        rep = json.loads(out)
        self.assertEqual(rep["audit_precision"]["pending"], 4000)
        self.assertEqual(rep["research_coverage"]["questions_total"],
                         2000)
        # Antes: 4000 findings + 2000 questions materializados.
        # Ahora solo las colas acotadas de board_state.
        self.assertLess(len(calls), 200, len(calls))

    def test_report_una_pasada_deliveries(self):
        path = self._sintetica()
        db = board.connect(path)
        sqls = []
        db.set_trace_callback(sqls.append)
        with board._cached_views(db), \
                contextlib.redirect_stdout(io.StringIO()):
            board._cmd_report_uncached(db, None)
        db.set_trace_callback(None)
        joins = [s for s in sqls
                 if "JOIN events e ON e.seq=d.event_seq" in s
                 and "GROUP BY" in s]
        # recipient x severity + fanout; antes tambien ack total,
        # por severidad y por agente por separado (4 GROUP BY).
        self.assertLessEqual(len(joins), 2, joins)
        self.assertTrue(any("GROUP BY d.recipient, e.severity" in s
                            for s in joins), joins)
        db.close()

    def test_agregado_findings_equivale_a_vista(self):
        _path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        db.execute("BEGIN")
        _event(db, rid, "finding", status="verified",
               severity="info",
               meta='{"final_severity":"alta","bucket":"hacer-ya"}')
        _event(db, rid, "finding", status="verified",
               severity="important",
               meta='{"final_severity":"critica"}')
        _event(db, rid, "finding", status="verified",
               meta='{"final_severity":"baja","bucket":"vigilar"}')
        _event(db, rid, "finding", status="rejected")
        _event(db, rid, "finding", meta='{"verdict":"uncertain"}')
        _event(db, rid, "finding")
        sup = _event(db, rid, "finding")
        _event(db, rid, "finding", supersedes=sup)
        db.execute("COMMIT")
        with board._cached_views(db):
            agg = board._findings_aggregate(db)
            fv = board.findings_view(db, light=True)
            audit = board.audit_view(db, light=True,
                                     include_findings=False)
        for k in ("confirmed", "uncertain", "rejected", "pending"):
            self.assertEqual(agg["counts"][k], len(fv[k]), k)
        self.assertEqual(agg["pending_seqs"],
                         [d["seq"] for d in fv["pending"]])
        self.assertEqual(agg["uncertain_seqs"],
                         [d["seq"] for d in fv["uncertain"]])
        # Solo el alta con severity info suma al base important.
        self.assertEqual(agg["confirmed_alta_info"], 1)
        self.assertEqual(audit["sin_verdict"],
                         agg["pending_seqs"] + agg["uncertain_seqs"])
        self.assertEqual(audit["findings"], {})
        db.close()

    def test_ack_gate_exists_equivale(self):
        _path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        run = board.current_run(db)
        self.assertFalse(board._ack_gate_exists(db, run))
        self.assertEqual(board._ack_gate(db, run), [])
        # Important sin entrega: gate abierto por la rama undelivered.
        seq = _event(db, rid, "note", severity="important")
        self.assertTrue(board._ack_gate_exists(db, run))
        self.assertTrue(board._ack_gate(db, run))
        # Con entrega pendiente sigue abierto; ack-eada cierra.
        db.execute(
            "INSERT INTO deliveries(event_seq,recipient,created_at)"
            " VALUES(?,?,?)", (seq, "ag001", board.now()))
        self.assertTrue(board._ack_gate_exists(db, run))
        db.execute("UPDATE deliveries SET ack_at=?,"
                   " ack_impact='no-afecta'", (board.now(),))
        self.assertFalse(board._ack_gate_exists(db, run))
        self.assertEqual(board._ack_gate(db, run), [])
        db.close()


class Reserve802(unittest.TestCase):
    def test_candidatos_sin_producto(self):
        rows = [{"pattern": f"src/mod{i}/**/*.py", "owner": "ag001",
                 "expires_at": None} for i in range(12000)]
        index = board._reservation_index(rows)
        for pats in ([f"**/*.ext{i}" for i in range(128)],
                     [f"src/mod{i}/**" for i in range(100000, 100128)],
                     [f"src/**/*.ext{i}" for i in range(128)]):
            total = sum(len(board._reservation_candidates(index, p))
                        for p in pats)
            # Antes: 128 x 12000 pares bajo el write-lock.
            self.assertEqual(total, 0, pats[0])

    def test_candidatos_sin_falsos_negativos(self):
        patrones = ["src/**", "src/*.py", "**/*.py", "**/*.kt",
                    "lib/x.py", "src/mod1/file1.py", "*/a.py",
                    "a/b/c", "a/*/c", "a/**/c", "*.py", "src",
                    "docs/*.md", "**/test_*.py", "x?y/z",
                    "src/mod1/**", "**/*.ext3", "src/**/*.py"]
        rows = [{"pattern": p, "owner": "ag001", "expires_at": None}
                for p in patrones]
        index = board._reservation_index(rows)
        for p in patrones:
            cand = {r["pattern"] for r in
                    board._reservation_candidates(index, p)}
            for r in patrones:
                if board._overlap(r, p):
                    self.assertIn(r, cand, f"{r} vs {p}")


class CiLocal801(unittest.TestCase):
    def test_shards_equilibrados_con_pesos_r4(self):
        # El peso caduco de R3 (137) desequilibraba 49,6 vs 135,1.
        self.assertLess(ci_local.peso("test_auditoria_board.py"), 40)
        loads = [sum(ci_local.peso(f)
                     for f in ci_local.shard_files(i, 2))
                 for i in range(2)]
        self.assertLessEqual(max(loads) / min(loads), 1.25, loads)

    def test_presupuesto_cpu_detecta_deriva(self):
        # Con el peso R4, el coste R3 de auditoria_board (137 s)
        # supera el presupuesto: la deriva sale roja, no silenciosa.
        self.assertLess(ci_local.presupuesto_cpu(
            "test_auditoria_board.py"), 137)
        self.assertGreater(ci_local.presupuesto_cpu(
            "test_auditoria_board.py"),
            ci_local.peso("test_auditoria_board.py") * 2)
        self.assertGreaterEqual(ci_local._cpu_hijos(), 0)


if __name__ == "__main__":
    unittest.main()

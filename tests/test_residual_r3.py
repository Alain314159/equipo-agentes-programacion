"""Residuales r3 (803-805): context sin subs, bench 60k, suelo.

803: context sin suscripciones por ramas indexadas (UNION de
seqs con merge y parada al 21 relevante) en vez de escaneo
O(run): equivalencia de semantica con la via general en casos
borde, planes por indice y presupuesto a 60k.
804: bench discriminante a 60k (verdict/answer/context sin
subs/reserve-128) con presupuestos ~2-3x lo medido y muy por
debajo de los valores que destaparon 799/802/803 (verdict
142 ms, reserve-128 1.268 ms, context sin subs 168-192 ms CPU);
minimo de repeticiones, no mediana, para no flakear con la
celda compartida.
805: ipaddress perezoso (fuera del import de cada spawn) sin
romper la canonizacion de hosts; suelo connect medido en el
bench (presupuesto anti-regresion, no discriminante fino).
"""
import json
import os
import re
import sqlite3
import string
import subprocess
import tempfile
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import board  # noqa: E402
import harness  # noqa: E402


def _db(case, mode="auditar"):
    d = harness.tempdir(case, prefix="r3-")
    path = os.path.join(d, "b.db")
    harness.ok(case, board, path, "init", "--objective", "bench",
               "--mode", mode)
    return path, board.connect(path)


def _agent(db, name, topics="[]", files="[]"):
    db.execute(
        "INSERT INTO agents(name,role,topics,files,status,created_at)"
        " VALUES(?,?,?,?,?,?)",
        (name, "worker", topics, files, "active", board.now()))


def _event(db, rid, name, type_="note", status="proposed",
           topics='["otro"]', files='["lib/x.py"]', meta="{}",
           namespace=None, supersedes=None, task_id=None,
           author="autor"):
    cur = db.execute(
        "INSERT INTO events(ts,author,type,severity,summary,detail,"
        "topics,files,status,meta,run_id,namespace,supersedes,task_id)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (board.now(), author, type_, "info", f"caso-{name}", "",
         topics, files, status, meta, rid, namespace, supersedes,
         task_id))
    return cur.lastrowid


def _deliver(db, seq, recipient="sin"):
    db.execute(
        "INSERT INTO deliveries(event_seq,recipient,created_at,"
        "ack_at,ack_impact) VALUES(?,?,?,?,?)",
        (seq, recipient, board.now(), board.now(), "no-afecta"))


def _relevant_seqs(out):
    seccion = out.split("## Decisiones y eventos que te afectan")[1]
    seccion = seccion.split("## Tu buzon")[0]
    return [int(m) for m in re.findall(r"^- #(\d+) ", seccion,
                                       re.MULTILINE)]


def _explicit(*names):
    return json.dumps({"_board": {"recipients": list(names)}})


class ContextSinSubs803(unittest.TestCase):
    def _sintetica(self):
        path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        for name in ("sin", "autor", "ajeno"):
            _agent(db, name)
        _agent(db, "con", topics='["tema"]')
        db.execute(
            "INSERT INTO tasks(id,title,owner,status,created_at,"
            "run_id,files) VALUES(?,?,?,?,?,?,?)",
            ("t1", "tarea uno", "sin", "running", board.now(), rid,
             "[]"))
        s = {}
        db.execute("BEGIN")
        s["entregado"] = _event(db, rid, "entregado")
        _deliver(db, s["entregado"])
        s["explicito"] = _event(db, rid, "explicito",
                                meta=_explicit("sin"))
        s["explicito-ajeno"] = _event(db, rid, "explicito-ajeno",
                                      meta=_explicit("ajeno"))
        s["ajeno-entregado"] = _event(db, rid, "ajeno-entregado",
                                      meta=_explicit("ajeno"))
        _deliver(db, s["ajeno-entregado"])
        s["explicito-string"] = _event(
            db, rid, "explicito-string",
            meta=json.dumps({"_board": {"recipients": "sin"}}))
        _deliver(db, s["explicito-string"])
        s["broadcast"] = _event(db, rid, "broadcast", type_="decision",
                                topics="[]", files="[]")
        s["decision-con-tema"] = _event(db, rid, "decision-con-tema",
                                        type_="decision",
                                        topics='["tema"]', files="[]")
        s["iface-vacia"] = _event(db, rid, "iface-vacia",
                                  type_="interface-change",
                                  topics='[""]', files="[]")
        s["nota-con-tema"] = _event(db, rid, "nota-con-tema",
                                    topics='["tema"]')
        s["rechazado"] = _event(db, rid, "rechazado",
                                status="rejected")
        _deliver(db, s["rechazado"])
        s["superado"] = _event(db, rid, "superado")
        _deliver(db, s["superado"])
        s["superante-ajeno"] = _event(
            db, rid, "superante-ajeno", meta=_explicit("ajeno"),
            supersedes=s["superado"])
        s["resucitado"] = _event(db, rid, "resucitado")
        _deliver(db, s["resucitado"])
        s["superante-rechazado"] = _event(
            db, rid, "superante-rechazado", status="rejected",
            supersedes=s["resucitado"])
        s["en-namespace"] = _event(db, rid, "en-namespace",
                                   namespace="tema")
        _deliver(db, s["en-namespace"])
        s["de-tarea"] = _event(db, rid, "de-tarea", task_id="t1")
        s["vacio-entregado"] = _event(db, rid, "vacio-entregado",
                                     meta=_explicit())
        _deliver(db, s["vacio-entregado"])
        s["meta-rota"] = _event(db, rid, "meta-rota", meta="{roto")
        _deliver(db, s["meta-rota"])
        s["broadcast-ajeno"] = _event(
            db, rid, "broadcast-ajeno", type_="decision",
            topics="[]", files="[]", meta=_explicit("ajeno"))
        db.execute("UPDATE run SET reconciled_seq=?",
                   (max(s.values()),))
        db.execute("COMMIT")
        db.close()
        return path, s

    def test_equivalencia_sin_subs(self):
        path, s = self._sintetica()
        out, rc = board.run_argv(["--db", path, "context", "sin"])
        self.assertEqual(rc, 0, out[:200])
        esperado = [s[k] for k in (
            "entregado", "explicito", "ajeno-entregado", "broadcast",
            "iface-vacia", "resucitado", "vacio-entregado",
            "meta-rota")]
        self.assertEqual(_relevant_seqs(out), esperado, out)
        # Con tarea: el evento de la tarea entra, resto igual.
        out, rc = board.run_argv(
            ["--db", path, "context", "sin", "--task", "t1"])
        self.assertEqual(rc, 0, out[:200])
        self.assertEqual(_relevant_seqs(out),
                         sorted(esperado + [s["de-tarea"]]), out)
        # Con namespace: entra el de ese namespace y los sin
        # namespace; el resto de la lista no cambia.
        out, rc = board.run_argv(
            ["--db", path, "context", "sin", "--namespace", "tema"])
        self.assertEqual(rc, 0, out[:200])
        self.assertEqual(_relevant_seqs(out),
                         sorted(esperado + [s["en-namespace"]]), out)

    def test_recorte_y_delta(self):
        path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        _agent(db, "sin")
        _agent(db, "autor")
        db.execute("BEGIN")
        seqs = []
        for i in range(25):
            seq = _event(db, rid, f"nota{i}")
            _deliver(db, seq)
            seqs.append(seq)
        db.execute("UPDATE run SET reconciled_seq=?", (seqs[-1],))
        db.execute("COMMIT")
        db.close()
        out, rc = board.run_argv(["--db", path, "context", "sin"])
        self.assertEqual(rc, 0, out[:200])
        self.assertEqual(_relevant_seqs(out), seqs[-20:], out)
        self.assertIn("recortados a los ultimos 20", out)
        out, rc = board.run_argv(
            ["--db", path, "context", "sin", "--delta"])
        self.assertEqual(rc, 0, out[:200])
        self.assertEqual(_relevant_seqs(out), seqs[:20], out)
        self.assertIn("delta recortado", out)
        out, rc = board.run_argv(
            ["--db", path, "context", "sin", "--delta"])
        self.assertEqual(rc, 0, out[:200])
        self.assertEqual(_relevant_seqs(out), seqs[20:], out)

    def test_planes_por_indice(self):
        _path, db = _db(self)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        esperado = ["idx_deliveries_recipient_event",
                    "idx_events_recipients_run",
                    "idx_events_run_type_seq",
                    "idx_events_run_type_seq",
                    "idx_events_task"]
        branches = board._context_sin_subs_branches(
            "sin", rid, 0, "t1", "DESC")
        self.assertEqual(len(branches), len(esperado))
        for (sql, params), indice in zip(branches, esperado):
            plan = [r[3] for r in db.execute(
                "EXPLAIN QUERY PLAN " + sql, params)]
            self.assertTrue(any(indice in p for p in plan),
                            (indice, plan))
            self.assertFalse(
                any(p.startswith(("SCAN events", "SCAN deliveries"))
                    for p in plan), plan)
        db.close()

    def test_indices_nuevos_en_pizarra_vieja(self):
        # Pizarra sin los indices 803: connect los crea al migrar
        # (no envenena) y context sin subs sigue funcionando.
        path, s = self._sintetica()
        raw = sqlite3.connect(path)
        raw.execute("DROP INDEX idx_deliveries_recipient_event")
        raw.execute("DROP INDEX idx_events_recipients_run")
        raw.commit()
        raw.close()
        db = board.connect(path)
        indices = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        db.close()
        self.assertIn("idx_deliveries_recipient_event", indices)
        self.assertIn("idx_events_recipients_run", indices)
        out, rc = board.run_argv(["--db", path, "context", "sin"])
        self.assertEqual(rc, 0, out[:200])
        self.assertIn(s["explicito"], _relevant_seqs(out))


class Suelo805(unittest.TestCase):
    def test_urllib_ipaddress_perezosos_y_host_intacto(self):
        scripts = os.path.join(os.path.dirname(__file__), "..",
                               "scripts")
        r = subprocess.run(
            [sys.executable, "-c",
             "import board, sys; print('urllib.parse' in sys.modules,"
             " 'ipaddress' in sys.modules)"],
            cwd=scripts, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False False")
        self.assertEqual(board._canonical_host("127.1"), "127.0.0.1")
        self.assertEqual(board._canonical_host("::1"), "[::1]")
        self.assertTrue(board.valid_http_url("https://example.com/x"))

    def test_codec_percent_equivale_a_urllib(self):
        import urllib.parse
        casos = ["/tmp/a b/c?d#e", "áé ñ", "100%+plus", "a/b:c@d",
                 "~.-_", "%2F%zz%", "a%ff", ""]
        for c in casos:
            for safe in ("/", ""):
                self.assertEqual(board._pct_quote(c, safe=safe),
                                 urllib.parse.quote(c, safe=safe), c)
        for c in casos + ["\ud800x", "\ud800%41"]:
            self.assertEqual(board._pct_unquote(c),
                             urllib.parse.unquote(c), c)
        with self.assertRaises(UnicodeEncodeError):
            board._pct_quote("\ud800x")


class Bench60k804(unittest.TestCase):
    """Sintetica v08/grupo8: 60k eventos, 201 agentes (uno sin
    subs), 100k deliveries, 12k reservas."""

    @classmethod
    def setUpClass(cls):
        cls._case = unittest.TestCase()
        # La sintetica 60k no cabe en un /tmp tmpfs compartido casi lleno
        # (suite final 2026-12-21: database or disk is full): si /tmp tiene
        # poco libre, la db va a un dir del repo con limpieza registrada.
        import shutil as _sh
        if _sh.disk_usage("/tmp").free < 300_000_000:
            d = tempfile.mkdtemp(prefix=".r3bench-", dir=os.getcwd())
            cls._case.addCleanup(_sh.rmtree, d, ignore_errors=True)
        else:
            d = harness.tempdir(cls._case, prefix="r3bench-")
        cls.db = os.path.join(d, "b.db")
        harness.ok(cls._case, board, cls.db, "init",
                   "--objective", "bench", "--mode", "auditar")
        db = board.connect(cls.db)
        rid = db.execute("SELECT run_id FROM run").fetchone()[0]
        now = board.now()
        # Nombres sin tallo numerado: ag000/ag001 colisionan como
        # alias y verdict/answer los rechazarian por autor.
        agentes = ["sin-subs"] + [
            f"w{a}{b}" for a in string.ascii_lowercase
            for b in string.ascii_lowercase][:200]
        topics = json.dumps([f"tema{j}" for j in range(8)])
        db.execute("PRAGMA synchronous=OFF")
        db.execute("BEGIN")
        for i, a in enumerate(agentes):
            _agent(db, a, topics="[]" if i == 0 else topics)
            if i:
                db.executemany(
                    "INSERT INTO agent_topics(agent,topic) VALUES(?,?)",
                    [(a, f"tema{j}") for j in range(8)])
        types = (["finding"] * 20000 + ["question"] * 10000
                 + ["decision"] * 5000 + ["blocker"] * 5000
                 + ["note"] * 20000)
        db.executemany(
            "INSERT INTO events(ts,author,type,severity,summary,"
            "detail,topics,files,status,meta,run_id,location_norm)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            [(now, agentes[1 + i % 200], ty,
              "important" if i % 3 else "info",
              f"resumen evento {i}", "d" * 200, '["otro"]',
              '["lib/x.py"]', "proposed", "{}", rid,
              "x.py:1" if ty == "finding" else None)
             for i, ty in enumerate(types)])
        seen, deliv = set(), []
        for i in range(100000):
            row = ((i % 60000) + 1,
                   agentes[1 + (i // 60000 + i) % 200],
                   now, now, "no-afecta")
            if (row[0], row[1]) not in seen:
                seen.add((row[0], row[1]))
                deliv.append(row)
        db.executemany(
            "INSERT INTO deliveries(event_seq,recipient,created_at,"
            "ack_at,ack_impact) VALUES(?,?,?,?,?)", deliv)
        db.executemany(
            "INSERT INTO reservations(pattern,owner,created_at,"
            "expires_at) VALUES(?,?,?,?)",
            [(f"src/mod{i}/**/*.py", agentes[1 + i % 200], now,
              "2999-01-01T00:00:00.000+00:00") for i in range(12000)])
        db.execute("UPDATE run SET reconciled_seq=60000")
        db.execute("COMMIT")
        db.close()
        # Calienta parser/caches fuera de la medicion.
        board.run_argv(["--db", cls.db, "context", "sin-subs"])

    @classmethod
    def tearDownClass(cls):
        cls._case.doCleanups()

    def _cpu_min(self, fn, reps=3):
        mejor, resultado = None, None
        for _ in range(reps):
            t0 = time.process_time()
            resultado = fn()
            cpu = (time.process_time() - t0) * 1000
            mejor = cpu if mejor is None else min(mejor, cpu)
        return mejor, resultado

    def test_context_sin_subs_60k(self):  # 803 (antes 168-192 ms)
        cpu, (out, rc) = self._cpu_min(
            lambda: board.run_argv(
                ["--db", self.db, "context", "sin-subs"]))
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(len(out), 300, out)
        self.assertLess(cpu, 100, f"context sin subs {cpu:.0f} ms CPU")

    def test_verdict_60k(self):  # 804 (antes 142 ms, 799)
        seqs = iter((2, 3, 4))
        cpu, (out, rc) = self._cpu_min(lambda: board.run_argv(
            ["--db", self.db, "verdict", str(next(seqs)),
             "--by", "sin-subs", "--status", "confirmed",
             "--final-severity", "baja",
             "--reason", "bench razon suficiente",
             "--evidence", "repro: bench 60k de test_residual_r3"]))
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 80, f"verdict {cpu:.0f} ms CPU")

    def test_answer_60k(self):  # 804
        seqs = iter((20002, 20003, 20004))
        cpu, (out, rc) = self._cpu_min(lambda: board.run_argv(
            ["--db", self.db, "answer", str(next(seqs)), "sin-subs",
             "respuesta bench suficiente"]))
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 80, f"answer {cpu:.0f} ms CPU")

    def test_reserve_128_60k(self):  # 804 (antes 1.268 ms, 802)
        # Agente distinto por rep: tope de 256 reservas vivas.
        reps = iter((("sin-subs", 0), ("waa", 1000), ("wab", 2000)))
        def reserva():
            agente, base = next(reps)
            pats = ",".join(f"**/*.ext{base + i}" for i in range(128))
            return board.run_argv(
                ["--db", self.db, "reserve", agente,
                 "--files", pats])
        cpu, (out, rc) = self._cpu_min(reserva)
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 600, f"reserve-128 {cpu:.0f} ms CPU")

    def test_connect_suelo_60k(self):  # 805 (medido ~8-11 ms)
        cpu, _ = self._cpu_min(
            lambda: board.connect(self.db).close(), reps=5)
        self.assertLess(cpu, 50, f"connect {cpu:.0f} ms CPU")


if __name__ == "__main__":
    unittest.main()

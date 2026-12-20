"""Regresion e08 (R3): rendimiento/CI 674-681, 634-638.

Bench de escala con presupuestos CPU: la forma que destapaba los
O(N^2) de v08 (tareas running vivas, muchos eventos/autores,
deliveries, reservas) a mitad de escala. Antes: next-actions
20,6 s CPU y report 28,3 s en la sintetica de 60k eventos; aqui
30k con presupuestos de orden de magnitud (no decimales: la celda
comparte CPU) para que una regresion cuadratica ponga rojo sin
flakiness por ruido.
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import board  # noqa: E402
import harness  # noqa: E402

AGENTES = 100
EVENTOS = 30000


def _sintetica(case):
    d = harness.tempdir(case, prefix="e08-")
    db_path = os.path.join(d, "b.db")
    harness.ok(case, board, db_path, "init", "--objective", "bench",
               "--mode", "arreglar")
    db = board.connect(db_path)
    rid = db.execute("SELECT run_id FROM run").fetchone()[0]
    now = board.now()
    agents = [f"ag{i:03d}" for i in range(AGENTES)]
    topics = sorted(f"tema{j}" for j in range(32))
    db.execute("BEGIN")
    for a in agents:
        db.execute(
            "INSERT INTO agents(name,role,topics,files,status,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (a, "worker", json.dumps(topics), "[]", "active", now))
        db.executemany(
            "INSERT INTO agent_topics(agent,topic) VALUES(?,?)",
            [(a, t) for t in topics])
    statuses = ["pending", "running", "blocked", "review", "done",
                "failed"]
    db.executemany(
        "INSERT INTO tasks(id,title,owner,status,created_at,run_id,"
        "lease_token,lease_expires_at) VALUES(?,?,?,?,?,?,?,?)",
        [(f"t{i}", f"tarea numero {i}", agents[i % AGENTES],
          "running" if i < 625 else statuses[i % len(statuses)],
          now, rid, "tok", "2999-01-01T00:00:00.000+00:00")
         for i in range(2500)])
    types = (["finding"] * 10000 + ["question"] * 5000
             + ["decision"] * 2500 + ["blocker"] * 2500
             + ["note"] * 10000)
    db.executemany(
        "INSERT INTO events(ts,author,type,severity,summary,detail,"
        "topics,files,status,meta,run_id,location_norm)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        [(now, agents[i % AGENTES], ty,
          "important" if i % 3 else "info",
          f"resumen evento {i} de prueba", "d" * 200,
          '["otro"]', '["lib/x.py"]', "proposed", "{}", rid,
          "x.py:1" if ty == "finding" else None)
         for i, ty in enumerate(types)])
    seen = set()
    deliv = []
    for i in range(50000):
        row = ((i % EVENTOS) + 1,
               "ag000" if i < 2500 else agents[1 + i % (AGENTES - 1)],
               now, None if i < 2500 else now,
               "" if i < 2500 else "no-afecta")
        if (row[0], row[1]) not in seen:
            seen.add((row[0], row[1]))
            deliv.append(row)
    db.executemany(
        "INSERT INTO deliveries(event_seq,recipient,created_at,ack_at,"
        "ack_impact) VALUES(?,?,?,?,?)", deliv)
    db.executemany(
        "INSERT INTO reservations(pattern,owner,created_at,expires_at)"
        " VALUES(?,?,?,?)",
        [(f"src/mod{i}/file{i}.py", agents[1 + i % (AGENTES - 1)], now,
          "2999-01-01T00:00:00.000+00:00") for i in range(1000)])
    db.execute("UPDATE run SET reconciled_seq=?", (EVENTOS,))
    db.execute("COMMIT")
    db.close()
    return db_path


class BenchEscalaE08(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._case = unittest.TestCase()
        cls.db = _sintetica(cls._case)
        # Calienta caches de esquema/parser fuera de la medicion.
        board.run_argv(["--db", cls.db, "next-actions"])

    @classmethod
    def tearDownClass(cls):
        cls._case.doCleanups()

    def _cpu(self, *args):
        t0 = time.process_time()
        out, rc = board.run_argv(["--db", self.db, *args])
        return time.process_time() - t0, out, rc

    def test_next_actions_presupuesto(self):  # 674
        cpu, out, rc = self._cpu("next-actions")
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 2.0, f"next-actions {cpu:.2f}s CPU")

    def test_report_presupuesto(self):  # 675
        cpu, out, rc = self._cpu("report")
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 3.0, f"report {cpu:.2f}s CPU")

    def test_context_sin_match_presupuesto(self):  # 677
        cpu, out, rc = self._cpu("context", "ag001")
        self.assertEqual(rc, 0, out[:200])
        self.assertLess(cpu, 1.0, f"context {cpu:.2f}s CPU")

    def test_inbox_acotado_con_centinela(self):  # 677
        cpu, out, rc = self._cpu("inbox", "ag000")
        self.assertEqual(rc, 0, out[:200])
        rows = json.loads(out)
        self.assertEqual(len(rows), board.MAX_INBOX_DEFAULT + 1)
        self.assertTrue(rows[-1]["truncated"])
        self.assertEqual(rows[-1]["total"], 2500)
        self.assertLess(cpu, 1.0, f"inbox {cpu:.2f}s CPU")
        _cpu, out, rc = self._cpu("inbox", "--digest", "ag000")
        self.assertEqual(rc, 0, out[:200])
        digest = json.loads(out)
        self.assertLessEqual(len(digest["important"]),
                             board.MAX_INBOX_DIGEST)
        self.assertTrue(digest["important_truncated"])
        self.assertGreater(digest["important_total"],
                           len(digest["important"]))
        harness.bad(self, board, self.db, "inbox", "ag000",
                    "--limit", "99999", contiene="--limit")

    def test_reserve_glob_presupuesto(self):  # 678
        cpu, out, rc = self._cpu("reserve", "ag000", "--files",
                                 "**/*.kt")
        self.assertNotEqual(rc, 0)  # solapa por semantica directorio
        self.assertLess(cpu, 1.0, f"reserve {cpu:.2f}s CPU")

    def test_texto_gigante_rechazado_rapido(self):  # 681
        cpu, _out, rc = self._cpu("task", "tx", "--title",
                                  "palabra real " * 40000)
        self.assertNotEqual(rc, 0)
        self.assertLess(cpu, 0.5, f"task gigante {cpu:.2f}s CPU")
        cpu, _out, rc = self._cpu("publish", "ag000", "finding",
                                  "palabra real " * 40000)
        self.assertNotEqual(rc, 0)
        self.assertLess(cpu, 0.5, f"publish gigante {cpu:.2f}s CPU")


class RegresionE08(unittest.TestCase):
    def test_parser_cacheado(self):  # 676
        self.assertIs(board.build_parser(), board.build_parser())

    def test_clean_text_cota_y_relleno(self):  # 681
        self.assertFalse(board._clean_text("x" * 70000, 2))
        self.assertTrue(board._clean_text(
            "arregla el indice de entregas pendientes", 2))
        self.assertFalse(board._clean_text("ok ok ok ok ok ok", 2))

    def test_prefiltro_patrones_sin_falsos_negativos(self):  # 678
        patrones = ["src/**", "src/*.py", "**/*.py", "**/*.kt",
                    "lib/x.py", "src/mod1/file1.py", "*/a.py",
                    "a/b/c", "a/*/c", "a/**/c", "*.py", "src",
                    "docs/*.md", "**/test_*.py", "x?y/z"]
        for a in patrones:
            for b in patrones:
                if board.patterns_overlap(a, b):
                    self.assertTrue(
                        board._patterns_may_overlap(a, b),
                        f"falso negativo prefiltro: {a} vs {b}")

    def test_harness_tmpdir_largo_base_corta(self):  # 638
        import tempfile
        from unittest import mock
        largo = "/" + "x" * 80
        with mock.patch.object(tempfile, "gettempdir",
                               return_value=largo):
            self.assertEqual(harness.short_base(), "/tmp")
        with mock.patch.object(tempfile, "gettempdir",
                               return_value="/tmp"):
            self.assertIsNone(harness.short_base())
        with self.assertRaises(ValueError):
            harness.run(["true"], timeout=None)

    def test_corpus_compartido_una_fuente(self):  # 680
        import corpus_secretos
        self.assertGreater(len(corpus_secretos.SECRETOS), 100)
        self.assertGreater(len(corpus_secretos.LIMPIOS), 50)
        # Integracion R3: datos una sola vez en corpus_secretos,
        # ejecutados en bloque_comun contra _escaner (identidad
        # gw/pr); las auditorias no redefinen ni reejecutan corpus.
        with open(os.path.join(os.path.dirname(__file__),
                               "test_escaner_bloque_comun.py"),
                  encoding="utf-8") as fh:
            texto = fh.read()
        self.assertIn("import corpus_secretos", texto)
        self.assertNotIn("SECRETOS = [", texto)
        for nombre in ("test_auditoria_gemini.py",
                       "test_auditoria_pr_review.py"):
            with open(os.path.join(os.path.dirname(__file__), nombre),
                      encoding="utf-8") as fh:
                texto = fh.read()
            self.assertNotIn("SECRETOS = [", texto)
            self.assertNotIn("corpus_secretos", texto)


if __name__ == "__main__":
    unittest.main()

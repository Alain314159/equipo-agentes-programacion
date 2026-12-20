#!/usr/bin/env python3
"""Regresiones fix2-d03 (R2 493-498, 513, 514, 519, 436, 438,
claves duplicadas y æ/œ): identidad board, cotas y huella."""
import ast
import collections
import importlib.util
import json
import os
import sqlite3
import tempfile
import time
import unittest
import sys
sys.path.insert(0, os.path.dirname(__file__))
import harness

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "board_fix2_d03", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
LT = "lease_" + "token"
LTF = "--lease-" + "token"


class H(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        self.run = self.ok("init", "--objective", "probar",
                           "--mode", "arreglar", "--level", "estandar")
        self.ok("agent", "lider", "--role", "lead", "--topics", "todo")
        self.ok("agent", "ana", "--role", "impl", "--topics", "seguridad")
        self.ok("agent", "beto", "--role", "impl", "--topics", "db")

    def runb(self, *args, db=None):
        return board.run_argv(["--db", db or self.db, *args])

    def ok(self, *args, db=None):
        text, code = self.runb(*args, db=db)
        self.assertEqual(code, 0, f"{args}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *args, db=None):
        text, code = self.runb(*args, db=db)
        self.assertNotEqual(code, 0, f"{args} debio fallar: {text}")
        self.assertNotIn("Traceback", text)
        return text

    def sql(self, q, params=(), db=None):
        con = sqlite3.connect(db or self.db)
        try:
            rows = con.execute(q, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()


class AliasTest(H):
    def test_simbolos_moneda_copyright_no_se_descartan(self):
        for alias, target in (("€va", "eva"), ("£ider", "lider"),
                              ("¢lara", "clara"), ("¥an", "yan"),
                              ("©lara", "clara"), ("®osa", "rosa"),
                              ("§ol", "sol"), ("¤na", "ana"),
                              ("⌘na", "ana")):
            self.assertTrue(board._alias_same(alias, target),
                            (alias, target))
        self.assertFalse(board.is_lead(
            {"name": "£ider", "role": "lead"}))
        self.assertFalse(board._alias_same("€va", "va"))

    def test_ae_oe_expanden(self):
        self.assertTrue(board._alias_same("æsop", "aesop"))
        self.assertTrue(board._alias_same("œuvre", "oeuvre"))
        self.assertTrue(board._alias_same("Æsop", "aesop"))
        self.assertFalse(board._alias_same("æna", "ana"))

    def test_sin_claves_duplicadas_ni_constante_duplicada(self):
        with open(os.path.join(ROOT, "scripts", "board.py"),
                  encoding="utf-8") as f:
            src = f.read()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                keys = [k.value for k in node.keys
                        if isinstance(k, ast.Constant)]
                dups = [k for k, v in collections.Counter(keys).items()
                        if v > 1]
                self.assertEqual(dups, [], f"dict linea {node.lineno}")
        assigns = [n for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name)
                           and t.id == "MAX_RESERVE_PATTERNS"
                           for t in n.targets)]
        self.assertEqual(len(assigns), 1)
        self.assertEqual(board.MAX_RESERVE_PATTERNS, 128)


class IdentidadTest(H):
    def test_suscripciones_ajenas_visibles_y_con_puerta_by(self):
        # Mismo rol/estado, topics distintos: warning (494).
        r = self.ok("agent", "ana", "--role", "impl",
                    "--topics", "ui")
        self.assertIn("suscripciones", r["warning"])
        # Con --by no lider sobre otro: rechazado y no cambia.
        self.bad("agent", "ana", "--role", "impl",
                 "--topics", "seguridad", "--by", "beto")
        self.assertEqual(
            json.loads(self.sql(
                "SELECT topics FROM agents WHERE name='ana'")[0][0]),
            ["ui"])
        # Con --by lider si, y re-registro identico sin warning.
        self.ok("agent", "ana", "--role", "impl",
                "--topics", "seguridad", "--by", "lider")
        r = self.ok("agent", "ana", "--role", "impl",
                    "--topics", "seguridad")
        self.assertNotIn("warning", r)

    def test_release_tarea_viva_exige_token_o_lider(self):
        self.ok("task", "t1", "--title", "tarea uno")
        claim = self.ok("claim", "t1", "ana")
        self.ok("reserve", "ana", "--files", "src/a.py",
                "--task", "t1")
        self.bad("release", "ana", "--task", "t1")
        self.bad("release", "ana", "--by", "beto")
        self.bad("release", "ana", "--task", "t1",
                 LTF, "token-falso")
        # La reserva sigue viva tras los intentos.
        self.bad("reserve", "beto", "--files", "src/a.py")
        out = self.ok("release", "ana", "--task", "t1",
                      LTF, claim[LT])
        self.assertEqual(out["released"], 1)
        # Limpieza por lider de agente done con reserva viva.
        self.ok("reserve", "ana", "--files", "src/b.py",
                "--task", "t1")
        self.ok("agent-status", "ana", "done")
        self.bad("release", "ana")
        out = self.ok("release", "ana", "--by", "lider")
        self.assertEqual(out["released"], 1)

    def test_claim_preserva_blocked_y_review(self):
        for tid, estado in (("tb", "blocked"), ("tr", "review")):
            self.ok("task", tid, "--title", "tarea " + tid)
            c = self.ok("claim", tid, "ana")
            self.ok("task-status", tid, estado, "--by", "ana",
                    LTF, c[LT], "--evidence", "evidencia de revision")
            self.sql("UPDATE tasks SET lease_expires_at='2000-01-01'"
                     " WHERE id=?", (tid,))
            r = self.ok("claim", tid, "beto")
            self.assertEqual(r["status"], estado)
            self.assertEqual(self.sql(
                "SELECT status,owner FROM tasks WHERE id=?",
                (tid,))[0], (estado, "beto"))
        self.ok("task", "tp", "--title", "tarea pendiente")
        self.assertEqual(self.ok("claim", "tp", "ana")["status"],
                         "running")

    def test_ack_all_bloqueado_no_oculta_pendiente(self):
        ev = self.ok("publish", "ana", "note", "aviso uno",
                     "--severity", "important", "--to", "beto")
        self.ok("ack", "beto", str(ev["seq"]), "bloqueado")
        r = self.ok("ack-all", "beto", "bloqueado")
        self.assertEqual(r["pending_by_severity"],
                         {"important": 1})
        self.ok("publish", "ana", "note", "aviso dos",
                "--severity", "important", "--to", "beto")
        r = self.ok("ack-all", "beto", "bloqueado",
                    "--include-important")
        self.assertEqual(r["acked_by_severity"]["important"], 1)
        self.assertEqual(r["pending_by_severity"],
                         {"important": 2})
        r = self.ok("ack-all", "beto", "ajusto",
                    "--include-important")
        self.assertEqual(r["pending_by_severity"], {})

    def test_heartbeat_sin_token_con_tarea_viva_ok_false(self):
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("claim", "t1", "ana")
        hb = self.ok("heartbeat", "ana")
        self.assertFalse(hb["ok"])
        self.assertEqual(hb["leases_renewed"], 0)
        self.assertIn("warning", hb)
        hb = self.ok("heartbeat", "beto")  # sin tarea viva
        self.assertTrue(hb["ok"])


class RendimientoTest(H):
    def test_next_actions_acotado_con_conteos(self):
        rid = self.run["run_id"]
        con = sqlite3.connect(self.db)
        con.executemany(
            "INSERT INTO tasks(id,title,status,created_at,run_id)"
            " VALUES(?,?, 'pending','2026-12-20',?)",
            [(f"t{i:04d}", f"tarea {i}", rid) for i in range(150)])
        con.commit(); con.close()
        out = self.ok("next-actions")
        claim = [a for a in out["actions"]
                 if a["action"] == "claim-pending"]
        self.assertEqual(len(claim), 100)
        self.assertEqual(out["action_counts"]["claim-pending"], 150)
        self.assertEqual(out["truncated"]["claim-pending"], 50)

    def test_stuck_ventana_sql(self):
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("claim", "t1", "ana")
        for _ in range(3):
            self.ok("publish", "ana", "note", "mismo aviso repetido")
        out = self.ok("next-actions")
        self.assertTrue(any(a["action"] == "stuck-repeated"
                            for a in out["actions"]))
        rid = self.run["run_id"]
        con = sqlite3.connect(self.db)
        con.executemany(
            "INSERT INTO events(ts,author,type,summary,run_id)"
            " VALUES('2026-12-20','lider','note',?,?)",
            [(f"relleno {i}", rid) for i in range(150)])
        con.commit(); con.close()
        out = self.ok("next-actions")
        self.assertFalse(any(a["action"] == "stuck-repeated"
                             for a in out["actions"]))

    def test_board_state_cotas_sql_y_conteos(self):
        rid = self.run["run_id"]
        con = sqlite3.connect(self.db)
        con.executemany(
            "INSERT INTO tasks(id,title,status,created_at,run_id)"
            " VALUES(?,?, 'pending','2026-12-20',?)",
            [(f"t{i:04d}", f"tarea {i}", rid) for i in range(510)])
        con.executemany(
            "INSERT INTO events(ts,author,type,summary,run_id)"
            " VALUES('2026-12-20','lider','decision',?,?)",
            [(f"decision {i}", rid) for i in range(60)])
        con.commit(); con.close()
        st = self.ok("snapshot", "--json")
        self.assertEqual(len(st["tasks"]), 500)
        self.assertEqual(st["counts"]["tasks"], 510)
        self.assertEqual(len(st["decisions"]), 50)
        self.assertEqual(st["counts"]["decisions"], 60)
        self.assertEqual(st["decisions"][-1]["summary"],
                         "decision 59")

    def test_reserve_indice_primer_segmento(self):
        con = sqlite3.connect(self.db)
        con.executemany(
            "INSERT INTO reservations(pattern,owner,created_at,"
            "expires_at) VALUES(?,?, '2026-12-20',"
            "'2999-01-01T00:00:00+00:00')",
            [(f"dir{i}/**", f"ghost{i}") for i in range(1000)])
        con.commit(); con.close()
        t0 = time.time()
        self.ok("reserve", "ana", "--files",
                ",".join(f"zona{i}/**" for i in range(128)))
        self.assertLess(time.time() - t0, 5)
        # Conflicto mismo prefijo y glob inicial siguen cazados.
        self.bad("reserve", "beto", "--files", "dir7/a.py")
        self.sql("INSERT INTO reservations(pattern,owner,created_at,"
                 "expires_at) VALUES('*/a.py','ghostx','2026-12-20',"
                 "'2999-01-01T00:00:00+00:00')")
        self.bad("reserve", "beto", "--files", "lib/a.py")


class EsquemaFifoTest(H):
    def _problems(self, schema):
        mem = sqlite3.connect(":memory:")
        try:
            mem.executescript(schema)
            for _name, ddl in board.INDEXES:
                mem.execute(ddl)
            return board._schema_problems(mem)
        finally:
            mem.close()

    def test_huella_check_default_collate_notnull_fk_unique(self):
        casos = [
            ("check:", board.SCHEMA.replace(
                "lease_token TEXT, run_id TEXT,"
                " cost_unknown_reason TEXT);",
                "lease_token TEXT, run_id TEXT,"
                " cost_unknown_reason TEXT,"
                " CHECK(status<>'done'));")),
            ("column:events.status", board.SCHEMA.replace(
                "status TEXT NOT NULL DEFAULT 'proposed'",
                "status TEXT NOT NULL DEFAULT 'verified'")),
            ("collate:agents:NOCASE", board.SCHEMA.replace(
                "name TEXT PRIMARY KEY",
                "name TEXT COLLATE NOCASE PRIMARY KEY")),
            ("column:agents.role", board.SCHEMA.replace(
                "role TEXT NOT NULL", "role TEXT")),
            ("fk:deliveries.event_seq", board.SCHEMA.replace(
                "event_seq INTEGER NOT NULL REFERENCES events(seq)",
                "event_seq INTEGER NOT NULL REFERENCES events(seq)"
                " ON DELETE CASCADE")),
            ("unique:events:", board.SCHEMA.replace(
                "summary TEXT NOT NULL", "summary TEXT NOT NULL UNIQUE")),
        ]
        for prefijo, schema in casos:
            self.assertNotEqual(schema, board.SCHEMA, prefijo)
            bad = self._problems(schema)["bad_objects"]
            self.assertTrue(any(b.startswith(prefijo) for b in bad),
                            (prefijo, bad))
        # Variante de migracion legada: no es envenenamiento.
        legado = board.SCHEMA.replace(
            "ts TEXT NOT NULL, run_id TEXT",
            "ts TEXT NOT NULL DEFAULT '', run_id TEXT")
        self.assertEqual(self._problems(legado)["bad_objects"], [])
        self.assertEqual(self._problems(board.SCHEMA)["bad_objects"],
                         [])

    def test_integrity_rechaza_check_envenenado(self):
        con = sqlite3.connect(self.db)
        con.execute("PRAGMA writable_schema=ON")
        con.execute(
            "UPDATE sqlite_master SET sql=replace(sql,"
            "'cost_unknown_reason TEXT)',"
            "'cost_unknown_reason TEXT, CHECK(status<>''done''))')"
            " WHERE type='table' AND name='tasks'")
        con.commit(); con.close()
        text, code = self.runb("integrity")
        self.assertNotEqual(code, 0)
        self.assertIn("check:tasks:", text)

    def test_fifo_rechazado_sin_colgar(self):
        fifo = os.path.join(self.dir, "fifo.db")
        os.mkfifo(fifo)
        self.assertIn("no es un archivo regular",
                      self.bad("snapshot", "--json", db=fifo))
        self.assertIn("no es un archivo regular",
                      self.bad("init", "--objective", "x",
                               "--mode", "arreglar", db=fifo))
        bak = os.path.join(self.dir, "bak.db")
        self.ok("backup", bak)
        self.assertIn("no es un archivo regular",
                      self.bad("restore", fifo, "--yes"))
        self.assertIn("no es un archivo regular",
                      self.bad("restore", bak, "--yes", db=fifo))


if __name__ == "__main__":
    unittest.main()

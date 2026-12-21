#!/usr/bin/env python3
"""Regresiones fix4 f11 restore/serve (findings 758, 761, 763,
765, 767, 769 de r4-v13)."""
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
BOARD_PY = os.path.join(ROOT, "scripts", "board.py")
spec = importlib.util.spec_from_file_location("board_f11", BOARD_PY)
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)


class H(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")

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

    def init(self, db=None):
        self.ok("init", "--objective", "objetivo inicial",
                "--mode", "arreglar", db=db)
        self.ok("agent", "lider", "--role", "lider", db=db)
        self.ok("agent", "ana", "--role", "impl", db=db)

    def backup(self, name="bak.db", db=None):
        path = os.path.join(self.dir, name)
        self.ok("backup", path, db=db)
        return path

    def sql(self, query, db=None, params=()):
        con = sqlite3.connect(db or self.db)
        try:
            rows = con.execute(query, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def integrity(self, db=None):
        text, code = self.runb("integrity", db=db)
        self.assertNotIn("Traceback", text)
        return code, json.loads(text)


class WatchRestoreTest(H):
    def _watch(self):
        proc = subprocess.Popen(
            [sys.executable, BOARD_PY, "--db", self.db, "watch",
             "--seconds", "60"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        lineas = []
        hilo = threading.Thread(
            target=lambda: lineas.extend(proc.stdout), daemon=True)
        hilo.start()
        self.addCleanup(lambda: proc.poll() is None
                        and proc.terminate())
        return proc, lineas

    def _wait(self, lineas, needle, timeout=20):
        limite = time.time() + timeout
        while time.time() < limite:
            if any(needle in ln for ln in lineas):
                return True
            time.sleep(0.05)
        return False

    def test_758_watch_restore_inplace_mismo_run(self):
        self.init()
        self.ok("publish", "ana", "note", "uno")
        bak = self.backup()
        for i in (2, 3, 4):
            self.ok("publish", "ana", "note", f"evento {i}")
        proc, lineas = self._watch()
        self.assertTrue(self._wait(lineas, "evento 4"), lineas)
        inodo = os.stat(self.db).st_ino
        # Restore in-place: mismo inodo y mismo run, seq regresa.
        self.ok("restore", bak, "--yes")
        self.assertEqual(os.stat(self.db).st_ino, inodo)
        self.ok("publish", "ana", "note", "despues-restore")
        self.assertTrue(self._wait(lineas, "board-replaced"), lineas)
        self.assertTrue(self._wait(lineas, "despues-restore"),
                        lineas)
        proc.terminate()
        proc.wait(timeout=10)

    def test_767_watch_reemplazo_ajeno_sale_a_los_10s(self):
        self.init()
        self.ok("publish", "ana", "note", "antes")
        proc, lineas = self._watch()
        self.assertTrue(self._wait(lineas, "antes"), lineas)
        ajena = os.path.join(self.dir, "ajena.db")
        con = sqlite3.connect(ajena)
        con.execute("CREATE TABLE foo(x)")
        con.commit()
        con.close()
        os.replace(ajena, self.db)
        # Sin --seconds util (60): el corte de 10 s manda.
        rc = proc.wait(timeout=30)
        self.assertNotEqual(rc, 0)
        self.assertTrue(any("board-unavailable" in ln
                            for ln in lineas), lineas)
        err = proc.stderr.read()
        self.assertNotIn("Traceback", err)
        self.assertIn("10 s", err)


class SchemaDataTest(H):
    def _rebuild_events(self, path, author_fk, task_fk):
        con = sqlite3.connect(path)
        try:
            sql = con.execute(
                "SELECT sql FROM sqlite_master WHERE type='table'"
                " AND name='events'").fetchone()[0]
            sql = sql.replace(
                "author TEXT NOT NULL REFERENCES agents(name)",
                f"author TEXT NOT NULL REFERENCES agents(name)"
                f" {author_fk}")
            sql = sql.replace(
                "task_id TEXT REFERENCES tasks(id)",
                f"task_id TEXT REFERENCES tasks(id) {task_fk}")
            cols = [r[1] for r in con.execute(
                "PRAGMA table_info(events)")]
            collist = ",".join(cols)
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("PRAGMA legacy_alter_table=ON")
            con.execute("ALTER TABLE events RENAME TO events_old")
            con.execute(sql)
            con.execute(f"INSERT INTO events({collist})"
                        f" SELECT {collist} FROM events_old")
            con.execute("DROP TABLE events_old")
            con.commit()
        finally:
            con.close()

    def test_761_fk_deferrable_no_enmascarada(self):
        self.init()
        self.ok("publish", "ana", "note", "hola")
        bak = self.backup()
        # Una FK DEFERRABLE + otra NOT DEFERRABLE: antes la regex
        # de tabla entera lo daba por bueno.
        path = os.path.join(self.dir, "defer.db")
        shutil.copyfile(bak, path)
        self._rebuild_events(path, "DEFERRABLE INITIALLY DEFERRED",
                             "NOT DEFERRABLE")
        code, result = self.integrity(db=path)
        self.assertNotEqual(code, 0)
        self.assertIn("fk-deferrable:events", result["bad_objects"])
        self.bad("snapshot", "--json", db=path)
        # Solo NOT DEFERRABLE: esquema valido, migra indices.
        path2 = os.path.join(self.dir, "nodefer.db")
        shutil.copyfile(bak, path2)
        self._rebuild_events(path2, "NOT DEFERRABLE",
                             "NOT DEFERRABLE")
        self.ok("snapshot", "--json", db=path2)
        code, result = self.integrity(db=path2)
        self.assertEqual(code, 0, result)

    def test_763_sequence_corrupta_sin_traceback(self):
        self.init()
        self.ok("publish", "ana", "note", "hola")
        bak = self.backup()
        casos = [
            ("nula", "UPDATE sqlite_sequence SET seq=NULL"
                     " WHERE name='events'"),
            ("texto", "UPDATE sqlite_sequence SET seq='texto'"
                      " WHERE name='events'"),
            ("real", "UPDATE sqlite_sequence SET seq=1.5"
                     " WHERE name='events'"),
            ("negativa", "UPDATE sqlite_sequence SET seq=-1"
                         " WHERE name='events'"),
            ("cero-con-filas",
             "UPDATE sqlite_sequence SET seq=0 WHERE name='events'"),
            ("duplicada",
             "INSERT INTO sqlite_sequence(name,seq)"
             " VALUES('events',99)"),
            ("ajena", "INSERT INTO sqlite_sequence(name,seq)"
                      " VALUES('otra',5)"),
            ("sin-fila", "DELETE FROM sqlite_sequence"
                         " WHERE name='events'"),
        ]
        for name, query in casos:
            path = os.path.join(self.dir, name + ".db")
            shutil.copyfile(bak, path)
            self.sql(query, db=path)
            code, result = self.integrity(db=path)
            self.assertNotEqual(code, 0, name)
            self.assertTrue(
                any("sequence" in p
                    for p in result["data_problems"]),
                (name, result["data_problems"]))
            self.bad("snapshot", "--json", db=path)
            self.bad("restore", path, "--yes")
        # seq=0 con tabla vacia es estado legado real: integra.
        path = os.path.join(self.dir, "cero-vacia.db")
        shutil.copyfile(bak, path)
        self.sql("INSERT OR REPLACE INTO sqlite_sequence(name,seq)"
                 " VALUES('usage',0)", db=path)
        code, result = self.integrity(db=path)
        self.assertEqual(code, 0, result)

    def test_769_data_problems_referencias_y_formatos(self):
        self.init()
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("task", "t2", "--title", "tarea dos")
        self.ok("publish", "ana", "note", "hola importante",
                "--severity", "important", "--to", "ana")
        bak = self.backup()
        casos = [
            ("run-fantasma",
             "UPDATE events SET run_id='fantasma'"),
            ("depends-fantasma",
             "UPDATE tasks SET depends_on='[\"no-existe\"]'"
             " WHERE id='t1'"),
            ("depends-ciclo",
             "UPDATE tasks SET depends_on='[\"t2\"]' WHERE id='t1';"
             "UPDATE tasks SET depends_on='[\"t1\"]' WHERE id='t2'"),
            ("parent-self",
             "UPDATE tasks SET parent_id=id WHERE id='t1'"),
            ("topics-enteros",
             "UPDATE events SET topics='[1,2]'"),
            ("token-hash",
             "UPDATE agents SET token_hash='zz' WHERE name='ana'"),
            ("ts-ayer", "UPDATE events SET ts='ayer'"),
            ("ack-impacto",
             "UPDATE deliveries SET ack_impact='inventado'"),
        ]
        for name, query in casos:
            path = os.path.join(self.dir, name + ".db")
            shutil.copyfile(bak, path)
            for stmt in query.split(";"):
                if stmt.strip():
                    self.sql(stmt, db=path)
            code, result = self.integrity(db=path)
            self.assertNotEqual(code, 0, name)
            self.assertTrue(result["data_problems"],
                            (name, result))
            self.bad("backup", os.path.join(self.dir, name + ".bak"),
                     db=path)
        # run_id de un run anterior (ts previo al vigente) es
        # historia legitima, no fantasma.
        path = os.path.join(self.dir, "run-viejo.db")
        shutil.copyfile(bak, path)
        self.sql("UPDATE events SET run_id='viejo', hash=NULL,"
                 " prev_hash=NULL,"
                 " ts='2000-01-01T00:00:00+00:00'", db=path)
        code, result = self.integrity(db=path)
        self.assertEqual(code, 0, result)


class LegacyCompatTest(H):
    def _legacy_board(self, path):
        """Pizarra uv0 con vocabulario/autores pre-migracion."""
        self.init(db=path)
        self.ok("publish", "ana", "finding", "fallo legado",
                "--meta", '{"location":"a.py:1","severity":"alta",'
                          '"scenario":"escenario real del fallo",'
                          '"evidence":"evidencia real del fallo",'
                          '"fix":"arreglo real del fallo",'
                          '"check":"comprobacion real del fallo"}',
                db=path)
        run_id = self.sql("SELECT run_id FROM run WHERE id=1",
                          db=path)[0][0]
        con = sqlite3.connect(path)
        try:
            ins = ("INSERT INTO events(ts,author,type,severity,"
                   "confidence,summary,status,meta,run_id)"
                   " VALUES('2026-01-01T00:00:00+00:00',?,?,?,?,"
                   "?,?,?,?)")
            con.execute(ins, ("fantasma-legado", "note", "info",
                              "confirmed", "arreglado legado",
                              "proposed", "{}", run_id))
            con.execute(ins, ("fantasma-legado", "fix", "info",
                              "supported", "fix legado",
                              "proposed", "{}", run_id))
            con.execute(ins, ("ana", "blocked", "important",
                              "suspected", "bloqueado legado",
                              "proposed", "{}", run_id))
            # Verified pre-verdicts con veredicto en meta.
            con.execute(
                "UPDATE events SET status='verified', meta=?"
                " WHERE type='finding'",
                (json.dumps({
                    "location": "a.py:1", "severity": "alta",
                    "verdict": "confirmed",
                    "verifier": "verificador-legado",
                    "verdict_at": "2026-01-02T00:00:00+00:00",
                    "verdict_reason": "probado en codigo legado",
                    "final_severity": "media"}),))
            # Verified sin nada que lo sostenga: a proposed.
            con.execute(ins, ("ana", "claim", "info", "suspected",
                              "claim verificado sin veredicto",
                              "verified", "{}", run_id))
            con.execute("PRAGMA user_version=0")
            con.commit()
        finally:
            con.close()

    def test_765_legado_migra_integro_y_respalda(self):
        legacy = os.path.join(self.dir, "legada.db")
        self._legacy_board(legacy)
        code, result = self.integrity(db=legacy)
        self.assertNotEqual(code, 0)
        self.assertTrue(result["data_problems"], result)
        self.ok("snapshot", "--json", db=legacy)
        code, result = self.integrity(db=legacy)
        self.assertEqual(code, 0, result)
        self.ok("backup", os.path.join(self.dir, "legada.bak"),
                db=legacy)
        # Mapeos y sintesis verificables.
        self.assertEqual(
            self.sql("SELECT confidence FROM events"
                     " WHERE summary='arreglado legado'",
                     db=legacy), [("verified",)])
        self.assertEqual(
            self.sql("SELECT type,confidence FROM events"
                     " WHERE summary='fix legado'", db=legacy),
            [("delivery", "suspected")])
        self.assertEqual(
            self.sql("SELECT type FROM events"
                     " WHERE summary='bloqueado legado'",
                     db=legacy), [("blocker",)])
        self.assertEqual(
            self.sql("SELECT by_agent,status,final_severity"
                     " FROM verdicts", db=legacy),
            [("verificador-legado", "confirmed", "media")])
        self.assertEqual(
            self.sql("SELECT status FROM events WHERE type='claim'",
                     db=legacy), [("proposed",)])
        self.assertEqual(
            self.sql("SELECT role,status FROM agents"
                     " WHERE name='fantasma-legado'", db=legacy),
            [("legado", "done")])

    def test_765_restore_desde_backup_legado(self):
        legacy = os.path.join(self.dir, "legada.db")
        self._legacy_board(legacy)
        self.init()
        out = self.ok("restore", legacy, "--yes")
        self.assertTrue(out["integrity"]["ok"], out)
        code, result = self.integrity()
        self.assertEqual(code, 0, result)

    def test_765_uv2_sin_cost_unknown_reason_migra(self):
        self.init()
        self.ok("publish", "ana", "note", "hola")
        bak = self.backup()
        path = os.path.join(self.dir, "uv2.db")
        shutil.copyfile(bak, path)
        self.sql("ALTER TABLE run DROP COLUMN cost_unknown_reason",
                 db=path)
        self.sql("PRAGMA user_version=2", db=path)
        self.ok("snapshot", "--json", db=path)
        code, result = self.integrity(db=path)
        self.assertEqual(code, 0, result)
        self.ok("backup", os.path.join(self.dir, "uv2.bak"), db=path)

    def test_765_actual_corrupta_no_se_lava(self):
        # uv actual con confidence legada: corrupcion, no legado.
        self.init()
        self.ok("publish", "ana", "note", "hola")
        self.sql("UPDATE events SET confidence='confirmed'")
        self.ok("snapshot", "--json")
        code, result = self.integrity()
        self.assertNotEqual(code, 0)
        self.assertTrue(result["data_problems"], result)


if __name__ == "__main__":
    unittest.main()

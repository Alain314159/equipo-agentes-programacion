#!/usr/bin/env python3
"""Regresiones c05: restore/backup/integrity/serve/batch de board.py.

Cubre z37 (restore desastre, huella, backup propia db, pisar
escrituras), z39 (write_txn BaseException, :memory:), z38/z21
(abreviatura --d, surrogate, socket ajeno, argv sin cota, timeout
vs cola, utf8), z42 (marker symlink), z23 (integrity legado
honesta) y z40 parte board (--help rc).
"""
import importlib.util
import json
import os
import select
import shutil
import socket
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
spec = importlib.util.spec_from_file_location("board_c05", BOARD_PY)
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


class RestoreDesastreTest(H):
    def test_restore_sobre_corrupta_ausente_vacia_e_incompleta(self):
        self.init()
        self.ok("publish", "ana", "note", "antes del backup")
        bak = self.backup()
        self.ok("publish", "ana", "note", "despues del backup")
        # Corrupta (bytes no-SQLite) con sidecars sueltos.
        with open(self.db, "wb") as f:
            f.write(b"esto no es sqlite" * 50)
        for suf in ("-wal", "-shm"):
            with open(self.db + suf, "wb") as f:
                f.write(b"basura")
        out = self.ok("restore", bak, "--yes")
        self.assertEqual(out["target_kind"], "corrupt")
        self.assertTrue(out["integrity"]["ok"])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM events")[0][0], 1)
        # Ausente con marcador: snapshot no renace, restore si.
        os.unlink(self.db)
        self.bad("snapshot", "--json")
        out = self.ok("restore", bak, "--yes")
        self.assertEqual(out["target_kind"], "absent")
        # Vaciada a 0 bytes.
        open(self.db, "wb").close()
        out = self.ok("restore", bak, "--yes")
        self.assertEqual(out["target_kind"], "empty")
        # Incompleta uv3 sin verdicts.
        self.sql("DROP TABLE verdicts")
        out = self.ok("restore", bak, "--yes")
        self.assertTrue(out["integrity"]["ok"])
        self.assertEqual(self.ok("integrity")["ok"], True)
        # Sin tmp/marcador huerfano del restore.
        self.assertEqual(
            [f for f in os.listdir(self.dir) if ".restore-" in f], [])

    def test_restore_destino_ajena_sana_y_futura_rechazados(self):
        self.init()
        bak = self.backup()
        ajena = os.path.join(self.dir, "ajena.db")
        con = sqlite3.connect(ajena)
        con.execute("CREATE TABLE foo(x)")
        con.execute("INSERT INTO foo VALUES(1)")
        con.commit(); con.close()
        self.bad("restore", bak, "--yes", db=ajena)
        self.assertEqual(self.sql("SELECT x FROM foo", db=ajena), [(1,)])
        futura = os.path.join(self.dir, "futura.db")
        shutil.copyfile(bak, futura)
        self.sql("PRAGMA user_version=99", db=futura)
        self.bad("restore", bak, "--yes", db=futura)

    def test_restore_no_pisa_escrituras_durante_validacion(self):
        self.init()
        bak = self.backup()
        real_connect = board.connect
        fired = []

        def connect_con_escritor(path, *args, **kwargs):
            db = real_connect(path, *args, **kwargs)
            if ".restore-" in str(path) and not fired:
                fired.append(True)
                con = sqlite3.connect(self.db)
                con.execute("UPDATE run SET objective='escritor-durante'")
                con.commit(); con.close()
            return db

        board.connect = connect_con_escritor
        try:
            text = self.bad("restore", bak, "--yes")
        finally:
            board.connect = real_connect
        self.assertIn("escrituras confirmadas", text)
        self.assertEqual(
            self.sql("SELECT objective FROM run")[0][0],
            "escritor-durante")

    def test_restore_origen_mismo_archivo_symlink_hardlink(self):
        self.init()
        link = os.path.join(self.dir, "link.db")
        os.symlink(self.db, link)
        self.bad("restore", link, "--yes")
        hard = os.path.join(self.dir, "hard.db")
        os.link(self.db, hard)
        self.bad("restore", hard, "--yes")
        self.bad("restore", self.db + "-wal", "--yes")


class HuellaEsquemaTest(H):
    def _variante(self, name, ddl):
        bak = self.backup(name + "-src.db")
        path = os.path.join(self.dir, name + ".db")
        shutil.copyfile(bak, path)
        con = sqlite3.connect(path)
        con.executescript(ddl)
        con.commit(); con.close()
        return path

    def test_trigger_tabla_vista_extra_rechazados(self):
        self.init()
        for name, ddl in (
                ("trig", "CREATE TRIGGER trg AFTER INSERT ON events"
                         " BEGIN DELETE FROM tasks; END"),
                ("extra", "CREATE TABLE extra_secreta(x)"),
                ("vista", "CREATE VIEW v AS SELECT * FROM events"),
                ("columna", "ALTER TABLE events ADD COLUMN secreta TEXT"),
                ("indice", "CREATE INDEX idx_extra ON events(summary)")):
            path = self._variante(name, ddl)
            text, code = self.runb("integrity", db=path)
            self.assertNotEqual(code, 0, name)
            self.assertFalse(json.loads(text)["ok"], name)
            self.bad("restore", path, "--yes")
            self.bad("snapshot", "--json", db=path)

    def test_indice_unico_degradado_rechazado(self):
        self.init()
        path = self._variante(
            "deg", "DROP INDEX idx_deliveries_unique;"
                   "CREATE INDEX idx_deliveries_unique"
                   " ON deliveries(recipient)")
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        result = json.loads(text)
        self.assertIn("idx_deliveries_unique",
                      " ".join(result["bad_objects"]))
        self.bad("restore", path, "--yes")

    def test_indice_ausente_es_hueco_migrable_listado(self):
        self.init()
        path = self._variante("sinidx", "DROP INDEX idx_events_task")
        result = self.ok("integrity", db=path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["missing_indexes"], ["idx_events_task"])
        self.ok("snapshot", "--json", db=path)  # lo recrea al abrir


class BackupTest(H):
    def test_backup_sobre_propia_db_wal_shm_marcador_y_alias(self):
        self.init()
        for dest in (self.db, self.db + "-wal", self.db + "-shm",
                     board._marker_path(self.db),
                     os.path.join(self.dir, ".", "board.db")):
            self.bad("backup", dest, "--force")
        link = os.path.join(self.dir, "link.db")
        os.symlink(self.db, link)
        self.bad("backup", link, "--force")
        hard = os.path.join(self.dir, "hard.db")
        os.link(self.db, hard)
        self.bad("backup", hard, "--force")
        self.assertEqual(self.ok("integrity")["ok"], True)

    def test_backup_sin_force_no_pisa_destino_creado_durante(self):
        self.init()
        dest = os.path.join(self.dir, "dest.db")
        real_connect = board.connect

        def connect_con_sentinel(path, *args, **kwargs):
            db = real_connect(path, *args, **kwargs)
            if kwargs.get("read_only") and ".tmp-" in str(path):
                with open(dest, "w") as f:
                    f.write("sentinel")
            return db

        board.connect = connect_con_sentinel
        try:
            self.bad("backup", dest)
        finally:
            board.connect = real_connect
        with open(dest) as f:
            self.assertEqual(f.read(), "sentinel")

    def test_backup_conserva_permisos_0600(self):
        self.init()
        os.chmod(self.db, 0o600)
        bak = self.backup()
        self.assertEqual(os.stat(bak).st_mode & 0o777, 0o600)
        self.ok("backup", bak, "--force")
        self.assertEqual(os.stat(bak).st_mode & 0o777, 0o600)


class LegadoIntegrityTest(H):
    def test_uv1_sin_owner_integrity_honesta_y_migra(self):
        self.init()
        bak = self.backup()
        leg = os.path.join(self.dir, "leg.db")
        shutil.copyfile(bak, leg)
        con = sqlite3.connect(leg)
        # Legado uv1: sin columna owner ni indices sobre ella
        # (incluidos los de rendimiento e08).
        for (idx,) in con.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
                " AND tbl_name='tasks' AND sql LIKE '%owner%'").fetchall():
            con.execute(f"DROP INDEX {idx}")
        con.execute("ALTER TABLE tasks DROP COLUMN owner")
        con.execute("PRAGMA user_version=1")
        con.commit(); con.close()
        result = self.ok("integrity", db=leg)
        self.assertTrue(result["ok"])
        self.assertTrue(result["migrable"])
        self.assertEqual(result["missing_columns"],
                         {"tasks": ["owner"]})
        self.ok("snapshot", "--json", db=leg)  # migra de verdad
        self.assertEqual(
            self.sql("PRAGMA user_version", db=leg)[0][0], 5)

    def test_uv2_huecos_listados_no_borrados(self):
        self.init()
        bak = self.backup()
        leg = os.path.join(self.dir, "leg2.db")
        shutil.copyfile(bak, leg)
        con = sqlite3.connect(leg)
        for idx in ("idx_events_location", "idx_usage_run",
                    "idx_events_finding_locnull",
                    "idx_usage_idempotency",
                    "idx_usage_run_agent", "idx_usage_task",
                    "idx_tasks_ready", "idx_tasks_lease"):
            con.execute(f"DROP INDEX IF EXISTS {idx}")
        for tabla, col in (("run", "close_history"),
                           ("run", "modes_visited"),
                           ("run", "reconciled_seq"),
                           ("run", "state_version"),
                           ("events", "location_norm"),
                           ("usage", "run_id"),
                           ("agents", "backfill_from_seq"),
                           ("agent_topics", "since_seq"),
                           ("agent_files", "since_seq")):
            con.execute(f"ALTER TABLE {tabla} DROP COLUMN {col}")
        for _t in ("task_deps", "task_attempts", "artifacts",
                   "run_limites"):
            con.execute(f"DROP TABLE IF EXISTS {_t}")
        con.execute("PRAGMA user_version=2")
        con.commit(); con.close()
        result = self.ok("integrity", db=leg)
        self.assertTrue(result["ok"])
        self.assertIn("state_version",
                      result["missing_columns"]["run"])
        self.assertEqual(sorted(result["missing_indexes"]),
                         ["idx_artifacts_sha", "idx_artifacts_task",
                          "idx_attempts_run_vivo",
                          "idx_attempts_task", "idx_attempts_token",
                          "idx_events_finding_locnull",
                          "idx_events_location", "idx_task_deps_dep",
                          "idx_tasks_lease", "idx_tasks_ready",
                          "idx_usage_idempotency", "idx_usage_run",
                          "idx_usage_run_agent", "idx_usage_task"])

    def test_uv0_sin_tablas_nuevas_ok_migrable(self):
        self.init()
        bak = self.backup()
        leg = os.path.join(self.dir, "leg0.db")
        shutil.copyfile(bak, leg)
        con = sqlite3.connect(leg)
        con.execute("DROP TABLE verdicts")
        con.execute("PRAGMA user_version=0")
        con.commit(); con.close()
        result = self.ok("integrity", db=leg)
        self.assertTrue(result["ok"])
        self.assertEqual(result["missing_tables"], ["verdicts"])


class WriteTxnYMarkerTest(H):
    def test_write_txn_systemexit_y_keyboardinterrupt_rollback(self):
        self.init()
        conn = board.connect(self.db)
        try:
            for exc in (SystemExit("gate"), KeyboardInterrupt()):
                with self.assertRaises(type(exc)):
                    with board.write_txn(conn):
                        conn.execute(
                            "INSERT INTO agents(name,role,created_at)"
                            " VALUES('fantasma','x','2026-01-01')")
                        raise exc
                self.assertFalse(conn.in_transaction)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM agents"
                             " WHERE name='fantasma'").fetchone()[0], 0)
            with board.write_txn(conn):  # la conexion sigue usable
                conn.execute(
                    "INSERT INTO agents(name,role,created_at)"
                    " VALUES('real','x','2026-01-01')")
        finally:
            conn.close()

    def test_marker_symlink_no_trunca_victima(self):
        self.init()
        bak = self.backup()
        victim = os.path.join(self.dir, "victim.txt")
        with open(victim, "w") as f:
            f.write("VICTIM-ORIGINAL")
        marker = board._marker_path(self.db)
        os.unlink(marker)
        os.symlink(victim, marker)
        self.ok("restore", bak, "--yes")
        with open(victim) as f:
            self.assertEqual(f.read(), "VICTIM-ORIGINAL")
        self.assertFalse(os.path.islink(marker))
        # Colgante en init: no crea la victima.
        otra = os.path.join(self.dir, "otra.db")
        victim2 = os.path.join(self.dir, "victim2.txt")
        os.symlink(victim2, board._marker_path(otra))
        self.ok("init", "--objective", "x", "--mode", "crear", db=otra)
        self.assertFalse(os.path.exists(victim2))

    def test_db_vacia_y_memory_rechazadas(self):
        for path in ("", ":memory:"):
            text, code = board.run_argv(
                ["--db", path, "init", "--objective", "x",
                 "--mode", "crear"])
            self.assertNotEqual(code, 0, path)
            self.assertIn(":memory:", text)


class NestedServeBatchTest(H):
    def cli(self, *args, db=None, inp=None):
        return subprocess.run(
            [sys.executable, BOARD_PY, "--db", db or self.db, *args],
            input=inp, capture_output=True, timeout=60)

    def test_help_rc_cero_y_sin_abreviaturas(self):
        r = subprocess.run([sys.executable, BOARD_PY, "--help"],
                           capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.init()
        text, code = self.runb("inbox", "--help")
        self.assertEqual(code, 0)
        self.bad("publish", "ana", "note", "hola", "--top", "x")
        r = self.cli("batch", inp=b'{"argv":["--help"]}\n')
        resp = json.loads(r.stdout.decode().strip())
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["code"], 0)

    def test_validate_nested_cotas_surrogate_y_globales(self):
        for argv in (["--d", "otra.db", "publish", "ana", "note", "x"],
                     ["--db=otra.db", "snapshot"],
                     ["--s", "x.sock"],
                     ["serve", "--socket", "x.sock"],
                     ["inbox", "\ud800x"],
                     ["publish", "ana", "note", "hola"]
                     + ["--topics", "t"] * 200,
                     ["publish", "ana", "note", "x" * 300000]):
            with self.assertRaises(ValueError, msg=str(argv)[:60]):
                board._validate_nested(argv, "batch")
        # Literal --db tras el comando no es override global.
        board._validate_nested(
            ["publish", "ana", "note", "hola", "--detail=--db"],
            "batch")

    def test_batch_abreviatura_surrogate_utf8_y_sigue_vivo(self):
        self.init()
        otra = os.path.join(self.dir, "otra.db")
        self.init(db=otra)
        lines = [
            {"argv": ["--d", otra, "publish", "ana", "note",
                      "en otra db"]},
            {"argv": ["--d", otra, "serve", "--s",
                      os.path.join(self.dir, "x.sock")]},
            {"argv": ["inbox", "\ud800x"]},
            {"argv": ["publish", "ana", "note", "en la servida"]},
        ]
        inp = ("\n".join(json.dumps(x) for x in lines) + "\n").encode()
        inp += b'{"argv":["publish","ana","note","bad\xffutf"]}\n'
        inp += b'{"argv":["snapshot","--json"]}\n'
        r = self.cli("batch", inp=inp)
        resps = [json.loads(ln) for ln in r.stdout.decode().splitlines()]
        self.assertEqual([x["ok"] for x in resps],
                         [False, False, False, True, False, True])
        self.assertEqual(
            self.sql("SELECT summary FROM events", db=otra), [])
        self.assertEqual(
            self.sql("SELECT summary FROM events"),
            [("en la servida",)])

    def _serve(self, sock, db=None):
        proc = subprocess.Popen(
            [sys.executable, BOARD_PY, "--db", db or self.db,
             "serve", "--socket", sock],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def _matar():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        self.addCleanup(_matar)
        # Banner con timeout: readline pelado colgaba hasta el
        # timeout de CI si serve no imprimia (seq 492).
        listos, _, _ = select.select([proc.stdout], [], [], 15)
        self.assertTrue(listos, "serve no imprimio banner en 15 s")
        banner = proc.stdout.readline()
        self.assertIn('"ok": true', banner)
        return proc

    def _req(self, sock, obj):
        with socket.socket(socket.AF_UNIX) as sk:
            sk.settimeout(15)
            sk.connect(sock)
            sk.sendall((json.dumps(obj) + "\n").encode())
            data = b""
            while not data.endswith(b"\n"):
                chunk = sk.recv(65536)
                if not chunk:
                    break
                data += chunk
        return json.loads(data.decode())

    def test_serve_abreviatura_surrogate_y_socket_ajeno(self):
        self.init()
        otra = os.path.join(self.dir, "otra.db")
        self.init(db=otra)
        sock = os.path.join(self.dir, "s.sock")
        proc = self._serve(sock)
        try:
            self.assertEqual(os.stat(sock).st_mode & 0o777, 0o600)
            resp = self._req(sock, {"argv": ["--d", otra, "publish",
                                             "ana", "note", "en otra"]})
            self.assertFalse(resp["ok"])
            resp = self._req(sock, {"argv": ["inbox", "\ud800x"]})
            self.assertFalse(resp["ok"])
            resp = self._req(sock, {"argv": ["publish", "ana", "note",
                                             "via serve"]})
            self.assertTrue(resp["ok"], resp)
            # Otro serve ocupa la ruta: al cerrar el primero, el
            # socket del segundo sobrevive y sigue respondiendo.
            os.unlink(sock)
            proc2 = self._serve(sock, db=otra)
            try:
                proc.terminate()
                self.assertEqual(proc.wait(timeout=15), 0)
                self.assertTrue(os.path.exists(sock))
                resp = self._req(sock, {"argv": ["snapshot", "--json"]})
                self.assertTrue(resp["ok"], resp)
            finally:
                proc2.terminate()
                proc2.wait(timeout=15)
            self.assertFalse(os.path.exists(sock))
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)
        self.assertEqual(self.sql("SELECT summary FROM events", db=otra),
                         [])

    def test_socket_client_respuesta_malformada_sin_traceback(self):
        sock = os.path.join(self.dir, "fake.sock")
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(sock)
        srv.listen(1)

        def fake():
            conn, _ = srv.accept()
            conn.recv(65536)
            conn.sendall(b"{}\n")
            conn.close()
            srv.close()

        t = threading.Thread(target=fake, daemon=True)
        t.start()
        with self.assertRaises(SystemExit) as ctx:
            board.socket_client(sock, ["snapshot"])
        self.assertIn("respuesta de socket invalida", str(ctx.exception))
        t.join(timeout=5)

    def test_timeout_cliente_mayor_que_cola_servidor(self):
        self.assertGreater(board.SOCKET_CLIENT_TIMEOUT,
                           board.SERVE_QUEUE_TIMEOUT)
        self.assertGreater(board.SERVE_MAX_HANDLERS, 0)
        self.assertGreater(board.SERVE_READ_TIMEOUT, 0)


class Fix3E10Test(H):
    """665-671 y 439 (r3 v13)."""

    def _rebuild_table(self, path, table, ddl, cols):
        con = sqlite3.connect(path)
        con.execute("PRAGMA foreign_keys=OFF")
        con.execute(f"CREATE TABLE nueva_{table}({ddl})")
        con.execute(f"INSERT INTO nueva_{table}({cols})"
                    f" SELECT {cols} FROM {table}")
        con.execute(f"DROP TABLE {table}")
        con.execute(f"ALTER TABLE nueva_{table} RENAME TO {table}")
        con.commit(); con.close()

    def _cols(self, path, table):
        con = sqlite3.connect(path)
        cols = [r[1] for r in con.execute(
            f"PRAGMA table_xinfo({table})")]
        con.close()
        return ",".join(cols)

    def test_665_fk_omitida_huerfana_y_deferrable(self):
        self.init()
        self.ok("publish", "ana", "note", "hola",
                "--severity", "important", "--to", "lider")
        bak = self.backup()
        # deliveries sin REFERENCES + huerfana 99999/fantasma.
        path = os.path.join(self.dir, "sinfk.db")
        shutil.copyfile(bak, path)
        cols = self._cols(path, "deliveries")
        self._rebuild_table(
            path, "deliveries",
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " event_seq INTEGER NOT NULL, recipient TEXT NOT NULL,"
            " created_at TEXT NOT NULL, ack_at TEXT,"
            " ack_impact TEXT DEFAULT ''", cols)
        self.sql("INSERT INTO deliveries(event_seq,recipient,"
                 "created_at) VALUES(99999,'fantasma','2026-01-01')",
                 db=path)
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        result = json.loads(text)
        self.assertFalse(result["ok"])
        self.assertTrue(result["missing_fks"], result)
        self.assertTrue(any("huerfano:deliveries" in x
                            for x in result["data_problems"]), result)
        self.bad("restore", path, "--yes")
        # Sin huerfana: integrity no-ok pero migrable; abrir
        # reconstruye con FK y queda integra.
        self.sql("DELETE FROM deliveries WHERE event_seq=99999",
                 db=path)
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        self.assertTrue(json.loads(text)["missing_fks"])
        self.ok("snapshot", "--json", db=path)
        self.assertTrue(self.ok("integrity", db=path)["ok"])
        fks = self.sql("PRAGMA foreign_key_list(deliveries)", db=path)
        self.assertEqual(len(fks), 2)
        # FK DEFERRABLE INITIALLY DEFERRED: envenenada.
        path2 = os.path.join(self.dir, "defer.db")
        shutil.copyfile(bak, path2)
        self._rebuild_table(
            path2, "deliveries",
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " event_seq INTEGER NOT NULL REFERENCES events(seq)"
            " DEFERRABLE INITIALLY DEFERRED,"
            " recipient TEXT NOT NULL REFERENCES agents(name),"
            " created_at TEXT NOT NULL, ack_at TEXT,"
            " ack_impact TEXT DEFAULT ''", cols)
        text, code = self.runb("integrity", db=path2)
        self.assertNotEqual(code, 0)
        self.assertIn("fk-deferrable:deliveries",
                      json.loads(text)["bad_objects"])
        self.bad("restore", path2, "--yes")

    def test_665_check_run_ausente(self):
        self.init()
        bak = self.backup()
        path = os.path.join(self.dir, "sincheck.db")
        shutil.copyfile(bak, path)
        cols = self._cols(path, "run")
        con = sqlite3.connect(path)
        ddl = con.execute("SELECT sql FROM sqlite_master"
                          " WHERE name='run'").fetchone()[0]
        con.close()
        self._rebuild_table(
            path, "run",
            ddl[ddl.index("(") + 1:ddl.rindex(")")]
            .replace("CHECK(id=1)", ""), cols)
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        self.assertTrue(json.loads(text)["missing_checks"])
        # Restore la reconstruye con CHECK y queda integra.
        out = self.ok("restore", path, "--yes")
        self.assertTrue(out["integrity"]["ok"])

    def test_666_autoincrement_omitido_no_reutiliza(self):
        self.init()
        self.ok("publish", "ana", "note", "uno")
        self.ok("publish", "ana", "note", "dos")
        bak = self.backup()
        path = os.path.join(self.dir, "sinai.db")
        shutil.copyfile(bak, path)
        cols = self._cols(path, "events")
        con = sqlite3.connect(path)
        ddl = con.execute("SELECT sql FROM sqlite_master"
                          " WHERE name='events'").fetchone()[0]
        con.close()
        self._rebuild_table(
            path, "events",
            ddl[ddl.index("(") + 1:ddl.rindex(")")]
            .replace("AUTOINCREMENT", ""), cols)
        self.sql("DELETE FROM events WHERE seq=(SELECT MAX(seq)"
                 " FROM events)", db=path)
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        self.assertEqual(json.loads(text)["missing_autoincrement"],
                         ["events"])
        # Reconstruir no recupera el maximo borrado: restore y
        # apertura RW rechazan en vez de reutilizar seq=2.
        self.bad("restore", path, "--yes")
        self.bad("snapshot", "--json", db=path)
        # AUTOINCREMENT presente pero sequence rebajada: idem.
        p2 = os.path.join(self.dir, "seq.db")
        shutil.copyfile(bak, p2)
        self.sql("UPDATE sqlite_sequence SET seq=0"
                 " WHERE name='events'", db=p2)
        text, code = self.runb("integrity", db=p2)
        self.assertNotEqual(code, 0)
        self.assertTrue(any(x.startswith("sequence:events")
                            for x in
                            json.loads(text)["data_problems"]))
        self.bad("restore", p2, "--yes")
        self.bad("publish", "ana", "note", "reutiliza", db=p2)

    def test_667_unico_ausente_duplicados_e_indice_degradado(self):
        self.init()
        self.ok("publish", "ana", "note", "hola",
                "--severity", "important", "--to", "lider")
        bak = self.backup()
        path = os.path.join(self.dir, "dup.db")
        shutil.copyfile(bak, path)
        self.sql("DROP INDEX idx_deliveries_unique", db=path)
        self.sql("INSERT INTO deliveries(event_seq,recipient,"
                 "created_at,ack_at,ack_impact)"
                 " SELECT event_seq,recipient,created_at,ack_at,"
                 "ack_impact FROM deliveries LIMIT 1", db=path)
        text, code = self.runb("integrity", db=path)
        self.assertNotEqual(code, 0)
        result = json.loads(text)
        self.assertIn("idx_deliveries_unique",
                      result["missing_indexes"])
        self.assertTrue(any("duplicado:deliveries" in x
                            for x in result["data_problems"]), result)
        antes = self.sql("SELECT COUNT(*) FROM deliveries", db=path)
        self.bad("restore", path, "--yes")
        # Sin dedup silencioso ni en restore ni al abrir.
        self.assertEqual(
            self.sql("SELECT COUNT(*) FROM deliveries", db=path),
            antes)
        self.bad("snapshot", "--json", db=path)
        self.assertEqual(
            self.sql("SELECT COUNT(*) FROM deliveries", db=path),
            antes)
        # Indice no unico parcial WHERE 0 / DESC+extra / NOCASE.
        for name, ddl in (
                ("where0", "DROP INDEX idx_events_task;"
                           "CREATE INDEX idx_events_task"
                           " ON events(task_id) WHERE 0"),
                ("desc", "DROP INDEX idx_events_task;"
                         "CREATE INDEX idx_events_task"
                         " ON events(task_id DESC, seq)"),
                ("nocase", "DROP INDEX idx_events_task;"
                           "CREATE INDEX idx_events_task"
                           " ON events(task_id COLLATE NOCASE)")):
            p2 = os.path.join(self.dir, name + ".db")
            shutil.copyfile(bak, p2)
            self.sql(ddl.split(";")[0], db=p2)
            self.sql(ddl.split(";")[1], db=p2)
            text, code = self.runb("integrity", db=p2)
            self.assertNotEqual(code, 0, name)
            self.assertIn("index:idx_events_task",
                          json.loads(text)["bad_objects"], name)

    def test_668_datos_corruptos_y_watch_blob(self):
        self.init()
        self.ok("task", "t1", "--title", "tarea")
        self.ok("publish", "ana", "finding", "fallo real",
                "--meta", '{"location":"a.py:1","severity":"alta",'
                          '"scenario":"escenario real del fallo",'
                          '"evidence":"evidencia real del fallo",'
                          '"fix":"arreglo real del fallo",'
                          '"check":"comprobacion real del fallo"}')
        bak = self.backup()
        casos = [
            ("status", "UPDATE events SET status='bogus'"),
            ("verified", "UPDATE events SET status='verified'"
                         " WHERE type='finding'"),
            ("meta", "UPDATE events SET meta='no-json'"),
            ("topics", "UPDATE events SET topics='no-json'"),
            ("coste", "UPDATE tasks SET cost_usd=-5"),
            ("blob", "UPDATE events SET summary=x'00ff'"),
        ]
        for name, query in casos:
            path = os.path.join(self.dir, name + ".db")
            shutil.copyfile(bak, path)
            self.sql(query, db=path)
            text, code = self.runb("integrity", db=path)
            self.assertNotEqual(code, 0, name)
            self.assertTrue(json.loads(text)["data_problems"], name)
            self.bad("restore", path, "--yes")
        # Watch con summary BLOB: sin traceback, emite la fila.
        path = os.path.join(self.dir, "blob.db")
        r = subprocess.run(
            [sys.executable, BOARD_PY, "--db", path, "watch",
             "--seconds", "1"],
            capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertIn(b'"seq"', r.stdout)

    def test_669_restore_journal_modo_y_backup_wal_ajeno(self):
        self.init()
        self.ok("publish", "ana", "note", "hola")
        bak = self.backup()
        with open(self.db, "wb") as f:
            f.write(b"corrupto" * 100)
        os.chmod(self.db, 0o660)
        for suf in ("-wal", "-shm", "-journal"):
            with open(self.db + suf, "wb") as f:
                f.write(b"rancio")
        self.ok("restore", bak, "--yes")
        self.assertFalse(os.path.exists(self.db + "-journal"))
        self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)
        # Vacio 0644: tambien nace 0600.
        open(self.db, "wb").close()
        os.chmod(self.db, 0o644)
        self.ok("restore", bak, "--yes")
        self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)
        # Origen -journal del destino protegido.
        with open(self.db + "-journal", "wb") as f:
            f.write(b"x")
        self.bad("restore", self.db + "-journal", "--yes")
        os.unlink(self.db + "-journal")
        # Backup --force sobre el -wal de otra pizarra: rechazado
        # y el -wal intacto.
        otra = os.path.join(self.dir, "otra.db")
        self.init(db=otra)
        wal = otra + "-wal"
        if not os.path.exists(wal):
            with open(wal, "wb") as f:
                f.write(b"wal-ajeno")
        with open(wal, "rb") as f:
            antes = f.read()
        self.bad("backup", wal, "--force")
        with open(wal, "rb") as f:
            self.assertEqual(f.read(), antes)

    def test_439_backup_restore_no_crean_directorios(self):
        self.init()
        bak = self.backup()
        dest = os.path.join(self.dir, "no", "existe", "bak.db")
        text = self.bad("backup", dest)
        self.assertIn("no existe", text)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "no")))
        target = os.path.join(self.dir, "tampoco", "board.db")
        text = self.bad("restore", bak, "--yes", db=target)
        self.assertIn("no existe", text)
        self.assertFalse(os.path.exists(
            os.path.join(self.dir, "tampoco")))

    def test_670_serve_no_secuestra_bind_sin_listen(self):
        self.init()
        sock = os.path.join(self.dir, "s.sock")
        dueno = socket.socket(socket.AF_UNIX)
        dueno.bind(sock)  # bind sin listen todavia
        try:
            r = subprocess.run(
                [sys.executable, BOARD_PY, "--db", self.db,
                 "serve", "--socket", sock],
                capture_output=True, timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("no se secuestra",
                          r.stdout.decode() + r.stderr.decode())
            # La ruta sigue siendo del dueno: puede escuchar.
            self.assertTrue(os.path.exists(sock))
            dueno.listen(1)
            with socket.socket(socket.AF_UNIX) as cli:
                cli.settimeout(5)
                cli.connect(sock)
                conn, _ = dueno.accept()
                conn.close()
        finally:
            dueno.close()

    def test_671_watch_reemplazo_inodo_y_deadline_backlog(self):
        self.init()
        self.ok("publish", "ana", "note", "antes")
        bak = self.backup()
        proc = subprocess.Popen(
            [sys.executable, BOARD_PY, "--db", self.db, "watch",
             "--seconds", "60"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        lineas = []

        def leer():
            for ln in proc.stdout:
                lineas.append(ln)

        hilo = threading.Thread(target=leer, daemon=True)
        hilo.start()
        try:
            limite = time.time() + 10
            while time.time() < limite and not any(
                    "antes" in ln for ln in lineas):
                time.sleep(0.05)
            self.assertTrue(any("antes" in ln for ln in lineas),
                            lineas)
            # Restore sobre corrupto: inodo nuevo.
            with open(self.db, "wb") as f:
                f.write(b"corrupto" * 100)
            self.ok("restore", bak, "--yes")
            self.ok("publish", "ana", "note", "despues")
            limite = time.time() + 30
            while time.time() < limite and not any(
                    "despues" in ln for ln in lineas):
                time.sleep(0.05)
            self.assertTrue(any("board-replaced" in ln
                                for ln in lineas), lineas)
            self.assertTrue(any("despues" in ln for ln in lineas),
                            lineas)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        # Backlog grande con deadline corto: no drena todo.
        con = sqlite3.connect(self.db)
        run_id = con.execute(
            "SELECT run_id FROM run WHERE id=1").fetchone()[0]
        con.executemany(
            "INSERT INTO events(ts,author,type,severity,confidence,"
            "summary,run_id) VALUES('2026-01-01','ana','note',"
            "'info','suspected',?,?)",
            [(f"bulk {i}", run_id) for i in range(3000)])
        con.commit(); con.close()
        r = subprocess.run(
            [sys.executable, BOARD_PY, "--db", self.db, "watch",
             "--seconds", "0.01"],
            capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(len(r.stdout.decode().splitlines()), 3000)


if __name__ == "__main__":
    unittest.main()

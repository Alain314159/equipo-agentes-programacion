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
            self.sql("PRAGMA user_version", db=leg)[0][0], 3)

    def test_uv2_huecos_listados_no_borrados(self):
        self.init()
        bak = self.backup()
        leg = os.path.join(self.dir, "leg2.db")
        shutil.copyfile(bak, leg)
        con = sqlite3.connect(leg)
        for idx in ("idx_events_location", "idx_usage_run",
                    "idx_events_finding_locnull",
                    "idx_usage_idempotency"):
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
        con.execute("PRAGMA user_version=2")
        con.commit(); con.close()
        result = self.ok("integrity", db=leg)
        self.assertTrue(result["ok"])
        self.assertIn("state_version",
                      result["missing_columns"]["run"])
        self.assertEqual(sorted(result["missing_indexes"]),
                         ["idx_events_finding_locnull",
                          "idx_events_location",
                          "idx_usage_idempotency", "idx_usage_run"])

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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
import atexit
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

BOARD = os.path.join(os.path.dirname(__file__), "..", "scripts", "board.py")
# En proceso (run_argv, como test_auditoria_board): un spawn de
# board.py por llamada (361 en este archivo) costaba ~15x la
# operacion. Subprocess solo donde hace falta la frontera real:
# stdin (batch), watch, serve y db corrupta ya tienen sus tests.
_spec = importlib.util.spec_from_file_location("board_test_board", BOARD)
_board_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_board_mod)

SHA = "0123456789abcdef0123456789abcdef01234567"

# Ningun subprocess del harness sin timeout: un board.py colgado debe
# fallar el test en 60 s, no colgar la suite (y CI) para siempre.
TIMEOUT = 60


class BoardHarness:
    """Aporta el contrato nuevo (dueno+fencing+test-result) a los tests
    historicos; los tests estrictos usan raw() sin inyeccion."""

    def _raw(self, *args, stdin=None):
        if stdin is not None:
            # run_argv no acepta stdin: batch sigue por subprocess.
            return subprocess.run(
                [sys.executable, BOARD, "--db", self.db, *args],
                capture_output=True, text=True, input=stdin,
                timeout=TIMEOUT)
        text, code = _board_mod.run_argv(["--db", self.db, *args])
        return subprocess.CompletedProcess(args, code, text, "")

    # Pizarra plantilla por especificacion de setUp: se construye una
    # vez por proceso y cada test copia el archivo. La plantilla se
    # crea con run_argv sobre board.py, asi que sigue el esquema
    # vigente aunque board.py cambie.
    _templates = {}

    def _fresh_board(self, init_args, agent_args_list):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")
        self._leases = {}
        key = (tuple(init_args),
               tuple(tuple(a) for a in agent_args_list))
        tpl = self._templates.get(key)
        if tpl is None:
            tpl_dir = tempfile.mkdtemp()
            atexit.register(shutil.rmtree, tpl_dir, ignore_errors=True)
            tpl = os.path.join(tpl_dir, "board.db")
            for args in [init_args, *agent_args_list]:
                text, code = _board_mod.run_argv(["--db", tpl, *args])
                if code != 0:
                    self.fail(f"plantilla {args} fallo: {text}")
            con = sqlite3.connect(tpl)
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.close()
            self._templates[key] = tpl
        shutil.copyfile(tpl, self.db)
        marker = tpl + ".board-marker.json"
        if os.path.exists(marker):
            shutil.copyfile(marker, self.db + ".board-marker.json")

    def _prepare(self, args):
        args = list(args)
        self._leases = getattr(self, "_leases", {})
        if args[:1] in (["task-status"], ("task-status",)) and len(args) >= 3:
            task, status = args[1], args[2]
            owner_token = self._leases.get(task)
            if owner_token:
                owner, token = owner_token
                if status == "done" and "--evidence" in args:
                    ev = args[args.index("--evidence") + 1]
                    if len(ev.strip()) >= 2:
                        self._raw("publish", owner, "test-result",
                                  "suite verde", "--task", task,
                                  "--confidence", "verified", "--meta",
                                  json.dumps({"command": "pytest -q",
                                              "exit_code": 0, "sha": SHA}))
                if "--by" not in args:
                    args += ["--by", owner]
                if "--lease-token" not in args and token:
                    args += ["--lease-token", token]
        if args[:1] in (["close"], ("close",)) and "success" in args \
                and "--report-resultado" not in args:
            args += ["--report-resultado", "hecho en test",
                     "--report-evidencia", "tests en verde",
                     "--report-pendiente", "ninguno",
                     "--agent", "lider"]
        if args[:1] in (["heartbeat"], ("heartbeat",)) and "--token" not in args:
            for owner, token in self._leases.values():
                if owner == args[1] and token:
                    args += ["--token", token]
                    break
        return args

    def _remember(self, args, result):
        self._leases = getattr(self, "_leases", {})
        if not isinstance(result, dict):
            return
        if args[:1] in (["claim"], ("claim",)) and result.get("lease_token"):
            self._leases[args[1]] = (args[2], result["lease_token"])
        if args[:1] in (["reclaim"], ("reclaim",)):
            for task, token in (result.get("lease_tokens") or {}).items():
                self._leases[task] = (result.get("claimed_by"), token)
        if args[:1] in (["task-status"], ("task-status",)) and result.get("lease_token"):
            owner = self._leases.get(args[1], (result.get("by"), None))[0]
            self._leases[args[1]] = (owner, result["lease_token"])

    def board(self, *args, expect_ok=True, stdin=None, inject=True):
        run_args = self._prepare(args) if inject else list(args)
        r = self._raw(*run_args, stdin=stdin)
        if expect_ok and r.returncode != 0:
            self.fail(f"{args} fallo: {r.stderr}{r.stdout}")
        if not expect_ok:
            self.assertNotEqual(r.returncode, 0, f"{args} debio fallar")
            return r
        try:
            result = json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout
        self._remember(args, result)
        return result

    def raw(self, *args, expect_ok=True, stdin=None):
        return self.board(*args, expect_ok=expect_ok, stdin=stdin,
                          inject=False)



class BoardBase(BoardHarness):
    """setUp compartido SIN tests propios. Las clases de tests heredan
    de aqui (no de BoardTest): heredar de una clase con tests los
    duplicaba en cada subclase (136 casos para 73 tests reales)."""

    def setUp(self):
        self._fresh_board(
            ("init", "--objective", "probar",
             "--acceptance", "tests verdes", "--mode", "arreglar"),
            [("agent", "lider", "--role", "lead", "--topics", "todo"),
             ("agent", "ana", "--role", "impl", "--topics", "ui",
              "--files", "src/ui/*"),
             ("agent", "beto", "--role", "impl", "--topics", "db",
              "--files", "src/db/*")])


class BoardTest(BoardBase, unittest.TestCase):
    def test_routing_only_relevant(self):
        ev = self.board("publish", "ana", "discovery", "la UI usa X",
                      "--topics", "ui", "--severity", "important")
        self.assertNotIn("beto", ev["delivered_to"])
        self.assertNotIn("ana", ev["delivered_to"])
        ev2 = self.board("publish", "ana", "interface-change", "cambia la API db",
                       "--files", "src/db/api.kt", "--severity", "critical",
                       "--confidence", "verified", "--evidence", "test 1",
                       "--meta", json.dumps({"interface": "db.api",
                                             "breaking": True}))
        self.assertIn("beto", ev2["delivered_to"])
        inbox = self.board("inbox", "beto")
        self.assertEqual([i["event_seq"] for i in inbox], [ev2["seq"]])

    def test_ack_gate_blocks_done(self):
        self.board("task", "t1", "--title", "hacer db", "--files", "src/db/*")
        self.board("claim", "t1", "beto")
        ev = self.board("publish", "ana", "discovery", "ojo con db",
                      "--topics", "db", "--severity", "important")
        self.board("task-status", "t1", "done", "--evidence", "tests ok",
                 expect_ok=False)
        self.board("ack", "beto", str(ev["seq"]), "ajusto")
        self.board("task-status", "t1", "done", "--evidence", "tests ok")

    def test_done_requires_evidence(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "ana")
        self.board("task-status", "t1", "done", expect_ok=False)

    def test_dependencies_and_claim_conflict(self):
        self.board("task", "t1", "--title", "base")
        self.board("task", "t2", "--title", "encima", "--depends", "t1")
        self.board("claim", "t2", "ana", expect_ok=False)
        self.board("claim", "t1", "ana")
        self.board("claim", "t1", "beto", expect_ok=False)
        self.board("task-status", "t1", "done", "--evidence", "hecho verificado")
        self.board("claim", "t2", "beto")

    def test_reservation_conflict(self):
        self.board("reserve", "ana", "--files", "src/ui/*")
        self.board("reserve", "beto", "--files", "src/ui/main.kt", expect_ok=False)
        self.board("reserve", "beto", "--files", "src/db/*")
        self.board("release", "ana")
        self.board("reserve", "beto", "--files", "src/ui/main.kt")

    def test_context_and_snapshot(self):
        self.board("task", "t1", "--title", "hacer ui", "--files", "src/ui/*")
        self.board("publish", "lider", "decision", "usar Compose",
                 "--confidence", "verified")
        ctx = self.board("context", "ana", "--task", "t1")
        self.assertIn("usar Compose", ctx)
        self.assertIn("hacer ui", ctx)
        snap = self.board("snapshot", "--json")
        self.assertGreater(snap["version"], 1)
        rep = self.board("report")
        self.assertEqual(rep["events"], 1)

    def test_watch_sees_new_event(self):
        self.board("publish", "ana", "note", "hola", "--topics", "db",
                      "--severity", "important")
        r = subprocess.run([sys.executable, BOARD, "--db", self.db,
                            "watch", "--since", "0", "--seconds", "1"],
                           capture_output=True, text=True, timeout=TIMEOUT)
        self.assertIn("hola", r.stdout)
        self.assertIn("beto", r.stdout)




class BoardV2Test(BoardBase, unittest.TestCase):
    def test_planned_agent_gets_no_deliveries_until_claim(self):
        self.board("agent", "futuro", "--role", "reviewer",
                   "--topics", "ui", "--status", "planned")
        ev = self.board("publish", "ana", "discovery", "algo ui",
                        "--topics", "ui", "--severity", "important")
        self.assertNotIn("futuro", ev["delivered_to"])
        self.board("task", "t9", "--title", "revisar")
        self.board("claim", "t9", "futuro")
        ev2 = self.board("publish", "ana", "discovery", "otra ui",
                         "--topics", "ui", "--severity", "important")
        self.assertIn("futuro", ev2["delivered_to"])

    def test_superseded_decision_frees_inbox_and_context(self):
        ev = self.board("publish", "lider", "decision", "plan viejo",
                        "--topics", "ui", "--severity", "important",
                        "--confidence", "verified")
        self.board("publish", "lider", "decision", "plan nuevo",
                   "--topics", "ui", "--severity", "important",
                   "--confidence", "verified",
                   "--supersedes", str(ev["seq"]))
        inbox = self.board("inbox", "ana")
        self.assertNotIn(ev["seq"], [i["event_seq"] for i in inbox])
        ctx = self.board("context", "ana")
        self.assertNotIn("plan viejo", ctx)
        self.assertIn("plan nuevo", ctx)

    def test_ack_all(self):
        self.board("publish", "lider", "note", "uno", "--topics", "ui",
                   "--severity", "important")
        self.board("publish", "lider", "note", "dos", "--topics", "ui",
                   "--severity", "important")
        r = self.board("ack-all", "ana", "ajusto", "--include-important")
        self.assertEqual(r["acked"], 2)
        self.assertEqual(self.board("inbox", "ana"), [])


class BoardReviewDepTest(BoardBase, unittest.TestCase):
    def test_review_no_desbloquea_solo_done(self):
        self.board("task", "impl", "--title", "implementar")
        self.board("task", "rev", "--title", "revisar", "--depends", "impl")
        self.board("claim", "impl", "ana")
        self.board("task-status", "impl", "review", "--evidence", "commit x")
        self.board("claim", "rev", "beto", expect_ok=False)
        self.board("task-status", "impl", "done", "--evidence", "commit x")
        self.board("claim", "rev", "beto")


class BoardV3Test(BoardBase, unittest.TestCase):
    def test_memory_between_jobs(self):
        mem = os.path.join(self.dir, "memoria.md")
        self.board("init", "--objective", "otro", "--memory", mem, "--mode", "arreglar",
                   "--force-new", "--agent", "lider", "--reason",
                   "siguiente trabajo con memoria")
        self.board("remember", "La ordenacion de carpeta vive en FolderSongSort")
        ctx = self.board("context", "ana")
        self.assertIn("FolderSongSort", ctx)
        self.assertIn("Memoria del proyecto", ctx)

    def test_wait_returns_important_notice(self):
        ev = self.board("publish", "lider", "discovery", "ojo",
                        "--topics", "ui", "--severity", "important")
        r = self.board("wait", "ana", "--seconds", "2")
        self.assertEqual(r["avisos"][0]["event_seq"], ev["seq"])
        r2 = self.board("wait", "beto", "--seconds", "0.3")
        self.assertTrue(r2["timeout"])

    def test_report_metrics(self):
        self.board("publish", "ana", "discovery", "hallazgo",
                   "--topics", "db", "--severity", "important")
        rep = self.board("report")
        self.assertEqual(rep["important_findings"], 1)
        self.assertIsNotNone(rep["duration_seconds"])


class TestAgentDoneStopsDeliveries(BoardBase, unittest.TestCase):
    def test_done_agent_receives_no_new_deliveries(self):
        self.board("agent", "a1", "--role", "impl", "--topics", "cola")
        self.board("agent", "a2", "--role", "impl", "--topics", "cola")
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "a1")
        self.board("task-status", "t1", "done", "--evidence", "hecho verificado")
        out = self.board("publish", "a2", "discovery", "nuevo",
                         "--severity", "important", "--topics", "cola")
        self.assertNotIn("a1", out["delivered_to"])


class BoardMejorasTest(BoardHarness, unittest.TestCase):
    """Mejoras 2026-12-17: estados, CAS, preguntas, lease, namespaces,
    delta, digest, next-actions, metricas y batch (contrato pizarra #1)."""

    def setUp(self):
        self._fresh_board(
            ("init", "--objective", "mejoras", "--mode", "arreglar"),
            [("agent", "lider", "--role", "lead", "--topics", "todo"),
             ("agent", "ana", "--role", "impl", "--topics", "ui"),
             ("agent", "beto", "--role", "impl", "--topics", "db")])


    def test_reject_excludes_from_context(self):
        ev = self.board("publish", "ana", "discovery", "hallazgo falso",
                        "--topics", "ui", "--severity", "important")
        self.assertIn("hallazgo falso", self.board("context", "ana"))
        self.board("reject", str(ev["seq"]), "--by", "lider",
                   "--reason", "no reproducido")
        self.assertNotIn("hallazgo falso", self.board("context", "ana"))

    def test_expect_version_compare_and_set(self):
        v = self.board("snapshot", "--json")["version"]
        self.board("publish", "lider", "decision", "contrato v1",
                   "--confidence", "verified", "--expect-version", str(v))
        # La version ya cambio: repetir con la vieja debe fallar sin publicar.
        self.board("publish", "lider", "decision", "contrato pisado",
                   "--confidence", "verified", "--expect-version", str(v),
                   expect_ok=False)
        self.assertNotIn("contrato pisado", self.board("context", "ana"))

    def test_open_question_and_answer_closes_it(self):
        q = self.board("publish", "ana", "question", "que cola usamos?",
                       "--topics", "ui", "--severity", "important")
        snap = self.board("snapshot")
        self.assertIn("que cola usamos?", snap if isinstance(snap, str)
                      else json.dumps(snap, ensure_ascii=False))
        self.board("answer", str(q["seq"]), "lider", "la completa anclada")
        snap2 = self.board("snapshot", "--json")
        dump = json.dumps(snap2, ensure_ascii=False)
        abiertas = snap2.get("open_questions", snap2.get("preguntas_abiertas", []))
        self.assertNotIn(q["seq"],
                         [x.get("seq") if isinstance(x, dict) else x
                          for x in abiertas], dump)

    def test_expired_lease_is_reclaimable(self):
        import sqlite3
        self.board("task", "t1", "--title", "larga")
        self.board("claim", "t1", "ana")
        self.board("claim", "t1", "beto", expect_ok=False)
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET lease_expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE id='t1'")
        con.commit(); con.close()
        r = self.board("claim", "t1", "beto")
        self.assertEqual(r.get("owner"), "beto")

    def test_namespace_filters_context(self):
        self.board("publish", "lider", "decision", "solo del 315",
                   "--confidence", "verified", "--namespace", "issue315")
        self.board("publish", "lider", "decision", "solo del 319",
                   "--confidence", "verified", "--namespace", "issue319")
        ctx = self.board("context", "ana", "--namespace", "issue315")
        self.assertIn("solo del 315", ctx)
        self.assertNotIn("solo del 319", ctx)

    def test_context_delta_only_new(self):
        self.board("publish", "lider", "note", "primero", "--topics", "ui")
        ctx1 = self.board("context", "ana", "--delta")
        self.assertIn("primero", ctx1)
        self.board("ack-all", "ana", "ajusto")
        ctx2 = self.board("context", "ana", "--delta")
        self.assertNotIn("primero", ctx2)
        self.board("publish", "lider", "note", "segundo", "--topics", "ui")
        ctx3 = self.board("context", "ana", "--delta")
        self.assertIn("segundo", ctx3)
        self.assertNotIn("primero", ctx3)

    def test_inbox_digest_counts(self):
        self.board("publish", "lider", "note", "urgente", "--topics", "ui",
                   "--severity", "critical")
        self.board("publish", "lider", "note", "importante", "--topics", "ui",
                   "--severity", "important")
        d = self.board("inbox", "ana", "--digest")
        dump = d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)
        self.assertIn("critical", dump)
        self.assertIn("important", dump)
        self.assertIn("urgente", dump)

    def test_next_actions_lists_pending_work(self):
        self.board("task", "impl", "--title", "implementar")
        self.board("claim", "impl", "ana")
        self.board("task-status", "impl", "review", "--evidence", "commit")
        self.board("publish", "ana", "question", "y esto?", "--topics", "ui")
        out = self.board("next-actions")
        dump = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
        self.assertIn("impl", dump)
        self.assertIn("y esto?", dump)

    def test_report_per_task_and_agent_metrics(self):
        self.board("task", "t1", "--title", "medible")
        self.board("claim", "t1", "ana")
        self.board("publish", "ana", "discovery", "algo", "--topics", "db",
                   "--severity", "important")
        self.board("ack-all", "beto", "ajusto", "--include-important")
        self.board("task-status", "t1", "done", "--evidence", "hecho verificado")
        rep = self.board("report")
        dump = json.dumps(rep, ensure_ascii=False)
        self.assertIn("t1", dump)
        self.assertIn("ana", dump)
        self.assertIn("duration", dump)

    def test_batch_runs_many_commands_one_process(self):
        lines = "\n".join(json.dumps({"argv": a}) for a in [
            ["publish", "lider", "note", "desde batch", "--topics", "ui",
              "--severity", "important"],
            ["inbox", "ana"],
        ]) + "\n"
        out = self.board("batch", stdin=lines)
        dump = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
        self.assertIn("desde batch", dump)


class BoardFixCoreTest(BoardHarness, unittest.TestCase):
    """Regresiones de los 5 hallazgos de revision (pizarra mejoras #5-#9)."""

    def setUp(self):
        self._fresh_board(
            ("init", "--objective", "fixes", "--mode", "arreglar"),
            [("agent", "lider", "--role", "lead", "--topics", "todo"),
             ("agent", "ana", "--role", "impl", "--topics", "ui"),
             ("agent", "beto", "--role", "impl", "--topics", "db")])


    def test_delta_namespace_does_not_lose_other_namespace(self):
        self.board("publish", "lider", "decision", "del315",
                   "--confidence", "verified", "--namespace", "issue315")
        self.board("publish", "lider", "decision", "del319",
                   "--confidence", "verified", "--namespace", "issue319")
        ctx = self.board("context", "ana", "--delta", "--namespace", "issue315")
        self.assertIn("del315", ctx)
        self.assertNotIn("del319", ctx)
        # El delta del otro namespace aun lo muestra: no se marco visto.
        ctx2 = self.board("context", "ana", "--delta", "--namespace", "issue319")
        self.assertIn("del319", ctx2)

    def test_full_context_does_not_advance_delta(self):
        self.board("publish", "lider", "note", "visible", "--topics", "ui")
        self.assertIn("visible", self.board("context", "ana"))
        self.assertIn("visible", self.board("context", "ana", "--delta"))

    def test_delta_trimming_loses_nothing(self):
        for i in range(25):
            self.board("publish", "lider", "note", f"evento-{i:02d}",
                       "--topics", "ui")
        seen = ""
        for _ in range(3):
            seen += self.board("context", "ana", "--delta")
        for i in range(25):
            self.assertIn(f"evento-{i:02d}", seen)

    def test_daemon_socket_permissions_and_restrictions(self):
        import socket as sock
        import stat
        import time
        path = os.path.join(self.dir, "board.sock")
        proc = subprocess.Popen(
            [sys.executable, BOARD, "--db", self.db, "serve",
             "--socket", path], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(100):
                if os.path.exists(path):
                    break
                time.sleep(0.05)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

            def ask(argv):
                with sock.socket(sock.AF_UNIX, sock.SOCK_STREAM) as sk:
                    sk.settimeout(TIMEOUT)
                    sk.connect(path)
                    sk.sendall((json.dumps({"argv": argv}) + "\n").encode())
                    data = b""
                    while not data.endswith(b"\n"):
                        chunk = sk.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                return json.loads(data.decode())

            self.assertTrue(ask(["snapshot"])["ok"])
            self.assertFalse(ask(["--db", "/tmp/otra.db", "snapshot"])["ok"])
            for cmd in ("serve", "batch", "watch", "wait", "remember"):
                self.assertFalse(ask([cmd])["ok"], cmd)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)

    def test_reclaim_does_not_steal_renewed_lease(self):
        import sqlite3
        self.board("task", "t1", "--title", "larga")
        self.board("claim", "t1", "ana")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET lease_expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE id='t1'")
        con.commit(); con.close()
        hb = self.board("heartbeat", "ana")  # caducada: NO resucita
        self.assertEqual(hb["leases_renewed"], 0)
        self.assertEqual(hb["expired_tasks"], ["t1"])
        self.board("claim", "t1", "ana")  # reclamar de nuevo si renueva
        r = self.board("reclaim", "--by", "beto")
        self.assertEqual(r["claimed"], [])
        con = sqlite3.connect(self.db)
        owner = con.execute("SELECT owner FROM tasks WHERE id='t1'").fetchone()[0]
        con.close()
        self.assertEqual(owner, "ana")
        # Y caducada de verdad si se reclama.
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET lease_expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE id='t1'")
        con.commit(); con.close()
        r = self.board("reclaim", "--by", "beto")
        self.assertEqual(r["claimed"], ["t1"])

    def test_topic_glob_subscription_receives_deliveries(self):
        self.board("agent", "glob", "--role", "impl", "--topics", "issue*")
        ev = self.board("publish", "lider", "discovery", "del issue",
                        "--topics", "issue315", "--severity", "important")
        self.assertIn("glob", ev["delivered_to"])
        ev2 = self.board("publish", "lider", "discovery", "otro tema",
                         "--topics", "cocina", "--severity", "important")
        self.assertNotIn("glob", ev2["delivered_to"])

    def test_connect_writes_nothing_when_schema_current(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("boardmod", BOARD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        db = mod.connect(self.db)
        try:
            self.assertEqual(db.total_changes, 0)
        finally:
            db.close()

    def test_legacy_board_migrates_and_backfills_once(self):
        import sqlite3
        legacy = os.path.join(self.dir, "legacy.db")
        con = sqlite3.connect(legacy)
        con.executescript("""
            CREATE TABLE run(id INTEGER PRIMARY KEY CHECK(id=1),
              objective TEXT NOT NULL, repo TEXT, acceptance TEXT,
              created_at TEXT NOT NULL);
            CREATE TABLE agents(name TEXT PRIMARY KEY, role TEXT NOT NULL,
              topics TEXT NOT NULL DEFAULT '[]',
              files TEXT NOT NULL DEFAULT '[]',
              status TEXT NOT NULL DEFAULT 'active', heartbeat_at TEXT,
              created_at TEXT NOT NULL);
            CREATE TABLE tasks(id TEXT PRIMARY KEY, title TEXT NOT NULL,
              detail TEXT DEFAULT '', owner TEXT,
              status TEXT NOT NULL DEFAULT 'pending',
              depends_on TEXT NOT NULL DEFAULT '[]',
              files TEXT NOT NULL DEFAULT '[]', evidence TEXT DEFAULT '',
              result TEXT DEFAULT '', created_at TEXT NOT NULL,
              started_at TEXT, finished_at TEXT);
            CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
              ts TEXT NOT NULL, author TEXT NOT NULL, type TEXT NOT NULL,
              severity TEXT NOT NULL DEFAULT 'info',
              confidence TEXT NOT NULL DEFAULT 'suspected',
              summary TEXT NOT NULL, detail TEXT DEFAULT '',
              evidence TEXT DEFAULT '', topics TEXT NOT NULL DEFAULT '[]',
              files TEXT NOT NULL DEFAULT '[]', task_id TEXT);
            CREATE TABLE deliveries(id INTEGER PRIMARY KEY AUTOINCREMENT,
              event_seq INTEGER NOT NULL, recipient TEXT NOT NULL,
              created_at TEXT NOT NULL, ack_at TEXT,
              ack_impact TEXT DEFAULT '');
            CREATE TABLE reservations(pattern TEXT NOT NULL,
              owner TEXT NOT NULL, created_at TEXT NOT NULL,
              PRIMARY KEY(pattern, owner));
            INSERT INTO agents VALUES('viejo','impl','["ui"]','[]','active',
              NULL,'2026-01-01');
            INSERT INTO events(ts,author,type,confidence,summary)
              VALUES('2026-01-01','viejo','decision','verified','vieja');
        """)
        con.commit(); con.close()
        self.db = legacy
        self.board("init", "--objective", "legado", "--mode", "arreglar")
        self.board("agent", "lider", "--role", "lead", "--topics", "todo")
        ev = self.board("publish", "lider", "discovery", "hola",
                        "--topics", "ui", "--severity", "important")
        self.assertIn("viejo", ev["delivered_to"])  # backfill de topics
        ctx = self.board("context", "viejo")
        self.assertIn("vieja", ctx)  # status verified migrado, visible


class BoardCostTest(BoardBase, unittest.TestCase):
    def test_cost_acumula_y_report(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        out = self.board("cost", "t1", "--input-tokens", "1000",
                         "--output-tokens", "200", "--usd", "0.01")
        self.assertEqual(out["gen_ai.usage.total_tokens"], 1200)
        out = self.board("cost", "t1", "--input-tokens", "500",
                         "--output-tokens", "100", "--usd", "0.005")
        self.assertEqual(out["gen_ai.usage.input_tokens"], 1500)
        rep = self.board("report")
        self.assertEqual(rep["task_costs"]["t1"]["gen_ai.usage.total_tokens"],
                         1800)
        self.assertAlmostEqual(rep["cost_totals"]["cost_usd"], 0.015)
        self.board("cost", "nope", "--input-tokens", "1", expect_ok=False)
        self.board("cost", "t1", "--input-tokens", "-5", expect_ok=False)


class BoardStuckTest(BoardBase, unittest.TestCase):
    def actions(self, kind):
        out = self.board("next-actions")
        return [a for a in out["actions"] if a["action"] == kind]

    def test_repetidos_casi_identicos(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "ana")
        for i in range(3):
            self.board("publish", "ana", "discovery",
                       f"El test {i} sigue fallando igual")
        got = self.actions("stuck-repeated")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["agent"], "ana")
        self.assertEqual(got[0]["count"], 3)

    def test_dos_repeticiones_no_dispara(self):
        for _ in range(2):
            self.board("publish", "ana", "discovery", "mismo aviso")
        self.assertEqual(self.actions("stuck-repeated"), [])

    def test_running_sin_heartbeat(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "ana")
        self.assertEqual(self.actions("stuck-no-heartbeat"), [])
        import sqlite3
        db = sqlite3.connect(self.db)
        db.execute("UPDATE agents SET heartbeat_at='2020-01-01T00:00:00+00:00'"
                   " WHERE name='ana'")
        db.commit(); db.close()
        got = self.actions("stuck-no-heartbeat")
        self.assertEqual([g["task"] for g in got], ["t1"])

    def test_muchos_eventos_sin_cerrar(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "ana")
        for i in range(20):
            self.board("publish", "ana", "note", f"paso distinto numero {i} abc{i}")
        got = self.actions("stuck-many-events")
        self.assertEqual(len(got), 1)
        self.assertGreaterEqual(got[0]["events"], 20)


class BoardMaxTest(BoardBase, unittest.TestCase):
    """Mejora maxima por modos: meta/verdict/vistas/metricas/puertas."""

    def meta(self, **kw):
        return json.dumps(kw)

    def finding(self, author="ana", summary="CVE en lib", location="lib@1.0",
                **extra):
        m = dict(location=location, scenario="entrada no confiable",
                 evidence="osv-scanner: CVE-1", fix="actualizar a 2.0",
                 check="osv-scanner limpio")
        m.update(extra)
        return self.board("publish", author, "finding", summary,
                          "--meta", self.meta(**m))

    def test_init_mode_level_close_y_report(self):
        self.board("init", "--objective", "auditar", "--mode", "auditar",
                   "--level", "profundo", "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("init", "--objective", "x", "--mode", "inventado",
                   expect_ok=False)
        self.board("init", "--objective", "auditar", "--mode", "auditar",
                   "--level", "profundo")
        self.board("publish", "lider", "final-report", "informe",
                   "--meta", self.meta(
                       resultado="sin hallazgos tras revisar",
                       evidencia="busqueda en todo el repo",
                       pendiente="ninguno",
                       coverage="cobertura completa de scripts y "
                                "tests revisados a mano"))
        out = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                         "--errors-before", "5", "--errors-after", "1")
        self.assertEqual(out["outcome"], "success")
        rep = self.board("report")
        self.assertEqual((rep["mode"], rep["level"], rep["outcome"]),
                         ("auditar", "profundo", "success"))
        self.assertEqual((rep["errors_before"], rep["errors_after"]), (5, 1))
        self.assertIsNotNone(rep["wall_seconds"])
        self.assertIn("agent_time_seconds", rep)
        self.assertIn("coordination", rep)

    def test_finding_validacion_forzado_proposed_y_dedup(self):
        self.board("publish", "ana", "finding", "sin meta", expect_ok=False)
        self.board("publish", "ana", "finding", "incompleto", "--meta",
                   self.meta(location="a.py:1"), expect_ok=False)
        ev = self.finding()
        self.assertEqual(ev["status"], "proposed")
        ev2 = self.board("publish", "beto", "finding", "CVE en lib",
                         "--confidence", "verified", "--meta", self.meta(
                             location="lib@1.0", scenario="escenario real del fallo", evidence="evidencia real del fallo",
                             fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.assertEqual(ev2["status"], "proposed")  # no autoverificado
        self.assertEqual(ev2["possible_duplicates"], [ev["seq"]])

    def test_verdict_independencia_e_incierto(self):
        ev = self.finding()
        self.board("verdict", str(ev["seq"]), "--by", "ana",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "yo mismo", expect_ok=False)
        out = self.board("verdict", str(ev["seq"]), "--by", "lider",
                         "--status", "uncertain", "--final-severity", "media",
                         "--reason", "falta alcance")
        self.assertEqual((out["verdict"], out["status"]),
                         ("uncertain", "proposed"))
        out = self.board("verdict", str(ev["seq"]), "--by", "lider",
                         "--status", "confirmed", "--final-severity", "alta",
                         "--reason", "alcanzable", "--evidence", "grep x")
        self.assertEqual(out["status"], "verified")
        snap = self.board("snapshot", "--findings", "--json")
        self.assertEqual([d["seq"] for d in snap["findings"]["confirmed"]],
                         [ev["seq"]])
        self.assertEqual(snap["findings"]["confirmed"][0]["meta"]
                         ["final_severity"], "alta")
        rep = self.board("report")
        self.assertEqual(rep["audit_precision"]["confirmed"], 1)
        self.assertEqual(rep["audit_precision"]["precision"], 1.0)

    def test_snapshot_findings_orden_bucket_score(self):
        a = self.finding(summary="menor", location="a@1", bucket="planificar",
                         impact=5, risk=5, exposure=5, effort=1)
        b = self.finding(summary="urgente", location="b@1", bucket="hacer-ya",
                         impact=1, risk=1, exposure=1, effort=5)
        for ev in (a, b):
            self.board("verdict", str(ev["seq"]), "--by", "lider",
                       "--status", "confirmed", "--final-severity", "media",
                       "--reason", "reproducido", "--evidence", "reproducido")
        snap = self.board("snapshot", "--findings", "--json")
        self.assertEqual([d["seq"] for d in snap["findings"]["confirmed"]],
                         [b["seq"], a["seq"]])

    def test_claim_source_research_y_next(self):
        q = self.board("publish", "lider", "question", "subpregunta 1?")
        self.board("publish", "ana", "claim", "sin enlace", expect_ok=False)
        c = self.board("publish", "ana", "claim", "X es verdad",
                       "--reply-to", str(q["seq"]))
        self.board("publish", "ana", "source", "fuente mala",
                   "--reply-to", str(c["seq"]), "--meta",
                   self.meta(url="https://e.example"), expect_ok=False)
        self.board("publish", "ana", "source", "fuente 1",
                   "--reply-to", str(c["seq"]), "--meta", self.meta(
                       url="https://a.example", date="2026-12-01",
                       primary=True, independence_group="paper-a"))
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "claim-fuentes-insuficientes"]
        self.assertEqual([x["seq"] for x in acts], [c["seq"]])
        self.board("publish", "beto", "source", "fuente 2",
                   "--reply-to", str(c["seq"]), "--meta", self.meta(
                       url="https://b.example", date="2026-12-02",
                       primary=False, independence_group="blog-b"))
        snap = self.board("snapshot", "--research", "--json")
        claim = snap["research"]["claims"][0]
        self.assertEqual(claim["independent_sources"], 2)
        rep = self.board("report")
        self.assertEqual(rep["research_coverage"]["coverage"], 1.0)

    def test_hypothesis_reproduction_next(self):
        self.board("publish", "ana", "hypothesis", "h", "--meta",
                   self.meta(prediction="p"), expect_ok=False)
        h = self.board("publish", "ana", "hypothesis", "es la cache",
                       "--meta", self.meta(prediction="sin cache no falla",
                                           experiment="desactivar cache"))
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "hypothesis-sin-experiment"]
        self.assertEqual([x["seq"] for x in acts], [h["seq"]])
        self.board("publish", "ana", "experiment", "probado",
                   "--reply-to", str(h["seq"]))
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "hypothesis-sin-experiment"]
        self.assertEqual(acts, [])
        self.board("publish", "ana", "reproduction", "repro", "--meta",
                   self.meta(command="pytest -x", rate="3/50"))
        self.board("publish", "ana", "reproduction", "repro mala",
                   "--meta", self.meta(command="pytest"), expect_ok=False)

    def test_measurement_attempt_delta_y_puerta_optimizar(self):
        self.board("init", "--objective", "rapido", "--mode", "optimizar",
                   "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("task", "t1", "--title", "optimizar arranque")
        self.board("claim", "t1", "ana")
        self.board("task-status", "t1", "done", "--evidence", "creo que va",
                   expect_ok=False)  # sin mediciones no cierra
        self.board("publish", "ana", "measurement", "base mala", "--meta",
                   self.meta(metric="arranque", value="mil", unit="ms",
                              phase="baseline", direction="lower"),
                   expect_ok=False)
        self.board("publish", "ana", "measurement", "baseline", "--task", "t1",
                   "--meta", self.meta(
                       metric="arranque", value=1000, unit="ms",
                       phase="baseline", direction="lower", dispersion=50,
                       baseline_exception="arranque en frio unico medible"))
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "measurement-sin-after"]
        self.assertEqual(len(acts), 1)
        self.board("publish", "ana", "measurement", "despues", "--task", "t1",
                   "--meta", self.meta(metric="arranque", value=800,
                                       unit="ms", phase="after",
                                       direction="lower"))
        self.board("publish", "ana", "attempt", "indice", "--meta",
                   self.meta(change="indice en tabla", verdict="keep"))
        snap = self.board("snapshot", "--attempts", "--json")
        d = snap["attempts"]["deltas"][0]
        self.assertEqual(d["delta_pct"], -20.0)
        self.assertTrue(d["exceeds_dispersion"])
        self.board("task-status", "t1", "done", "--evidence", "1000->800ms")

    def test_parity_puerta_y_zones(self):
        self.board("task", "z1", "--title", "migrar zona a",
                   "--meta", self.meta(zone="a"))
        self.board("claim", "z1", "ana")
        self.board("publish", "ana", "parity-result", "paridad a", "--meta",
                   self.meta(zone="a", green=True, old_remaining=3))
        self.board("task-status", "z1", "done", "--evidence", "casi",
                   expect_ok=False)
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "parity-viejo-restante"]
        self.assertEqual(len(acts), 1)
        self.board("publish", "ana", "parity-result", "paridad a ok",
                   "--meta", self.meta(zone="a", green=True, old_remaining=0,
                             command="pytest -q"))
        snap = self.board("snapshot", "--zones", "--json")
        self.assertEqual((snap["zones"]["migrated"], snap["zones"]["total"]),
                         (1, 1))
        self.board("task-status", "z1", "done", "--evidence", "paridad ok")

    def test_approval_incident_mode_change(self):
        self.board("publish", "ana", "approval-request", "desplegar",
                   "--meta", self.meta(scope="deploy-prod"))
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        self.assertIn("approval-pendiente", acts)
        self.board("publish", "lider", "approval", "aprobado", "--meta",
                   self.meta(scope="deploy-prod", hash="abc1234",
                              expires="2000-01-01T00:00:00+00:00"))
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        # caducada no salda la request: sigue pendiente
        self.assertIn("approval-pendiente", acts)
        self.assertIn("approval-caducada", acts)
        self.board("publish", "ana", "incident", "caida", "--meta",
                   self.meta(state="open", incident_id="inc1"))
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        self.assertIn("incident-sin-mitigar", acts)
        self.board("publish", "ana", "incident", "mitigado", "--meta",
                   self.meta(state="mitigated", incident_id="inc1"))
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        self.assertNotIn("incident-sin-mitigar", acts)
        self.board("publish", "lider", "mode-change", "a arreglar",
                   "--meta", self.meta(**{"from": "arreglar/estandar",
                                          "to": "arreglar/expres",
                                          "reason": "causa conocida"}))
        rep = self.board("report")
        self.assertEqual((rep["mode"], rep["level"]), ("arreglar", "expres"))

    def test_task_parent_meta_reopens(self):
        self.board("task", "padre", "--title", "principal")
        self.board("task", "hija", "--title", "sub", "--parent", "padre",
                   "--meta", self.meta(zone="ui"))
        self.board("task", "huerfana", "--title", "tarea de prueba", "--parent", "nope",
                   expect_ok=False)
        self.board("claim", "hija", "ana")
        self.board("task-status", "hija", "review", "--evidence", "v1")
        self.board("task-status", "hija", "running")
        self.board("task-status", "hija", "review", "--evidence", "v2")
        self.board("task-status", "hija", "running")
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "tarea-reabierta"]
        self.assertEqual([(x["task"], x["reopens"]) for x in acts],
                         [("hija", 2)])
        snap = self.board("snapshot", "--json")
        hija = [t for t in snap["tasks"] if t["id"] == "hija"][0]
        self.assertEqual(hija["parent_id"], "padre")
        self.assertEqual(json.loads(hija["meta"])["zone"], "ui")

    def test_reservations_task_ttl_release(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("task", "t2", "--title", "tarea y")
        # reserve --task exige tarea viva del propio agente (c04)
        claim1 = self.board("claim", "t1", "ana")
        self.board("claim", "t2", "ana")
        r = self.board("reserve", "ana", "--files", "src/ui/*",
                       "--task", "t1", "--ttl-min", "30")
        self.assertIsNotNone(r["expires_at"])
        self.board("reserve", "ana", "--files", "src/db/*", "--task", "t2")
        # 495: release de tarea viva exige fencing token
        self.board("release", "ana", "--task", "t1", expect_ok=False)
        out = self.board("release", "ana", "--task", "t1",
                         "--lease-token", claim1["lease_token"])
        self.assertEqual(out["released"], 1)
        self.board("reserve", "beto", "--files", "src/ui/main.kt")
        self.board("reserve", "beto", "--files", "src/db/api.kt",
                   expect_ok=False)
        # Reserva caducada no bloquea.
        import sqlite3
        con = sqlite3.connect(self.db)
        con.execute("UPDATE reservations SET expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE owner='ana'")
        con.commit(); con.close()
        self.board("reserve", "beto", "--files", "src/db/api.kt")

    def test_usage_proveedores_y_coste_por_exito(self):
        self.board("init", "--objective", "x", "--mode", "crear", "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("agent", "gemini", "--role", "externo")
        self.board("publish", "lider", "phase0", "fase 0", "--meta",
                   self.meta(scope="crear cosa nueva", decision="propio",
                             kind="hibrido", options=["propio", "comprar"],
                             reuse=["base"]))
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "ana")
        self.board("cost", "t1", "--agent", "ana",
                   "--input-tokens", "1000",
                   "--output-tokens", "200", "--provider", "claude",
                   "--phase", "implementacion")
        self.board("cost", "-", "--input-tokens", "5000",
                   "--output-tokens", "500", "--provider", "gemini",
                   "--agent", "gemini", "--phase", "mapa")
        self.board("task-status", "t1", "done", "--evidence", "hecho verificado")
        self.board("close", "--outcome", "success")
        rep = self.board("report")
        self.assertEqual(rep["tokens_by_provider"]["claude"]["total_tokens"],
                         1200)
        self.assertEqual(rep["tokens_by_provider"]["gemini"]["total_tokens"],
                         5500)
        self.assertEqual(rep["cost_per_done_task"]["total_tokens"], 6700)
        self.assertEqual(rep["cost_per_success"]["total_tokens"], 6700)

    def test_context_incluye_detail_y_meta(self):
        self.board("publish", "lider", "note", "con detalle",
                   "--topics", "ui", "--detail", "detalle importante",
                   "--meta", self.meta(clave="valor-meta"))
        ctx = self.board("context", "ana")
        self.assertIn("detalle importante", ctx)
        self.assertIn("valor-meta", ctx)

    def test_impuesto_coordinacion(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        for i in range(10):
            self.board("publish", "lider", "note", f"aviso distinto {i}",
                       "--topics", "ui,db", "--severity", "important")
        acts = [x for x in self.board("next-actions")["actions"]
                if x["action"] == "impuesto-coordinacion"]
        self.assertEqual(len(acts), 1)
        self.assertGreater(acts[0]["deliveries_per_task"], 10)




class BoardAtaqueTest(BoardHarness, unittest.TestCase):
    """Regresiones ataque-enjambre: hallazgos pizarra
    #1,5,6,7,8,13,16,18,19,22,23,24,25,26,27,28,29,32,33 + P0."""

    def setUp(self):
        self._fresh_board(
            ("init", "--objective", "ataque", "--mode", "arreglar"),
            [("agent", "lider", "--role", "lead", "--topics", "todo"),
             ("agent", "ana", "--role", "impl", "--topics", "ui",
              "--files", "src/ui/*"),
             ("agent", "beto", "--role", "impl", "--topics", "db",
              "--files", "src/db/*")])

    def meta(self, **kw):
        return json.dumps(kw)

    def finding(self, author="ana", summary="fallo grave", **extra):
        m = dict(location="a.py:1", scenario="escenario real del fallo", evidence="evidencia real del fallo", fix="arreglo real del fallo",
                 check="comprobacion real del arreglo")
        m.update(extra)
        return self.board("publish", author, "finding", summary,
                          "--severity", "important", "--topics", "ui",
                          "--meta", self.meta(**m))

    # #1 referencias validadas
    def test_referencias_fantasma_rechazadas(self):
        self.board("publish", "fantasma", "note", "x", expect_ok=False)
        self.board("publish", "ana", "note", "x", "--task", "nope",
                   expect_ok=False)
        self.board("publish", "ana", "note", "x", "--reply-to", "999",
                   expect_ok=False)
        self.board("publish", "ana", "note", "x", "--supersedes", "999",
                   expect_ok=False)
        self.board("publish", "ana", "note", "x", "--to", "fantasma",
                   expect_ok=False)
        self.board("claim", "nope", "ana", expect_ok=False)
        self.board("task", "t1", "--title", "tarea de prueba")
        self.board("claim", "t1", "fantasma", expect_ok=False)
        self.board("task", "t2", "--title", "tarea de prueba", "--depends", "futura",
                   expect_ok=False)
        self.board("task", "t2", "--title", "tarea de prueba", "--depends", "t1")
        self.board("task", "t1", "--title", "tarea de prueba", "--depends", "t2",
                   expect_ok=False)  # ciclo
        self.board("reserve", "fantasma", "--files", "src/*",
                   expect_ok=False)
        self.board("heartbeat", "fantasma", expect_ok=False)
        self.board("inbox", "fantasma", expect_ok=False)

    # #5/#7/#29 info, broadcast, suscriptor tardio, ack-all discriminado
    def test_info_solo_explicito_y_broadcast_important(self):
        ev = self.board("publish", "lider", "note", "info ui",
                        "--topics", "ui")
        self.assertEqual(ev["delivered_to"], [])
        ev = self.board("publish", "lider", "note", "info directa",
                        "--to", "ana")
        self.assertEqual(ev["delivered_to"], ["ana"])
        ev = self.board("publish", "lider", "discovery", "broadcast",
                        "--severity", "critical")
        self.assertEqual(set(ev["delivered_to"]), {"ana", "beto"})
        r = self.board("ack-all", "ana", "ajusto")
        self.assertEqual(r["acked"], 1)  # solo la info
        self.assertEqual(r["pending_by_severity"].get("critical"), 1)
        rep = self.board("report")
        self.assertEqual(rep["coordination"]["info_deliveries"], 1)
        self.assertIn("ack_rate", rep["coordination"])

    def test_suscriptor_tardio_recibe_previos(self):
        ev = self.board("publish", "lider", "discovery", "antes",
                        "--topics", "ui", "--severity", "important")
        self.board("publish", "lider", "note", "info antes",
                   "--topics", "ui")
        out = self.board("agent", "tardio", "--role", "impl",
                         "--topics", "ui")
        self.assertEqual(out["backfilled"], 1)
        inbox = self.board("inbox", "tardio")
        self.assertEqual([i["event_seq"] for i in inbox], [ev["seq"]])
        r = self.board("wait", "tardio", "--seconds", "1")
        self.assertEqual(r["avisos"][0]["event_seq"], ev["seq"])

    # #7 normalizacion y glob correcto, no simetrico
    def test_suscripciones_normalizadas(self):
        self.board("agent", "dir", "--role", "impl", "--files", "./SRC/UI/")
        ev = self.board("publish", "lider", "discovery", "en ui",
                        "--files", "src/ui/nested/main.kt",
                        "--severity", "important")
        self.assertIn("dir", ev["delivered_to"])  # directorio + ./ + caso
        self.board("agent", "directo", "--role", "impl",
                   "--files", "src/db/*")
        ev = self.board("publish", "lider", "discovery", "anidado db",
                        "--files", "src/db/sub/api.kt",
                        "--severity", "important")
        self.assertNotIn("directo", ev["delivered_to"])  # * no cruza /
        ev = self.board("publish", "lider", "discovery", "directo db",
                        "--files", "./src/db/api.kt",
                        "--severity", "important")
        self.assertIn("directo", ev["delivered_to"])
        # No simetrico: suscrito a tema concreto no recibe tema glob literal
        ev = self.board("publish", "lider", "discovery", "glob literal",
                        "--topics", "ui*", "--severity", "important")
        self.assertNotIn("ana", ev["delivered_to"])
        ctx = self.board("context", "dir")
        self.assertIn("en ui", ctx)

    # #18/#22 verdict independencia, meta reservada, historial, pipeline
    def test_verdict_registrado_meta_reservada_e_historial(self):
        ev = self.board("publish", "ana", "finding", "con meta trucada",
                        "--meta", self.meta(
                            location="a.py:1", scenario="escenario real del fallo", evidence="evidencia real del fallo",
                            fix="arreglo real del fallo", check="comprobacion real del arreglo", verdict="confirmed",
                            verifier="ana", final_severity="critica"))
        self.assertEqual(ev["status"], "proposed")
        self.assertNotIn("verdict", ev["meta"])
        self.board("verdict", str(ev["seq"]), "--by", "fantasma",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "ok", expect_ok=False)
        self.board("verdict", str(ev["seq"]), "--by", "ana",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "yo", expect_ok=False)
        out = self.board("verdict", str(ev["seq"]), "--by", "lider",
                         "--status", "rejected", "--final-severity", "baja",
                         "--reason", "no reproduce")
        self.assertEqual(len(out["verdict_history"]), 1)
        # Resucitar sin evidencia nueva: no. Con evidencia y otro: si.
        self.board("verdict", str(ev["seq"]), "--by", "beto",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "si era", expect_ok=False)
        self.board("verdict", str(ev["seq"]), "--by", "lider",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "si era", "--evidence", "repro 3/3",
                   expect_ok=False)  # mismo verificador terminal
        out = self.board("verdict", str(ev["seq"]), "--by", "beto",
                         "--status", "confirmed", "--final-severity", "alta",
                         "--reason", "si era", "--evidence", "repro 3/3")
        self.assertEqual(len(out["verdict_history"]), 2)
        snap = self.board("snapshot", "--audit", "--json")
        self.assertEqual(snap["audit"]["pipeline"]["confirmed"], 1)
        self.assertEqual(snap["audit"]["verdict_coverage"], 1.0)
        self.assertEqual(snap["audit"]["confirmed_by_final_severity"],
                         {"alta": 1})

    # #26/#28 done con dueno, token y test-result estructurado
    def test_done_exige_by_token_y_test_result(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        claim = self.board("claim", "t1", "ana")
        self.raw("task-status", "t1", "done", "--evidence", "tests ok",
                 expect_ok=False)  # sin --by
        self.raw("task-status", "t1", "done", "--by", "beto",
                 "--lease-token", claim["lease_token"],
                 "--evidence", "tests ok", expect_ok=False)  # no dueno
        self.raw("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", "viejo", "--evidence", "tests ok",
                 expect_ok=False)  # fencing
        self.raw("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", claim["lease_token"],
                 "--evidence", "tests ok", expect_ok=False)  # sin test-result
        self.raw("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", claim["lease_token"],
                 "--evidence", "tests FALLARON", expect_ok=False)
        self.board("publish", "ana", "test-result", "rojo", "--task", "t1",
                   "--confidence", "verified", "--meta", self.meta(
                       command="pytest", exit_code=1, sha=SHA))
        snap = self.board("snapshot", "--json")
        rojo = [e for e in snap["recent_events"]
                if e["type"] == "test-result"][0]
        self.assertEqual(rojo["status"], "proposed")  # no nace verified
        self.raw("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", claim["lease_token"],
                 "--evidence", "tests ok", expect_ok=False)  # exit != 0
        self.board("publish", "ana", "test-result", "incompleto",
                   "--task", "t1", "--meta", self.meta(command="pytest"),
                   expect_ok=False)
        self.board("publish", "ana", "test-result", "verde", "--task", "t1",
                   "--confidence", "verified", "--meta", self.meta(
                       command="pytest", exit_code=0, sha=SHA))
        out = self.raw("task-status", "t1", "done", "--by", "ana",
                       "--lease-token", claim["lease_token"],
                       "--evidence", "tests ok")
        self.assertEqual(out["status"], "done")

    # #13 zombie tras reclaim, heartbeat caducada, reservas liberadas
    def test_zombie_no_cierra_tras_reclaim(self):
        import sqlite3
        self.board("task", "t1", "--title", "tarea de prueba", "--files", "src/ui/*")
        claim = self.board("claim", "t1", "ana")
        self.board("reserve", "ana", "--files", "src/ui/*", "--task", "t1")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET lease_expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE id='t1'")
        con.commit(); con.close()
        hb = self.raw("heartbeat", "ana", "--token", claim["lease_token"])
        self.assertEqual(hb["leases_renewed"], 0)
        self.assertEqual(hb["expired_tasks"], ["t1"])
        r = self.board("reclaim", "--by", "beto")
        self.assertEqual(r["claimed"], ["t1"])
        self.assertEqual(r["released_reservations"], 1)
        # La reserva del muerto ya no bloquea al nuevo dueno.
        self.board("reserve", "beto", "--files", "src/ui/main.kt",
                   "--task", "t1")
        self.board("publish", "beto", "test-result", "verde", "--task", "t1",
                   "--meta", self.meta(command="pytest", exit_code=0,
                                       sha=SHA))
        self.raw("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", claim["lease_token"],
                 "--evidence", "yo lo hice", expect_ok=False)  # zombie
        out = self.raw("task-status", "t1", "done", "--by", "beto",
                       "--lease-token", r["lease_tokens"]["t1"],
                       "--evidence", "hecho")
        self.assertEqual(out["status"], "done")

    # #6 paridad no evadible
    def test_paridad_refactorizar_no_evadible(self):
        self.board("init", "--objective", "refactor",
                   "--mode", "refactorizar", "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("task", "sinzona", "--title", "tarea de prueba")
        self.board("claim", "sinzona", "ana")
        self.board("task-status", "sinzona", "done", "--evidence", "hecho verificado",
                   expect_ok=False)
        self.board("task", "z1", "--title", "tarea de prueba", "--meta",
                   self.meta(zone="a"))
        self.board("claim", "z1", "ana")
        self.board("task-status", "z1", "done", "--evidence", "hecho verificado",
                   expect_ok=False)  # sin parity-result
        self.board("publish", "ana", "parity-result", "roja", "--meta",
                   self.meta(zone="a", green=False, old_remaining=0))
        self.board("task-status", "z1", "done", "--evidence", "hecho verificado",
                   expect_ok=False)  # en rojo aunque old=0
        self.board("publish", "ana", "parity-result", "verde", "--meta",
                   self.meta(zone="a", green=True, old_remaining=0,
                             command="pytest -q"))
        self.board("task-status", "z1", "done", "--evidence", "hecho verificado")
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        self.assertIn("tarea-sin-zona-paridad", acts)

    # #9/#15/#22 tipos nuevos y puertas crear/auditar
    def test_phase0_contract_integration_y_puertas(self):
        self.board("init", "--objective", "nuevo", "--mode", "crear",
                   "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("task", "t1", "--title", "implementar")
        self.board("claim", "t1", "ana", expect_ok=False)  # sin phase0
        self.board("publish", "ana", "phase0", "mal", "--meta",
                   self.meta(scope="x"), expect_ok=False)
        self.board("publish", "ana", "phase0", "fase 0", "--meta",
                   self.meta(scope="crear cosa nueva", decision="propio",
                             kind="hibrido", options=["propio", "fork"],
                             reuse=["lib"]))
        self.board("claim", "t1", "ana")
        self.board("publish", "ana", "contract", "api v1", "--meta",
                   self.meta(interface="api", version="1",
                             parties=["ana", "beto"], breaking=False))
        self.board("publish", "ana", "contract", "mal", "--meta",
                   self.meta(interface="api"), expect_ok=False)
        self.board("publish", "ana", "integration", "merge", "--meta",
                   self.meta(branch="feat", sha=SHA, state="merged"),
                   expect_ok=False)  # merged exige merged_sha
        self.board("publish", "ana", "integration", "merge", "--meta",
                   self.meta(branch="feat", sha=SHA, state="merged",
                             merged_sha=SHA))

    def test_close_auditar_con_pending_bloquea_success(self):
        self.board("init", "--objective", "auditar", "--mode", "auditar",
                   "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.finding()
        self.board("close", "--outcome", "success", expect_ok=False)
        out = self.board("close", "--outcome", "abandoned",
                         "--reason", "sin tiempo", "--agent", "lider")
        self.assertEqual(out["outcome"], "abandoned")
        self.board("close", "--outcome", "success",
                   expect_ok=False)  # re-cerrar sin --force

    # #19 reservas solape/TTL/renovacion/visibilidad
    def test_reservas_solape_ttl_y_heartbeat(self):
        self.board("task", "t1", "--title", "tarea de prueba")
        claim = self.board("claim", "t1", "ana")
        r = self.board("reserve", "ana", "--files", "src/ui/*",
                       "--task", "t1")
        self.assertIsNotNone(r["expires_at"])  # TTL por defecto
        self.board("reserve", "beto", "--files", "src/ui/*.kt",
                   expect_ok=False)  # glob-glob
        self.board("reserve", "beto", "--files", "./src/ui",
                   expect_ok=False)  # directorio equivalente
        self.board("reserve", "beto", "--files", "src/db/*.py")
        self.board("reserve", "ana", "--files", "src/db/*.kt")  # no solapa
        snap = self.board("snapshot")
        self.assertIn("Reservas activas", snap)
        self.assertIn("src/ui/*", snap)
        import sqlite3
        con = sqlite3.connect(self.db)
        con.execute("UPDATE reservations SET expires_at="
                    "'2999-01-01T00:00:00+00:00' WHERE owner='ana'")
        con.commit(); con.close()
        hb = self.raw("heartbeat", "ana", "--token", claim["lease_token"])
        self.assertEqual(hb["leases_renewed"], 1)
        self.assertGreaterEqual(hb["reservations_renewed"], 1)

    # #8/#33 coste desconocido, precision denominador completo
    def test_report_coste_desconocido_y_precision_total(self):
        rep = self.board("report")
        self.assertFalse(rep["cost_known"])
        self.assertIsNone(rep["cost_totals"])
        self.assertIsNone(rep["tokens_by_provider"])
        self.assertIsNone(rep["cost_per_success"])
        a = self.finding(summary="confirmado")
        self.finding(summary="pendiente de verdict", location="b.py:2")
        self.board("verdict", str(a["seq"]), "--by", "lider",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "reproducido", "--evidence", "reproducido")
        rep = self.board("report")
        self.assertEqual(rep["audit_precision"]["total"], 2)
        self.assertEqual(rep["audit_precision"]["precision"], 0.5)
        self.assertEqual(rep["audit_precision"]["precision_decided"], 1.0)
        self.assertEqual(rep["audit_precision"]["verdict_coverage"], 0.5)
        self.assertGreaterEqual(rep["important_findings"], 2)
        acts = [x["action"] for x in self.board("next-actions")["actions"]]
        self.assertIn("coste-sin-registrar", acts)
        self.assertIn("finding-sin-verdict", acts)

    # P0 init/close auto-registro
    def test_init_exige_modo_y_registra_nivel(self):
        self.raw("init", "--objective", "sin modo", expect_ok=False)
        out = self.board("init", "--objective", "con modo",
                         "--mode", "investigar", "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.assertEqual(out["level"], "estandar")
        self.assertTrue(out["run_id"])
        self.board("close", "--outcome", "success",
                   expect_ok=False)  # investigar sin claims con fuentes
        out = self.board("close", "--outcome", "dissolved",
                         "--reason", "no hacia falta equipo")
        self.assertFalse(out["cost_known"])

    # #23/#24/#25 migracion reconciliada, jlist seguro, downgrade
    def test_migracion_reconcilia_mezcla_y_dato_corrupto(self):
        import sqlite3
        # Version mezclada: JSON dice db, normalizadas no; entrega critica
        # perdida; last_seen sin heredar.
        ev = self.board("publish", "lider", "discovery", "critica db",
                        "--topics", "db", "--severity", "critical")
        self.board("ack", "beto", str(ev["seq"]), "ajusto")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE agents SET topics='[\"db\",\"ui\"]',"
                    " last_seen_seq=7 WHERE name='ana'")
        con.execute("DELETE FROM deliveries WHERE recipient='ana'")
        con.commit(); con.close()
        inbox = self.board("inbox", "ana")  # connect reconcilia
        self.assertIn(ev["seq"], [i["event_seq"] for i in inbox])
        con = sqlite3.connect(self.db)
        seen = con.execute("SELECT last_seen_seq FROM agent_seen"
                           " WHERE agent='ana' AND namespace=''").fetchone()
        topics = {r[0] for r in con.execute(
            "SELECT topic FROM agent_topics WHERE agent='ana'")}
        version = con.execute("PRAGMA user_version").fetchone()[0]
        con.close()
        self.assertEqual(seen[0], 7)
        self.assertEqual(topics, {"db", "ui"})
        self.assertEqual(version, 3)
        # topics string JSON no se trocea; invalido no brickea
        con = sqlite3.connect(self.db)
        con.execute("UPDATE agents SET topics='\"ui\"' WHERE name='ana'")
        con.execute("UPDATE agents SET topics='no-json' WHERE name='beto'")
        con.commit(); con.close()
        self.board("snapshot", "--json")
        con = sqlite3.connect(self.db)
        ana_topics = con.execute("SELECT topics FROM agents"
                                 " WHERE name='ana'").fetchone()[0]
        con.execute("PRAGMA user_version=99")
        con.commit(); con.close()
        # Union reconciliada: el string "ui" no se trocea ni borra lo demas
        self.assertEqual(json.loads(ana_topics), ["db", "ui"])
        r = self.raw("snapshot", expect_ok=False)
        self.assertIn("version futura", r.stdout + r.stderr)

    # #27 backup/restore/integrity, vaciada no renace, corrupta limpia
    def test_backup_restore_integrity_y_vaciada(self):
        self.board("publish", "lider", "decision", "antes",
                   "--confidence", "verified")
        version_backup = self.board("snapshot", "--json")["version"]
        backup = os.path.join(self.dir, "backup.db")
        out = self.board("backup", backup)
        self.assertTrue(out["sha256"])
        self.board("backup", backup, expect_ok=False)  # ya existe
        integ = self.board("integrity")
        self.assertTrue(integ["ok"])
        self.assertEqual(integ["user_version"], 3)
        self.board("publish", "lider", "decision", "despues",
                   "--confidence", "verified")
        version_despues = self.board("snapshot", "--json")["version"]
        self.assertGreater(version_despues, version_backup)
        self.board("restore", backup, expect_ok=False)  # exige --yes
        mal = os.path.join(self.dir, "mal.db")
        with open(mal, "wb") as f:
            f.write(b"esto no es sqlite" * 10)
        self.board("restore", mal, "--yes", expect_ok=False)
        self.assertEqual(self.board("snapshot", "--json")["version"],
                         version_despues)
        out = self.board("restore", backup, "--yes")
        self.assertTrue(out["integrity"]["ok"])
        self.assertEqual(self.board("snapshot", "--json")["version"],
                         version_backup)
        # Borrada con marcador: no renace en silencio
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(self.db + suffix):
                os.unlink(self.db + suffix)
        r = self.raw("snapshot", expect_ok=False)
        self.assertIn("no se recrea en silencio", r.stdout + r.stderr)
        out = self.board("init", "--objective", "nueva", "--mode", "crear")
        self.assertTrue(out["recreated"])

    def test_db_corrupta_error_limpio_sin_traceback(self):
        otra = os.path.join(self.dir, "corrupta.db")
        with open(otra, "wb") as f:
            f.write(os.urandom(2048))
        r = subprocess.run([sys.executable, BOARD, "--db", otra, "snapshot"],
                           capture_output=True, text=True, timeout=TIMEOUT)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    # #16/#32 busy: publish espera/reintenta y no pierde el evento
    def test_publish_con_lock_ocupado_no_pierde_evento(self):
        import sqlite3
        import threading
        con = sqlite3.connect(self.db, isolation_level=None,
                              check_same_thread=False)
        con.execute("BEGIN IMMEDIATE")
        con.execute("UPDATE run SET repo='x' WHERE id=1")

        def release():
            import time
            time.sleep(0.6)
            con.execute("COMMIT")
            con.close()
        t = threading.Thread(target=release)
        t.start()
        ev = self.board("publish", "lider", "discovery", "bajo lock",
                        "--topics", "ui", "--severity", "important")
        t.join()
        self.assertIn("ana", ev["delivered_to"])

    def test_matching_directo_modulo(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("boardmod2", BOARD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(mod.patterns_overlap("src/ui/*", "src/ui/*.kt"))
        self.assertFalse(mod.patterns_overlap("src/ui/*", "src/db/*"))
        self.assertFalse(mod.patterns_overlap("src/*.kt", "src/*.py"))
        self.assertTrue(mod.patterns_overlap("src/**", "src/a/b.kt"))
        self.assertTrue(mod.patterns_overlap("./src/ui", "src/ui/main.kt"))
        self.assertFalse(mod.pattern_match("src/ui/main.kt", "src/ui/*"))
        self.assertEqual(mod.jlist('"ui"'), ["ui"])
        self.assertEqual(mod.jlist("basura"), [])

class AckCosteAutomaticoTest(BoardBase, unittest.TestCase):
    def test_close_success_exige_ack_important(self):
        ev = self.board("publish", "ana", "discovery", "ojo db",
                        "--topics", "db", "--severity", "important")
        r = self.board("close", "--outcome", "success",
                       "--cost-unknown-reason", "sin medidor",
                       expect_ok=False)
        self.assertIn("sin ack", r.stderr + r.stdout)
        inbox = self.board("inbox", "beto")
        self.assertTrue(inbox[0]["ack_required"])
        self.assertIn("ack beto", inbox[0]["ack_command"])
        ctx = self.board("context", "beto")
        self.assertIn("OBLIGATORIO", ctx)
        self.board("ack", "beto", str(ev["seq"]), "ajusto")
        out = self.board("close", "--outcome", "success",
                         "--errors-before", "1", "--errors-after", "0",
                         "--cost-unknown-reason", "sin medidor")
        self.assertEqual(out["cost_unknown_reason"], "sin medidor")
        self.assertFalse(out["cost_known"])
        rep = self.board("report")
        self.assertEqual(rep["cost_unknown_reason"], "sin medidor")

    def test_close_success_exige_coste_o_motivo_y_captura_en_cierre(self):
        self.board("close", "--outcome", "success", expect_ok=False)
        out = self.board("close", "--outcome", "success",
                         "--errors-before", "1", "--errors-after", "0",
                         "--input-tokens", "1000",
                         "--output-tokens", "250")
        self.assertTrue(out["cost_known"])
        rep = self.board("report")
        self.assertEqual(rep["cost_totals"]["gen_ai.usage.total_tokens"],
                         1250)
        self.assertIsNone(rep["cost_unknown_reason"])


class InformeFinalTest(BoardBase, unittest.TestCase):
    def test_close_success_sin_informe_bloqueado_y_con_informe_ok(self):
        r = self.board("close", "--outcome", "success",
                       "--cost-unknown-reason", "sin medidor",
                       expect_ok=False, inject=False)
        self.assertIn("sin informe final", r.stderr + r.stdout)
        out = self.board("close", "--outcome", "success",
                         "--cost-unknown-reason", "sin medidor",
                         "--report-resultado", "app construida",
                         "--report-evidencia", "15 tests y CI en verde",
                         "--report-pendiente", "ninguno",
                         "--errors-before", "1", "--errors-after", "0",
                         "--agent", "lider", inject=False)
        self.assertEqual(out["outcome"], "success")
        rep = self.board("report")
        self.assertEqual(rep["final_report"]["resultado"],
                         "app construida")
        self.assertEqual(rep["final_report"]["pendiente"], "ninguno")


if __name__ == "__main__":
    unittest.main()

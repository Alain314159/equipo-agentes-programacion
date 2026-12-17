#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import unittest

BOARD = os.path.join(os.path.dirname(__file__), "..", "scripts", "board.py")


class BoardTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "board.db")
        self.board("init", "--objective", "probar", "--acceptance", "tests verdes")
        self.board("agent", "lider", "--role", "lead", "--topics", "todo")
        self.board("agent", "ana", "--role", "impl", "--topics", "ui",
                 "--files", "src/ui/*")
        self.board("agent", "beto", "--role", "impl", "--topics", "db",
                 "--files", "src/db/*")

    def board(self, *args, expect_ok=True):
        r = subprocess.run([sys.executable, BOARD, "--db", self.db, *args],
                           capture_output=True, text=True)
        if expect_ok and r.returncode != 0:
            self.fail(f"{args} fallo: {r.stderr}{r.stdout}")
        if not expect_ok:
            self.assertNotEqual(r.returncode, 0, f"{args} debio fallar")
            return r
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout

    def test_routing_only_relevant(self):
        ev = self.board("publish", "ana", "discovery", "la UI usa X",
                      "--topics", "ui", "--severity", "important")
        self.assertNotIn("beto", ev["delivered_to"])
        self.assertNotIn("ana", ev["delivered_to"])
        ev2 = self.board("publish", "ana", "interface-change", "cambia la API db",
                       "--files", "src/db/api.kt", "--severity", "critical",
                       "--confidence", "verified", "--evidence", "test 1")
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
        self.board("task", "t1", "--title", "x")
        self.board("claim", "t1", "ana")
        self.board("task-status", "t1", "done", expect_ok=False)

    def test_dependencies_and_claim_conflict(self):
        self.board("task", "t1", "--title", "base")
        self.board("task", "t2", "--title", "encima", "--depends", "t1")
        self.board("claim", "t2", "ana", expect_ok=False)
        self.board("claim", "t1", "ana")
        self.board("claim", "t1", "beto", expect_ok=False)
        self.board("task-status", "t1", "done", "--evidence", "ok")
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
        self.assertEqual(snap["version"], 1)
        rep = self.board("report")
        self.assertEqual(rep["events"], 1)

    def test_watch_sees_new_event(self):
        self.board("publish", "ana", "note", "hola", "--topics", "db")
        r = subprocess.run([sys.executable, BOARD, "--db", self.db,
                            "watch", "--since", "0", "--seconds", "1"],
                           capture_output=True, text=True)
        self.assertIn("hola", r.stdout)
        self.assertIn("beto", r.stdout)


if __name__ == "__main__":
    unittest.main()


class BoardV2Test(BoardTest):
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
        r = self.board("ack-all", "ana", "ajusto")
        self.assertEqual(r["acked"], 2)
        self.assertEqual(self.board("inbox", "ana"), [])


class BoardReviewDepTest(BoardTest):
    def test_review_status_unblocks_dependent(self):
        self.board("task", "impl", "--title", "implementar")
        self.board("task", "rev", "--title", "revisar", "--depends", "impl")
        self.board("claim", "impl", "ana")
        self.board("task-status", "impl", "review", "--evidence", "commit x")
        self.board("claim", "rev", "beto")


class BoardV3Test(BoardTest):
    def test_memory_between_jobs(self):
        mem = os.path.join(self.dir, "memoria.md")
        self.board("init", "--objective", "otro", "--memory", mem)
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


class TestAgentDoneStopsDeliveries(BoardTest):
    def test_done_agent_receives_no_new_deliveries(self):
        self.board("agent", "a1", "--role", "impl", "--topics", "cola")
        self.board("agent", "a2", "--role", "impl", "--topics", "cola")
        self.board("task", "t1", "--title", "t")
        self.board("claim", "t1", "a1")
        self.board("task-status", "t1", "done", "--evidence", "ok")
        out = self.board("publish", "a2", "discovery", "nuevo",
                         "--severity", "important", "--topics", "cola")
        self.assertNotIn("a1", out["delivered_to"])


class BoardMejorasTest(unittest.TestCase):
    """Mejoras 2026-12-17: estados, CAS, preguntas, lease, namespaces,
    delta, digest, next-actions, metricas y batch (contrato pizarra #1)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "board.db")
        self.board("init", "--objective", "mejoras")
        self.board("agent", "lider", "--role", "lead", "--topics", "todo")
        self.board("agent", "ana", "--role", "impl", "--topics", "ui")
        self.board("agent", "beto", "--role", "impl", "--topics", "db")

    def board(self, *args, expect_ok=True, stdin=None):
        r = subprocess.run([sys.executable, BOARD, "--db", self.db, *args],
                           capture_output=True, text=True, input=stdin)
        if expect_ok and r.returncode != 0:
            self.fail(f"{args} fallo: {r.stderr}{r.stdout}")
        if not expect_ok:
            self.assertNotEqual(r.returncode, 0, f"{args} debio fallar")
            return r
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout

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
        self.board("ack-all", "beto", "ajusto")
        self.board("task-status", "t1", "done", "--evidence", "ok")
        rep = self.board("report")
        dump = json.dumps(rep, ensure_ascii=False)
        self.assertIn("t1", dump)
        self.assertIn("ana", dump)
        self.assertIn("duration", dump)

    def test_batch_runs_many_commands_one_process(self):
        lines = "\n".join(json.dumps({"argv": a}) for a in [
            ["publish", "lider", "note", "desde batch", "--topics", "ui"],
            ["inbox", "ana"],
        ]) + "\n"
        out = self.board("batch", stdin=lines)
        dump = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
        self.assertIn("desde batch", dump)


class BoardFixCoreTest(unittest.TestCase):
    """Regresiones de los 5 hallazgos de revision (pizarra mejoras #5-#9)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "board.db")
        self.board("init", "--objective", "fixes")
        self.board("agent", "lider", "--role", "lead", "--topics", "todo")
        self.board("agent", "ana", "--role", "impl", "--topics", "ui")
        self.board("agent", "beto", "--role", "impl", "--topics", "db")

    def board(self, *args, expect_ok=True, stdin=None):
        r = subprocess.run([sys.executable, BOARD, "--db", self.db, *args],
                           capture_output=True, text=True, input=stdin)
        if expect_ok and r.returncode != 0:
            self.fail(f"{args} fallo: {r.stderr}{r.stdout}")
        if not expect_ok:
            self.assertNotEqual(r.returncode, 0, f"{args} debio fallar")
            return r
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout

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
            proc.wait(timeout=10)

    def test_reclaim_does_not_steal_renewed_lease(self):
        import sqlite3
        self.board("task", "t1", "--title", "larga")
        self.board("claim", "t1", "ana")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET lease_expires_at="
                    "'2000-01-01T00:00:00+00:00' WHERE id='t1'")
        con.commit(); con.close()
        self.board("heartbeat", "ana")  # renueva: ya no esta caducada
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
        ev = self.board("publish", "lider", "discovery", "hola",
                        "--topics", "ui", "--severity", "important")
        self.assertIn("viejo", ev["delivered_to"])  # backfill de topics
        ctx = self.board("context", "viejo")
        self.assertIn("vieja", ctx)  # status verified migrado, visible


class BoardCostTest(BoardTest):
    def test_cost_acumula_y_report(self):
        self.board("task", "t1", "--title", "x")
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


class BoardStuckTest(BoardTest):
    def actions(self, kind):
        out = self.board("next-actions")
        return [a for a in out["actions"] if a["action"] == kind]

    def test_repetidos_casi_identicos(self):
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
        self.board("task", "t1", "--title", "x")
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
        self.board("task", "t1", "--title", "x")
        self.board("claim", "t1", "ana")
        for i in range(20):
            self.board("publish", "ana", "note", f"paso distinto numero {i} abc{i}")
        got = self.actions("stuck-many-events")
        self.assertEqual(len(got), 1)
        self.assertGreaterEqual(got[0]["events"], 20)

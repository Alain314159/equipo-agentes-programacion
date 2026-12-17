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

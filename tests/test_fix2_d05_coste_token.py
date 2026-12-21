#!/usr/bin/env python3
"""d05: coste automatico (432/434/435/484) + token por agente."""
import importlib.util, json, os, stat, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
spec = importlib.util.spec_from_file_location(
    "board_d05", os.path.join(os.path.dirname(__file__), "..",
                              "scripts", "board.py"))
board = importlib.util.module_from_spec(spec); spec.loader.exec_module(board)
import enjambre, gemini_worker as gw
sys.path.insert(0, os.path.dirname(__file__))
import harness

class Base(unittest.TestCase):
    def setUp(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        self.dir = harness.tempdir(self); self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "x", "--mode", "auditar")
        self.lider = self.ok("agent", "lider", "--role", "lider",
                             "--mint-token")["agent_token"]
        self.ana = self.ok("agent", "ana", "--role", "impl",
                           "--mint-token")["agent_token"]
        self.ok("agent", "legado", "--role", "impl")  # sin hash
    def run_cmd(self, *a):
        return board.run_argv(["--db", self.db, *a])
    def ok(self, *a):
        text, code = self.run_cmd(*a); self.assertEqual(code, 0, text)
        return json.loads(text)
    def bad(self, *a):
        text, code = self.run_cmd(*a); self.assertNotEqual(code, 0, text)
        return text

class TokenTest(Base):
    def test_exige_token_y_legado_sigue(self):
        self.ok("task", "t1", "--title", "uno")
        self.bad("claim", "t1", "ana")                      # sin token
        self.bad("claim", "t1", "ana", "--agent-token", "malo")
        self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        self.bad("publish", "ana", "note", "hola real")
        self.ok("publish", "ana", "note", "hola real",
                "--agent-token", self.ana)
        self.bad("inbox", "ana")
        self.ok("inbox", "ana", "--agent-token", self.ana)
        # legado sin hash: comportamiento anterior
        self.ok("publish", "legado", "note", "sin token legado")
        # env vale
        os.environ["ENJAMBRE_AGENT_TOKEN"] = self.ana
        try: self.ok("inbox", "ana")
        finally: os.environ.pop("ENJAMBRE_AGENT_TOKEN")
        # hash nunca en snapshot
        snap = self.ok("snapshot", "--json")
        self.assertNotIn("token_hash", json.dumps(snap))
        self.assertNotIn(self.ana, json.dumps(snap))
    def test_rotacion_lider(self):
        self.bad("agent", "ana", "--role", "impl", "--rotate-token",
                 "--by", "legado")
        r = self.ok("agent", "ana", "--role", "impl", "--rotate-token",
                    "--by", "lider", "--by-token", self.lider)
        nuevo = r["agent_token"]; self.assertNotEqual(nuevo, self.ana)
        self.bad("inbox", "ana", "--agent-token", self.ana)
        self.ok("inbox", "ana", "--agent-token", nuevo)
    def test_verdict_ack_exigen(self):
        ev = self.ok("publish", "legado", "finding", "fallo real aqui",
                     "--meta", json.dumps(
                         {"location": "a.py:1", "scenario": "s real",
                          "evidence": "e real", "fix": "f real",
                          "check": "c real"}))
        self.bad("verdict", str(ev["seq"]), "--by", "ana",
                 "--status", "uncertain", "--final-severity", "baja",
                 "--reason", "duda real")
        self.ok("verdict", str(ev["seq"]), "--by", "ana",
                "--status", "uncertain", "--final-severity", "baja",
                "--reason", "duda real", "--agent-token", self.ana)

class CosteTest(Base):
    def _done(self):
        self.ok("task", "t1", "--title", "uno")
        c = self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        r = self.ok("task-status", "t1", "done", "--by", "ana",
                    "--lease-token", c["lease_token"],
                    "--agent-token", self.ana,
                    "--evidence", "informe listo")
        return c, r
    def test_done_sin_coste_avisa_y_cost_tras_done_con_lease(self):
        c, r = self._done()
        self.assertFalse(r["cost_registered"]); self.assertIn("cost_warning", r)
        acts = [a["action"] for a in self.ok("next-actions")["actions"]]
        self.assertIn("coste-cobertura-parcial", acts)
        rep = self.ok("report"); cov = rep["cost_coverage"]
        self.assertEqual(cov["tasks_pct"], 0.0)
        # tras auto-done: lease vale, sin lease no (435)
        self.bad("cost", "t1", "--input-tokens", "100")
        self.bad("cost", "t1", "--agent", "legado",
                 "--input-tokens", "100")
        out = self.ok("cost", "t1", "--input-tokens", "100",
                      "--lease-token", c["lease_token"],
                      # 748: la clave se guarda; nunca lleva el
                      # lease (credencial) dentro
                      "--idempotency-key", "t1-ana-coste-1")
        self.assertEqual(out["agent"], "ana")
        self.assertEqual(self.ok("report")["cost_coverage"]["tasks_pct"],
                         100.0)
    def test_done_con_motivo(self):
        self.ok("task", "t1", "--title", "uno")
        c = self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        r = self.ok("task-status", "t1", "done", "--by", "ana",
                    "--lease-token", c["lease_token"],
                    "--agent-token", self.ana,
                    "--evidence", "informe listo",
                    "--cost-unknown-reason",
                    "runtime no entrega usage")
        self.assertEqual(r["cost_unknown_reason"],
                         "runtime no entrega usage")
        cov = self.ok("report")["cost_coverage"]
        self.assertEqual(cov["tasks_cost_unknown_declared"], 1)
        self.assertEqual(cov["tasks_without_cost_or_reason"], 0)
    def test_ingest_usage_idempotente(self):
        c, _ = self._done()
        f = os.path.join(self.dir, "u.jsonl")
        with open(f, "w") as fh:
            fh.write(json.dumps({"agent": "ana", "task": "t1",
                                 "provider": "claude", "model": "m",
                                 "input": 500, "output": 50,
                                 "session": "ses-1"}) + "\n")
            fh.write(json.dumps({"agent": "ana", "task": None,
                                 "input_tokens": 10, "output_tokens": 1,
                                 "session": "ses-2"}) + "\n")
            fh.write('{"agent": "ana", "input": 5}\n')  # sin session
        r = enjambre.ingest_usage(self.db, f, "lider", self.lider)
        self.assertEqual((r["inserted"], len(r["errors"])), (2, 1))
        r2 = enjambre.ingest_usage(self.db, f, "lider", self.lider)
        self.assertEqual((r2["inserted"], r2["duplicates"]), (0, 2))
        rep = self.ok("report")
        self.assertEqual(rep["cost_totals"]["gen_ai.usage.input_tokens"],
                         510)
        self.assertEqual(rep["cost_coverage"]["tasks_pct"], 100.0)

class GeminiTest(unittest.TestCase):
    def test_parse_usage(self):
        u = gw.parse_usage_metadata({"usageMetadata": {
            "promptTokenCount": 100, "candidatesTokenCount": 20,
            "thoughtsTokenCount": 5, "totalTokenCount": 125}})
        self.assertEqual(u, {"input_tokens": 100, "output_tokens": 25,
                             "total_tokens": 125})
        self.assertIsNone(gw.parse_usage_metadata({}))
        texto, uso = gw._extract_gemini_response(json.dumps({
            "candidates": [{"content": {"parts": [{"text": "hola"}]}}],
            "usageMetadata": {"promptTokenCount": 3,
                              "candidatesTokenCount": 2}}))
        self.assertEqual(texto, "hola"); self.assertEqual(uso["input_tokens"], 3)
        self.assertEqual(gw._extract_gemini_response("plano"), ("plano", None))

class LaunchTest(unittest.TestCase):
    def test_launch_token_brief_0600_y_clave(self):
        p = {"objective": "x", "mode": "auditar", "level": "estandar",
             "agents": [{"name": "lider"}, {"name": "ana"}],
             # e05/600: todo agente lanzado reclama una tarea
             "tasks": [{"id": "t1", "agent": "ana", "kind": "audit",
                        "files": ["x.py"], "dentro": "d", "fuera": "f",
                        "contrato": "c", "evidencia": "e", "parada": "p"},
                       {"id": "t2", "agent": "lider", "kind": "audit",
                        "files": ["y.py"], "dentro": "d", "fuera": "f",
                        "contrato": "c", "evidencia": "e", "parada": "p"}]}
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(p, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            brief = open(m["briefs"]["ana"]).read()
            self.assertIn("ENJAMBRE_AGENT_TOKEN=", brief)
            # 564: clave con sha256(lease), nunca el lease en claro
            self.assertIn("sha256sum", brief)
            self.assertNotIn("<tarea>-<agente>-<lease_token>", brief)
            self.assertNotIn("<tarea>-final", brief)
            mode = stat.S_IMODE(os.stat(m["briefs"]["ana"]).st_mode)
            self.assertEqual(mode, 0o600)
            tok = brief.split("ENJAMBRE_AGENT_TOKEN=")[1].split()[0]
            text, code = board.run_argv(["--db", m["db"], "claim", "t1", "ana"])
            self.assertNotEqual(code, 0)
            text, code = board.run_argv(
                ["--db", m["db"], "claim", "t1", "ana",
                 "--agent-token", tok])
            self.assertEqual(code, 0, text)

if __name__ == "__main__":
    unittest.main()

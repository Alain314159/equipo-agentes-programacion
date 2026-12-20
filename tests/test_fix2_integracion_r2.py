#!/usr/bin/env python3
"""Integracion R2: huecos entre clusters d01-d08.

- MCP release con lease/by/by_token (d03 fencing + d05 token).
- MCP close --report-coverage (d02).
- Brief de cierre solo coordinador con report-coverage (d04+d02).
- Coordinador con rol no-lider nace lider en pizarra: rota token
  e ingiere usage (d05)."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import harness  # noqa: E402
import enjambre  # noqa: E402


def _load(name, fn):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, "..", "scripts", fn))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


board = _load("board_r2", "board.py")
mcp = _load("board_mcp_r2", "board_mcp.py")


class Base(unittest.TestCase):
    def setUp(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "integracion r2 real",
                "--mode", "auditar")
        self.lider = self.ok("agent", "lider", "--role", "lider",
                             "--mint-token")["agent_token"]
        self.ana = self.ok("agent", "ana", "--role", "impl",
                           "--mint-token")["agent_token"]

    def ok(self, *a):
        text, code = board.run_argv(["--db", self.db, *a])
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def tool(self, name, args):
        return mcp.call_tool(self.db, name, args)


class McpReleaseTest(Base):
    def test_release_viva_lease_o_lider(self):
        self.ok("task", "t1", "--title", "tarea viva real")
        claim = self.ok("claim", "t1", "ana",
                        "--agent-token", self.ana)
        lease = claim["lease_token"]
        self.ok("reserve", "ana", "--files", "src/x.py",
                "--task", "t1", "--agent-token", self.ana)
        # Sin lease ni lider: la puerta d03 sigue cerrada via MCP.
        r = self.tool("board_release",
                      {"agent": "ana", "task": "t1",
                       "agent_token": self.ana})
        self.assertTrue(r["isError"], r)
        # Con lease + token propio: libera.
        r = self.tool("board_release",
                      {"agent": "ana", "task": "t1",
                       "lease_token": lease,
                       "agent_token": self.ana})
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["released"], 1)
        # Limpieza por lider: autentica al lider (by_token), no
        # exige el token de ana; sin by_token no pasa.
        self.ok("reserve", "ana", "--files", "src/y.py",
                "--task", "t1", "--agent-token", self.ana)
        r = self.tool("board_release",
                      {"agent": "ana", "task": "t1", "by": "lider"})
        self.assertTrue(r["isError"], r)
        r = self.tool("board_release",
                      {"agent": "ana", "task": "t1", "by": "lider",
                       "by_token": self.lider})
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["released"], 1)


class McpCloseCoverageTest(Base):
    def test_close_report_coverage(self):
        r = self.tool("board_close", {
            "outcome": "success", "agent": "lider",
            "agent_token": self.lider,
            "cost_unknown_reason": "runtime no entrega usage",
            "report_resultado": "auditoria sin findings reales",
            "report_evidencia": "busqueda negativa documentada",
            "report_pendiente": "ninguno real pendiente",
            "report_coverage": "scripts/board.py y scripts/enjambre.py enteros"})
        self.assertFalse(r["isError"], r)
        rep = self.ok("report")
        self.assertIn("board.py",
                      rep["final_report"]["coverage"])


class CoordinadorNoLiderTest(unittest.TestCase):
    def test_coord_rol_revisor_rota_e_ingiere_y_brief(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        plan = {
            "objective": "objetivo real de integracion",
            "mode": "auditar", "level": "estandar",
            "coordinator": "coord",
            "agents": [{"name": "coord", "role": "revisor"},
                       {"name": "ana"}],
            "tasks": [
                {"id": "coordina", "agent": "coord",
                 "kind": "integration",
                 "title": "coordinar la auditoria completa",
                 "dentro": "dentro real", "fuera": "fuera real",
                 "contrato": "contrato real",
                 "evidencia": "evidencia real",
                 "parada": "parada real"},
                {"id": "t1", "agent": "ana", "kind": "audit",
                 "files": ["src/x.py"],
                 "title": "auditar el modulo x entero",
                 "dentro": "dentro real", "fuera": "fuera real",
                 "contrato": "contrato real",
                 "evidencia": "evidencia real",
                 "parada": "parada real"},
            ],
        }
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(plan, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            with open(m["briefs"]["coord"], encoding="utf-8") as fh:
                brief_coord = fh.read()
            with open(m["briefs"]["ana"], encoding="utf-8") as fh:
                brief_ana = fh.read()
            # Cierre solo en el brief del coordinador, con la
            # mencion de --report-coverage (d02).
            self.assertIn("B close", brief_coord)
            self.assertIn("--report-coverage", brief_coord)
            self.assertNotIn("B close", brief_ana)
            self.assertNotIn("--report-coverage", brief_ana)
            tok = brief_coord.split(
                "ENJAMBRE_AGENT_TOKEN=")[1].split()[0]
            # Rotar token de ana como coordinador (exige lider).
            text, code = board.run_argv(
                ["--db", m["db"], "agent", "ana", "--role", "agente",
                 "--rotate-token", "--by", "coord",
                 "--by-token", tok])
            self.assertEqual(code, 0, text)
            # Ingest-usage como coordinador (exige lider en cost).
            uso = os.path.join(d, "u.jsonl")
            with open(uso, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(
                    {"agent": "ana", "task": "t1",
                     "provider": "claude", "model": "m",
                     "input": 10, "output": 2,
                     "session": "ses-r2"}) + "\n")
            r = enjambre.ingest_usage(m["db"], uso, "coord", tok)
            self.assertEqual((r["inserted"], r["errors"]), (1, []))


if __name__ == "__main__":
    unittest.main()

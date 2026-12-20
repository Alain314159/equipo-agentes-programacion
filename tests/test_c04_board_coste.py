#!/usr/bin/env python3
"""Regresion c04: coste idempotente/total, done facil, reserva.

Cubre z01 (coste), z14 (dup/carrera close), z02 (done),
z13 (reserva/glob) y z04 (tasks entran: claim+reserva+done).
"""
import importlib.util
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board_c04",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)


class C04Base(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        self.ok("init", "--objective", "x", "--mode", "auditar")
        self.ok("agent", "lider", "--role", "lider")
        self.ok("agent", "ana", "--role", "impl")

    def run_cmd(self, *args):
        text, code = board.run_argv(["--db", self.db, *args])
        return code, text

    def ok(self, *args):
        code, text = self.run_cmd(*args)
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def bad(self, *args):
        code, text = self.run_cmd(*args)
        self.assertNotEqual(code, 0, text)
        return text

    def totals(self):
        return self.ok("report")["cost_totals"]


class CosteIdempotenteTest(C04Base):
    def test_clave_sin_caducidad_y_conflicto(self):
        self.ok("cost", "-", "--agent", "ana", "--input-tokens", "100",
                "--idempotency-key", "gasto-1")
        r = self.ok("cost", "-", "--agent", "ana", "--input-tokens",
                    "100", "--idempotency-key", "gasto-1")
        self.assertTrue(r["duplicate"])
        self.assertEqual(
            self.totals()["gen_ai.usage.input_tokens"], 100)
        # misma clave, otros valores: error, no supresion silenciosa
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "101",
                 "--idempotency-key", "gasto-1")
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "5",
                 "--idempotency-key", "__close__")

    def test_heuristica_con_via_force(self):
        self.ok("cost", "-", "--agent", "ana", "--input-tokens", "100")
        r = self.ok("cost", "-", "--agent", "ana", "--input-tokens",
                    "100")
        self.assertTrue(r["duplicate"])
        self.assertIn("--force", r["warning"])
        self.ok("cost", "-", "--agent", "ana", "--input-tokens", "100",
                "--force")
        self.assertEqual(
            self.totals()["gen_ai.usage.input_tokens"], 200)

    def test_close_total_delta_y_recierre_sustituye(self):
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("claim", "t1", "ana")
        self.ok("cost", "t1", "--agent", "ana", "--input-tokens", "60",
                "--provider", "gemini")
        # total declarado 100: solo delta 40, provider claude no se
        # suprime por igualdad con el coste gemini previo
        self.ok("close", "--outcome", "failed", "--reason",
                "fallo real comprobado", "--input-tokens", "100",
                "--agent", "lider")
        self.assertEqual(
            self.totals()["gen_ai.usage.input_tokens"], 100)
        # re-cierre identico de lider: no duplica (461: anonimo no)
        self.bad("close", "--outcome", "failed", "--reason",
                 "repetido", "--force", "--input-tokens", "100")
        self.ok("close", "--outcome", "failed", "--reason",
                "repetido", "--force", "--input-tokens", "100",
                "--agent", "lider")
        self.assertEqual(
            self.totals()["gen_ai.usage.input_tokens"], 100)
        # corregir el total a 150 sustituye, no suma 250
        self.ok("close", "--outcome", "failed", "--reason",
                "total corregido", "--force", "--input-tokens", "150",
                "--agent", "lider")
        self.assertEqual(
            self.totals()["gen_ai.usage.input_tokens"], 150)
        # motivo desconocido con coste conocido: rechazado
        self.bad("close", "--outcome", "failed", "--reason", "motivo",
                 "--force", "--cost-unknown-reason", "no se sabe",
                 "--agent", "lider")
        # cost en run cerrado: rechazado
        self.bad("cost", "-", "--input-tokens", "10")
        acts = self.ok("next-actions")["actions"]
        self.assertFalse([a for a in acts
                          if a["action"] == "coste-sin-registrar"])

    def test_report_una_fuente_tarea_legada(self):
        self.ok("task", "tleg", "--title", "legada")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE tasks SET run_id=NULL WHERE id='tleg'")
        con.commit()
        con.close()
        self.ok("cost", "tleg", "--agent", "ana",
                "--input-tokens", "777", "--usd", "2.5")
        rep = self.ok("report")
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.input_tokens"], 777)
        self.assertEqual(
            rep["task_costs"]["tleg"]["gen_ai.usage.input_tokens"],
            777)
        self.assertEqual(rep["cost_totals"]["cost_usd"], 2.5)

    def test_overflow_y_cotas(self):
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "10",
                 "--provider", "p" * 5000)
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "10",
                 "--provider", "")
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "1",
                 "--usd", "0.0000001")
        # acumulado cerca de la cota: el siguiente se rechaza y
        # report sigue vivo (sin integer overflow)
        con = sqlite3.connect(self.db)
        run_id = con.execute(
            "SELECT run_id FROM run WHERE id=1").fetchone()[0]
        con.execute(
            "INSERT INTO usage(task_id,agent,provider,phase,"
            "input_tokens,output_tokens,cost_usd,ts,run_id)"
            " VALUES(NULL,'ana','claude','auditar',?,0,0,"
            "'2026-01-01T00:00:00+00:00',?)",
            (board.MAX_TOTAL_TOKENS, run_id))
        con.commit()
        con.close()
        self.bad("cost", "-", "--agent", "ana", "--input-tokens", "1")
        rep = self.ok("report")
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.input_tokens"],
            board.MAX_TOTAL_TOKENS)

    def test_dueno_done_no_atribuye(self):
        # 435/432: sin --agent no se atribuye al dueno en silencio;
        # tras done vale el lease de la tarea (o ingesta del lider).
        self.ok("task", "t1", "--title", "tarea uno")
        c = self.ok("claim", "t1", "ana")
        self.ok("agent-status", "ana", "done")
        self.bad("cost", "t1", "--input-tokens", "60")
        r = self.ok("cost", "t1", "--input-tokens", "60",
                    "--lease-token", c["lease_token"])
        self.assertEqual(r["agent"], "ana")


class DoneFacilTest(C04Base):
    def test_task_done_marca_agente_y_alias(self):
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("task", "t2", "--title", "tarea dos")
        c1 = self.ok("claim", "t1", "ana")
        c2 = self.ok("claim", "t2", "ana")
        r = self.ok("task-status", "t1", "done", "--by", "ana",
                    "--lease-token", c1["lease_token"],
                    "--evidence", "informe listo")
        self.assertEqual(r["agent_status"], "active")  # queda t2
        # t2 blocked sigue viva: done de otra no marca done
        self.ok("task-status", "t2", "blocked", "--by", "ana",
                "--lease-token", c2["lease_token"],
                "--evidence", "esperando datos")
        r = self.ok("agent", "ana", "--role", "impl",
                    "--status", "done")
        self.assertEqual(r["status"], "done")
        self.assertIn("warning", r)  # t2 viva
        self.bad("agent", "fantasma", "--role", "impl",
                 "--status", "done")

    def test_ultima_tarea_done_sin_paso_manual(self):
        self.ok("task", "t1", "--title", "tarea uno")
        c = self.ok("claim", "t1", "ana")
        r = self.ok("task-status", "t1", "done", "--by", "ana",
                    "--lease-token", c["lease_token"],
                    "--evidence", "informe listo")
        self.assertEqual(r["agent_status"], "done")
        snap = self.ok("snapshot", "--json")
        ana = [a for a in snap["agents"] if a["name"] == "ana"][0]
        self.assertEqual(ana["status"], "done")


class ReservaTest(C04Base):
    def test_task_dueno_estado_y_no_mover(self):
        self.ok("task", "t1", "--title", "tarea uno")
        self.ok("task", "t2", "--title", "tarea dos")
        # sin claim / ajena: rechazado con pista
        self.bad("reserve", "ana", "--files", "src/a.py",
                 "--task", "t1")
        self.ok("claim", "t1", "ana")
        self.bad("reserve", "lider", "--files", "src/a.py",
                 "--task", "t1")
        self.ok("reserve", "ana", "--files", "src/a.py",
                "--task", "t1")
        self.ok("claim", "t2", "ana")
        # mover la misma reserva a otra tarea: error claro
        self.bad("reserve", "ana", "--files", "src/a.py",
                 "--task", "t2")
        self.bad("reserve", "ana", "--files", "src/a.py")
        self.bad("release", "ana", "--task", "noexiste")
        self.bad("reserve", "ana", "--files", "src/b.py",
                 "--ttl-min", "0.000001")

    def test_glob_punto_punto_y_llaves(self):
        for pat in ("src/**/../clave.py", "src/*/../x.py",
                    "src/?/../x.py", "src/{a,b}.py"):
            self.bad("reserve", "ana", "--files", pat)
        self.ok("reserve", "ana", "--files", "a/b/../c.py")

    def test_clases_unicode_altas_overlap(self):
        self.assertTrue(board.patterns_overlap(
            "[\U00030000-\U0010ffff].py",
            "[\U00040000-\U0010ffff].py"))
        self.assertTrue(board.patterns_overlap(
            "[\x01-\x02].py", "[\x01-\x1f].py"))
        self.assertTrue(board.patterns_overlap(
            "[\U00030000-\U0010ffff].py",
            "[!\x00-\U0002ffff].py"))


if __name__ == "__main__":
    unittest.main()

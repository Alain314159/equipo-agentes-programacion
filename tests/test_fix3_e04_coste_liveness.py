#!/usr/bin/env python3
"""fix3-e04: coste/liveness 630-633, 570-578 (R3 v04/v10/v15)."""
import glob, importlib.util, json, os, pathlib, re, sqlite3, subprocess, sys
import tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
spec = importlib.util.spec_from_file_location(
    "board_e04", os.path.join(os.path.dirname(__file__), "..",
                              "scripts", "board.py"))
board = importlib.util.module_from_spec(spec); spec.loader.exec_module(board)
import enjambre
sys.path.insert(0, os.path.dirname(__file__))
import harness

BOARD = os.path.join(os.path.dirname(__file__), "..", "scripts", "board.py")


class Base(unittest.TestCase):
    def setUp(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "x", "--mode", "auditar")
        self.lider = self.ok("agent", "lider", "--role", "lider",
                             "--mint-token")["agent_token"]
        self.ana = self.ok("agent", "ana", "--role", "impl",
                           "--mint-token")["agent_token"]

    def run_cmd(self, *a):
        return board.run_argv(["--db", self.db, *a])

    def ok(self, *a):
        text, code = self.run_cmd(*a)
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def bad(self, *a):
        text, code = self.run_cmd(*a)
        self.assertNotEqual(code, 0, text)
        return text

    def sql(self, q, args=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, args).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def claim_done(self, task, agent, token, reason=None):
        self.ok("task", task, "--title", f"tarea {task}")
        c = self.ok("claim", task, agent, "--agent-token", token)
        args = ["task-status", task, "done", "--by", agent,
                "--lease-token", c["lease_token"],
                "--agent-token", token,
                "--evidence", "informe listo"]
        if reason:
            args += ["--cost-unknown-reason", reason]
        return c, self.ok(*args)


class IngestTest(Base):
    def test_630_lote_no_aborta_y_resume_por_linea(self):
        self.ok("agent", "beto", "--role", "impl", "--mint-token")
        self.claim_done("t1", "ana", self.ana)
        filas = [
            {"agent": "ana", "task": "t1", "input": 500, "output": 50,
             "session": "ses-1", "model": "m1"},
            # misma session, otro agente/modelo: 631, error de fila
            {"agent": "beto", "task": "t1", "input": 500, "output": 50,
             "session": "ses-1", "model": "m2"},
            {"agent": "ana", "task": "t1", "input": 0, "output": 0,
             "session": "ses-cero"},
            {"agent": "fantasma", "task": "t1", "input": 5,
             "session": "ses-ghost"},
            {"agent": "ana", "task": "noexiste", "input": 5,
             "session": "ses-task"},
            {"agent": "ana", "task": "t1", "input": 5,
             "usd": float("nan"), "session": "ses-nan"},
            {"agent": "ana", "task": None, "input": 10, "output": 1,
             "session": "ses-2"},
        ]
        f = os.path.join(self.dir, "u.jsonl")
        with open(f, "w") as fh:
            for r in filas:
                fh.write(json.dumps(r) + "\n")
        r = enjambre.ingest_usage(self.db, f, "lider", self.lider)
        self.assertFalse(r["ok"])
        self.assertEqual(r["inserted"], 2)
        self.assertEqual([e["line"] for e in r["errors"]],
                         [2, 3, 4, 5, 6])
        # reingerir: validas duplicate, malas siguen error, sin abortar
        r2 = enjambre.ingest_usage(self.db, f, "lider", self.lider)
        self.assertEqual((r2["inserted"], r2["duplicates"]), (0, 2))
        self.assertEqual(len(r2["errors"]), 5)

    def test_631_clave_compara_agent_model_phase(self):
        self.claim_done("t1", "ana", self.ana)
        base = ["cost", "t1", "--agent", "ana", "--by", "lider",
                "--by-token", self.lider, "--input-tokens", "100",
                "--idempotency-key", "k1", "--model", "m1",
                "--phase", "auditar"]
        self.ok(*base)
        dup = self.ok(*base)
        self.assertTrue(dup["duplicate"])
        for cambio in (["--model", "m2"], ["--phase", "otra"]):
            args = list(base)
            i = args.index(cambio[0])
            args[i + 1] = cambio[1]
            self.bad(*args)
        self.ok("agent", "beto", "--role", "impl", "--mint-token")
        args = list(base)
        args[args.index("--agent") + 1] = "beto"
        self.bad(*args)


class CoberturaTest(Base):
    def test_633_declared_no_doble_cuenta_y_close_declara(self):
        self.claim_done("t1", "ana", self.ana)  # sin coste ni motivo
        self.claim_done("t2", "lider", self.lider,
                        reason="runtime no entrega usage")
        # usage para t2: declared deja de contarla
        self.ok("cost", "t2", "--agent", "lider", "--by", "lider",
                "--by-token", self.lider, "--input-tokens", "10",
                "--idempotency-key", "t2-lider")
        cov = self.ok("report")["cost_coverage"]
        self.assertEqual(cov["tasks_with_usage"], 1)
        # 570: t1 sin motivo queda declarado automatico distinguible
        self.assertEqual(cov["tasks_cost_unknown_declared"], 1)
        self.assertEqual(cov["tasks_covered_or_declared"], 2)
        self.assertLessEqual(
            cov["tasks_with_usage"]
            + cov["tasks_cost_unknown_declared"], cov["tasks_done"])
        # lider quedo auto-done; reactivar sin --by (632) y cerrar
        # con total de 1 token sin atribucion: no lava en silencio
        self.ok("agent-status", "lider", "active",
                "--agent-token", self.lider)
        r = self.ok("close", "--outcome", "success", "--agent", "lider",
                    "--agent-token", self.lider,
                    "--report-resultado", "hecho",
                    "--report-evidencia", "tests",
                    "--report-pendiente", "ninguno",
                    "--report-coverage", "zonas revisadas a fondo",
                    "--input-tokens", "1")
        self.assertEqual(r["cost_coverage"]["tasks_pct"], 50.0)
        self.assertIn("cobertura de coste", r["cost_warning"])
        # 575: reconciliacion + backup + longitudinal
        self.assertIn("lider", r["agents_reconciled_done"])
        self.assertEqual(r["agents_still_active"], [])
        agentes = dict(self.sql("SELECT name,status FROM agents"))
        self.assertEqual(agentes["lider"], "done")
        self.assertTrue(os.path.isfile(r["backup"]))
        self.assertIn(".bak-auto-close-", r["backup"])
        lineas = pathlib.Path(r["longitudinal_log"]).read_text().strip().splitlines()
        self.assertEqual(json.loads(lineas[-1])["outcome"], "success")
        # verify verde pero advisory de cobertura visible
        v = enjambre.verify(self.db)
        self.assertTrue(v["ok"], v["blockers"])
        self.assertIn("coste-cobertura-parcial",
                      [a["action"] for a in v["advisories"]])
        acts = [a["action"]
                for a in self.ok("next-actions")["actions"]]
        self.assertNotIn("coste-cobertura-parcial", acts)  # 570 auto-declarado


class LivenessTest(Base):
    def test_572_piggyback_publish_ack_y_started_at(self):
        self.ok("task", "t1", "--title", "uno", "--files", "src/a.py")
        self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        viejo = "2026-01-01T00:00:00.000+00:00"
        pronto = "2999-01-01T00:00:00.000+00:00"
        # heartbeat viejo, lease vivo pero corto (simulado pasado
        # reciente no: lease futuro lejano no sirve; usar +1min)
        from datetime import datetime, timedelta, timezone
        lease_corto = (datetime.now(timezone.utc)
                       + timedelta(minutes=1)).isoformat(
                           timespec="milliseconds")
        self.sql("UPDATE agents SET heartbeat_at=? WHERE name='ana'",
                 (viejo,))
        self.sql("UPDATE tasks SET lease_expires_at=?,started_at=?"
                 " WHERE id='t1'", (lease_corto, viejo))
        ev = self.ok("publish", "ana", "note", "avance real",
                     "--agent-token", self.ana)
        # 573 herencia task/files
        self.assertEqual(ev["task_id"], "t1")
        self.assertTrue(ev["inherited_task"])
        files = self.sql("SELECT files FROM events WHERE seq=?",
                         (ev["seq"],))[0][0]
        self.assertEqual(json.loads(files), ["src/a.py"])
        hb, lease = self.sql(
            "SELECT (SELECT heartbeat_at FROM agents WHERE name='ana'),"
            " lease_expires_at FROM tasks WHERE id='t1'")[0]
        self.assertGreater(hb, viejo)
        self.assertGreater(lease, lease_corto)
        # ack tambien renueva
        imp = self.ok("publish", "lider", "note", "importante para ana",
                      "--severity", "important", "--to", "ana",
                      "--agent-token", self.lider)
        self.sql("UPDATE agents SET heartbeat_at=? WHERE name='ana'",
                 (viejo,))
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (lease_corto,))
        self.ok("ack", "ana", str(imp["seq"]), "ajusto",
                "--agent-token", self.ana)
        hb, lease = self.sql(
            "SELECT (SELECT heartbeat_at FROM agents WHERE name='ana'),"
            " lease_expires_at FROM tasks WHERE id='t1'")[0]
        self.assertGreater(hb, viejo)
        self.assertGreater(lease, lease_corto)
        # started_at no se sobrescribe al re-claim tras caducar
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (viejo,))
        self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        started = self.sql(
            "SELECT started_at FROM tasks WHERE id='t1'")[0][0]
        self.assertEqual(started, viejo)
        self.assertNotEqual(pronto, started)

    def test_573_agente_sin_tarea_y_sin_token_visibles(self):
        self.ok("agent", "beto", "--role", "impl")  # sin token/tarea
        acts = self.ok("next-actions")["actions"]
        sin_tarea = [a for a in acts
                     if a["action"] == "agente-sin-tarea"]
        self.assertIn("beto", [a["agent"] for a in sin_tarea])
        sin_token = [a for a in acts
                     if a["action"] == "agente-sin-token"]
        self.assertEqual(len(sin_token), 1)
        self.assertIn("beto", sin_token[0]["agents"])


class BackfillTokenTest(Base):
    def test_577_no_hereda_important_ackeado(self):
        self.ok("agent", "beto", "--role", "impl", "--topics", "ui",
                "--mint-token")
        beto = None
        # beto con token desconocido: usar ana con topics via lider
        acked = self.ok("publish", "lider", "discovery", "viejo ack",
                        "--severity", "important", "--topics", "ui",
                        "--agent-token", self.lider)
        crit = self.ok("publish", "lider", "discovery", "critico viejo",
                       "--severity", "critical", "--topics", "ui",
                       "--agent-token", self.lider)
        libre = self.ok("publish", "lider", "discovery", "sin ack aun",
                        "--severity", "important", "--topics", "ui",
                        "--agent-token", self.lider)
        # ana no suscrita a ui; beto si pero token no guardado:
        # ack como beto exige token, asi que ackea el lider? No:
        # entregas a beto; para ackear hace falta su token. Se
        # rota via lider para obtenerlo.
        rot = self.ok("agent", "beto", "--role", "impl",
                      "--topics", "ui", "--rotate-token",
                      "--by", "lider", "--by-token", self.lider)
        beto = rot["agent_token"]
        self.ok("ack", "beto", str(acked["seq"]), "ajusto",
                "--agent-token", beto)
        self.ok("ack", "beto", str(crit["seq"]), "ajusto",
                "--agent-token", beto)
        out = self.ok("agent", "tardio", "--role", "impl",
                      "--topics", "ui")
        # 577 residual: critical ack-eado tampoco se hereda;
        # solo el important sin ack
        self.assertEqual(out["backfilled"], 1)
        inbox = self.ok("inbox", "tardio")
        self.assertEqual([i["event_seq"] for i in inbox],
                         [libre["seq"]])

    def test_571_registro_manual_por_lider_acuna(self):
        r = self.ok("agent", "nuevo", "--role", "impl",
                    "--by", "lider", "--by-token", self.lider)
        tok = r["agent_token"]
        self.assertTrue(tok)
        self.bad("publish", "nuevo", "note", "sin token no")
        self.ok("publish", "nuevo", "note", "con token si",
                "--agent-token", tok)
        # by-token malo no registra
        self.bad("agent", "otro", "--role", "impl", "--by", "lider",
                 "--by-token", "malo")
        # legado/autorregistro sin lider: avisa, sigue funcionando
        libre = self.ok("agent", "libre", "--role", "impl")
        self.assertIn("sin token", libre["warning"])
        self.ok("publish", "libre", "note", "legado sigue")


class BriefCierreTest(unittest.TestCase):
    def test_632_bloque_cierre_del_brief_literal(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        p = {"objective": "x", "mode": "auditar", "level": "estandar",
             "agents": [{"name": "lider"}, {"name": "ana"}],
             "tasks": [
                 {"id": "t1", "agent": "ana", "kind": "audit",
                  "files": ["x.py"], "dentro": "d", "fuera": "f",
                  "contrato": "c", "evidencia": "e", "parada": "p"},
                 {"id": "t2", "agent": "lider", "kind": "audit",
                  "files": ["y.py"], "dentro": "d", "fuera": "f",
                  "contrato": "c", "evidencia": "e", "parada": "p"}]}
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(p, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            # 575 backup de launch
            self.assertTrue(os.path.isfile(m["backup"]))
            self.assertIn(".bak-auto-launch-", m["backup"])
            brief = pathlib.Path(m["briefs"]["lider"]).read_text()
            self.assertIn("LIVENESS", brief)
            self.assertIn("heartbeat", brief)
            self.assertNotIn("agent-status lider active --by lider",
                             brief)
            toks = {}
            for nombre in ("lider", "ana"):
                txt = pathlib.Path(m["briefs"][nombre]).read_text()
                toks[nombre] = txt.split(
                    "ENJAMBRE_AGENT_TOKEN=")[1].split()[0]
            def ok(*a):
                text, code = board.run_argv(["--db", m["db"], *a])
                self.assertEqual(code, 0, text)
                return json.loads(text)
            for task, agent in (("t1", "ana"), ("t2", "lider")):
                c = ok("claim", task, agent,
                       "--agent-token", toks[agent])
                ok("task-status", task, "done", "--by", agent,
                   "--lease-token", c["lease_token"],
                   "--agent-token", toks[agent],
                   "--evidence", "informe listo",
                   "--cost-unknown-reason",
                   "runtime no entrega usage")
            # lider auto-done: ejecutar el bloque de cierre literal
            cmds = re.findall(r"`(\$B [^`]+)`", brief)
            cierre = [c for c in cmds
                      if c.startswith("$B agent-status")
                      or c.startswith("$B close")]
            self.assertEqual(len(cierre), 2, cmds)
            env = {**os.environ,
                   "ENJAMBRE_AGENT_TOKEN": toks["lider"]}
            for cmd in cierre:
                cmd = cmd.replace(
                    "$B ", f"{sys.executable} {BOARD} --db {m['db']} ",
                    1)
                cmd = cmd.replace("<total-del-run>", "100", 1)
                cmd = cmd.replace("<total-del-run>", "10", 1)
                if " close " in cmd:
                    # auditar sin findings: el brief manda anadirlo
                    cmd += (" --report-coverage"
                            " 'zonas revisadas a fondo'")
                r = subprocess.run(cmd, shell=True, env=env,
                                   capture_output=True, text=True,
                                   timeout=60)
                self.assertEqual(r.returncode, 0,
                                 f"{cmd}\n{r.stdout}\n{r.stderr}")
            rep = ok("report")
            self.assertEqual(rep["outcome"], "success")
            con = sqlite3.connect(m["db"])
            estados = dict(con.execute(
                "SELECT name,status FROM agents"))
            con.close()
            self.assertEqual(estados["lider"], "done")
            self.assertTrue(glob.glob(m["db"] + ".bak-auto-close-*"))


if __name__ == "__main__":
    unittest.main()

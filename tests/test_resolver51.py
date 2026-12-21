#!/usr/bin/env python3
"""resolver-51: regresion de los 21 confirmados viejos sin verdict.

404/407/409/414/415/417/418/422/424/425/480/517/526/563/566/567/
570/572/573/577/578 (veredictos 2026-12-21 contra 54a8b27).
"""
import json
import os
import pathlib
import sqlite3
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import board  # noqa: E402
import enjambre  # noqa: E402
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def tarea(tid, agent, **kw):
    t = {"id": tid, "agent": agent, "kind": "read",
         "dentro": "revisar zona", "fuera": "nada mas",
         "contrato": "informe corto", "evidencia": "sonda ejecutada",
         "parada": "si bloquea, escalar", "files": ["scripts/board.py"]}
    t.update(kw)
    return t


def plan(**kw):
    p = {"objective": "resolver regresion", "mode": "arreglar",
         "level": "estandar", "coordinator": "coord",
         "agents": [{"name": "coord", "role": "lider"},
                    {"name": "ana", "role": "impl"},
                    {"name": "beto", "role": "impl"}],
         "tasks": [tarea("t0", "coord"), tarea("t1", "ana"),
                   tarea("t2", "beto")]}
    p.update(kw)
    return p


class LanzadorTest(unittest.TestCase):
    def test_415_566_alias_datos_ml_y_campana_expres(self):
        self.assertEqual(enjambre.validate(plan(mode="datos/ML")), [])
        skill = (ROOT / "SKILL.md").read_text()
        self.assertIn("Campana nunca es expres", skill)

    def test_517_glob_segundo_segmento_no_cuelga(self):
        t0 = time.time()
        for i in range(10):
            for j in range(64):
                self.assertFalse(enjambre.zonas_solapan(
                    "lab/*/z0/f0.py", f"lab/*/z{i}/f{j}.py")
                    if (i, j) != (0, 0) else False)
        self.assertLess(time.time() - t0, 5)
        self.assertTrue(enjambre.zonas_solapan(
            "lab/*/z0/f0.py", "lab/x/z0/f0.py"))

    def test_526_coordinador_board_declarado(self):
        p = plan()
        p["agents"][0]["permisos"] = {"board": "publish"}
        errs = enjambre.validate(p)
        self.assertTrue(any("board=coordinar" in e for e in errs), errs)
        p["agents"][0]["permisos"] = {"board": "coordinar"}
        self.assertFalse(any("board=coordinar" in e
                             for e in enjambre.validate(p)))

    def test_563_auditar_profundo_exige_review(self):
        errs = enjambre.validate(plan(mode="auditar", level="profundo"))
        self.assertTrue(any("kind=review" in e for e in errs), errs)
        p = plan(mode="auditar", level="profundo")
        p["tasks"][2].update(kind="review", reviews="t1",
                             depends=["t1"])
        self.assertFalse(any("kind=review" in e
                             for e in enjambre.validate(p)))

    def test_418_mode_por_tarea_lectura_union(self):
        p = plan()
        p["tasks"][1]["mode"] = "auditar"
        self.assertEqual(enjambre.validate(p), [])
        rutas = enjambre._rutas_lectura(["arreglar", "auditar"])
        nombres = [os.path.basename(r) for r in rutas]
        self.assertIn("modo-arreglar.md", nombres)
        self.assertIn("modo-auditar.md", nombres)
        p["tasks"][1]["mode"] = "inventado"
        self.assertTrue(enjambre.validate(p))

    def test_404_407_567_brief_estable_primero(self):
        d = harness.tempdir(self)
        db = os.path.join(d, "b.db")
        out = os.path.join(d, "briefs")
        plan_path = os.path.join(d, "plan.json")
        pathlib.Path(plan_path).write_text(json.dumps(plan()))
        res = enjambre.launch(plan(), db, out, plan_dir=d)
        ana = pathlib.Path(res["briefs"]["ana"]).read_text()
        beto = pathlib.Path(res["briefs"]["beto"]).read_text()
        comun = 0
        for x, y in zip(ana, beto):
            if x != y:
                break
            comun += 1
        # 404: antes el prefijo comun era 8 bytes.
        self.assertGreater(comun, 500)
        self.assertTrue(ana.startswith("# Protocolo comun"))
        self.assertNotIn("sin perfil ni skills", ana)
        self.assertNotIn("escritura solo en permisos.write", ana)
        coord = pathlib.Path(res["briefs"]["coord"]).read_text()
        self.assertNotIn("(escalar a coord)", coord)


class DocsTest(unittest.TestCase):
    def test_409_extracto_no_es_carga_de_perfil(self):
        skill = (ROOT / "SKILL.md").read_text()
        self.assertIn("extracto opcional", skill)
        self.assertNotIn("perfiles: extracto", skill)

    def test_414_scripts_con_flujo_y_transporte(self):
        self.assertIn("priorizacion_cobro.py",
                      (ROOT / "detail/modo-seguridad.md").read_text())
        self.assertIn("repo_map.py",
                      (ROOT / "detail/modo-auditar.md").read_text())
        self.assertIn("Transporte canonico",
                      (ROOT / "detail/pizarra.md").read_text())
        citados = ""
        for f in [ROOT / "SKILL.md", ROOT / "README.md"] + \
                list((ROOT / "detail").glob("*.md")):
            citados += f.read_text()
        for s in (ROOT / "scripts").glob("*.py"):
            if s.name.startswith("_"):
                continue
            self.assertIn(s.name, citados, s.name)

    def test_417_sin_nombre_personal_ni_stack_ajeno(self):
        for f in list((ROOT / "perfiles").glob("*.md")) + [
                ROOT / "manifiesto.json",
                ROOT / "detail/verificacion.md",
                ROOT / "skills/enjambre-seguridad/SKILL.md"]:
            self.assertNotIn("Alain", f.read_text(), str(f))
        ver = (ROOT / "detail/verificacion.md").read_text()
        self.assertNotIn("Robolectric", ver)
        self.assertNotIn("Gradle", ver)


class BoardBase(unittest.TestCase):
    def setUp(self):
        os.environ.pop("ENJAMBRE_AGENT_TOKEN", None)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "x", "--mode", "auditar",
                "--level", "profundo")
        self.tok = {}
        for n, r in (("lider", "lider"), ("ana", "impl"),
                     ("beto", "impl")):
            self.tok[n] = self.ok("agent", n, "--role", r,
                                  "--mint-token")["agent_token"]

    def ok(self, *a):
        text, code = board.run_argv(["--db", self.db, *a])
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def bad(self, *a):
        text, code = board.run_argv(["--db", self.db, *a])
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

    def finding(self, autor="ana"):
        meta = {"location": "scripts/board.py:1",
                "scenario": "escenario real de prueba",
                "evidence": "sonda ejecutada hoy",
                "fix": "arreglo concreto", "check": "test de regresion"}
        r = self.ok("publish", autor, "finding", "fallo de prueba real",
                    "--severity", "important", "--to", "beto",
                    "--meta", json.dumps(meta),
                    "--agent-token", self.tok[autor])
        return r["seq"]


class BoardTest(BoardBase):
    def test_480_genero_rol_y_digrafos(self):
        for a, b in (("coordinador", "coordinadora"),
                     ("jefe", "jefa"), ("verificador", "verificadora"),
                     ("ijna", "yna"), ("iina", "una")):
            self.assertTrue(board._independence_same(a, b), (a, b))
        for a, b in (("lina", "lena"), ("ana", "ane"),
                     ("mario", "maria")):
            self.assertFalse(board._independence_same(a, b), (a, b))

    def test_422_572_inbox_y_verdict_renuevan(self):
        self.sql("UPDATE agents SET heartbeat_at='2026-01-01' "
                 "WHERE name='ana'")
        self.ok("inbox", "ana", "--agent-token", self.tok["ana"])
        hb = self.sql("SELECT heartbeat_at FROM agents "
                      "WHERE name='ana'")[0][0]
        self.assertNotEqual(hb, "2026-01-01")
        seq = self.finding()
        self.sql("UPDATE agents SET heartbeat_at='2026-01-01' "
                 "WHERE name='beto'")
        self.ok("verdict", str(seq), "--by", "beto",
                "--status", "confirmed", "--final-severity", "media",
                "--reason", "reproducido hoy",
                "--evidence", "sonda ejecutada",
                "--agent-token", self.tok["beto"])
        hb = self.sql("SELECT heartbeat_at FROM agents "
                      "WHERE name='beto'")[0][0]
        self.assertNotEqual(hb, "2026-01-01")

    def test_563_entrega_autor_retest_y_ack_all(self):
        seq = self.finding()
        self.ok("verdict", str(seq), "--by", "beto",
                "--status", "confirmed", "--final-severity", "media",
                "--reason", "reproducido hoy",
                "--evidence", "sonda ejecutada",
                "--agent-token", self.tok["beto"])
        inbox = self.ok("inbox", "ana", "--agent-token", self.tok["ana"])
        self.assertIn(seq, [r["event_seq"] for r in inbox
                            if isinstance(r, dict)])
        # ack-all no ackea el finding important de ana
        self.ok("ack-all", "ana", "no-afecta", "--include-important",
                "--agent-token", self.tok["ana"])
        inbox = self.ok("inbox", "ana", "--agent-token", self.tok["ana"])
        self.assertIn(seq, [r["event_seq"] for r in inbox
                            if isinstance(r, dict)])
        # retest llega a autor y verificador
        r = self.ok("publish", "lider", "test-result",
                    "retest verde tras arreglo", "--severity", "info",
                    "--meta", json.dumps(
                        {"command": "python3 -m unittest x",
                         "exit_code": 0, "sha": "54a8b27",
                         "retest_of": seq}),
                    "--agent-token", self.tok["lider"])
        self.assertIn("ana", r["delivered_to"])
        self.assertIn("beto", r["delivered_to"])

    def test_418_finding_a_tarea(self):
        seq = self.finding()
        self.bad("finding-a-tarea", str(seq), "--by", "lider",
                 "--agent-token", self.tok["lider"])
        self.ok("verdict", str(seq), "--by", "beto",
                "--status", "confirmed", "--final-severity", "media",
                "--reason", "reproducido hoy",
                "--evidence", "sonda ejecutada",
                "--agent-token", self.tok["beto"])
        self.ok("finding-a-tarea", str(seq), "--by", "lider",
                "--agent-token", self.tok["lider"])
        meta = json.loads(self.sql(
            "SELECT meta FROM tasks WHERE id=?",
            (f"fix-{seq}",))[0][0])
        self.assertEqual(meta["finding_seq"], seq)

    def test_424_cadena_hash_detecta_reescritura(self):
        seq = self.finding()
        res = self.ok("integrity")
        self.assertTrue(res["chain"]["ok"], res)
        self.assertGreater(res["chain"]["sealed"], 0)
        self.sql("UPDATE events SET summary='reescrito' WHERE seq=?",
                 (seq,))
        text, code = board.run_argv(["--db", self.db, "integrity"])
        self.assertNotEqual(code, 0)
        self.assertIn("cadena-hash", text)

    def test_425_578_runs_agrega(self):
        for sub, outcome in (("a", "success"), ("b", "dissolved")):
            d = pathlib.Path(self.dir) / sub
            d.mkdir()
            (d / "runs.jsonl").write_text(json.dumps(
                {"outcome": outcome, "mode": "arreglar",
                 "cost_known": outcome == "success"}) + "\nroto\n")
        r = self.ok("runs", "--dir", self.dir)
        self.assertEqual(r["runs"], 2)
        self.assertEqual(r["por_outcome"],
                         {"dissolved": 1, "success": 1})
        self.assertEqual(r["coste_conocido"], 1)
        self.assertEqual(r["lineas_rotas"], 2)

    def test_570_573_coste_declarado_y_aviso_sin_tarea(self):
        r = self.ok("publish", "ana", "note", "nota sin tarea viva",
                    "--agent-token", self.tok["ana"])
        self.assertIn("sin tarea viva", r.get("warning", ""))
        self.ok("task", "t1", "--title", "tarea uno")
        c = self.ok("claim", "t1", "ana",
                    "--agent-token", self.tok["ana"])
        done = self.ok("task-status", "t1", "done", "--by", "ana",
                       "--lease-token", c["lease_token"],
                       "--agent-token", self.tok["ana"],
                       "--evidence", "informe listo")
        self.assertTrue(done["cost_unknown_auto"])
        razon = self.sql("SELECT cost_unknown_reason FROM tasks "
                         "WHERE id='t1'")[0][0]
        self.assertIn("sin declarar", razon)

    def test_577_critical_historico_acked_no_se_hereda(self):
        # critical broadcast ack-eado por beto antes de que exista cora
        r = self.ok("publish", "ana", "note", "critico historico",
                    "--severity", "critical",
                    "--agent-token", self.tok["ana"])
        self.ok("ack", "beto", str(r["seq"]), "no-afecta",
                "--agent-token", self.tok["beto"])
        cora = self.ok("agent", "cora", "--role", "impl",
                       "--mint-token", "--by", "lider",
                       "--agent-token", self.tok["lider"])
        inbox = self.ok("inbox", "cora", "--agent-token",
                        cora["agent_token"])
        self.assertNotIn(r["seq"], [x["event_seq"] for x in inbox
                                    if isinstance(x, dict)])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Modo seguridad: alcance autorizado, PoC segura independiente,
divulgacion responsable/CVE y puertas de cierre en codigo."""
import importlib.util, json, os, shutil, subprocess, sys, tempfile, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
BOARD = os.path.join(ROOT, "scripts", "board.py")
# En proceso (run_argv, como test_auditoria_board): un spawn de
# board.py por llamada costaba ~15x la operacion. La frontera CLI
# real queda cubierta por test_cli_real_smoke (subprocess).
_spec = importlib.util.spec_from_file_location("board_seguridad", BOARD)
_board_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_board_mod)
SCOPE = dict(target="polkit", version="124", authorization="codigo abierto, laboratorio propio",
             lab="VM local sin red", out_of_scope="sistemas ajenos",
             disclosure_contact="security@ejemplo.invalid",
             stop_rules="parar ante dano o fuera de alcance")

class SeguridadTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")
    def board(self, *args, ok=True):
        if args[:1] == ("close",) and "success" in args:
            args += ("--report-resultado", "hecho", "--report-evidencia",
                     "tests", "--report-pendiente", "ninguno",
                     "--agent", "lider", "--cost-unknown-reason", "test")
        text, code = _board_mod.run_argv(["--db", self.db, *args])
        r = subprocess.CompletedProcess(args, code, text, "")
        if ok and r.returncode: self.fail(f"{args}: {r.stderr}{r.stdout}")
        if not ok:
            self.assertNotEqual(r.returncode, 0, args); return r
        try: return json.loads(r.stdout)
        except json.JSONDecodeError: return r.stdout
    def init(self):
        self.board("init", "--objective", "buscar fallos", "--mode",
                   "seguridad", "--level", "profundo")
        for a in ("lider", "auditor", "verificador"):
            self.board("agent", a, "--role", "agente")
    def finding(self):
        return self.board("publish", "auditor", "finding", "escalada local",
                          "--meta", json.dumps(dict(
                              location="src/x.c:10", scenario="usuario local",
                              evidence="lectura", fix="validar",
                              check="poc")))
    def test_expres_rechazado_y_validacion_fail_closed(self):
        self.board("init", "--objective", "x", "--mode", "seguridad",
                   "--level", "expres", ok=False)
        self.init()
        for bad in ({k: v for k, v in SCOPE.items() if k != "lab"},
                    {**SCOPE, "authorization": " "}):
            self.board("publish", "lider", "security-scope", "alcance",
                       "--meta", json.dumps(bad), ok=False)
        self.board("publish", "lider", "security-scope", "alcance",
                   "--meta", json.dumps(SCOPE))
        f = self.finding()
        base = dict(command="./poc", environment="VM local",
                    impact="root local", result="reproduced", safe_poc=True)
        for bad in ({**base, "safe_poc": False}, {**base, "result": "ok"},
                    {k: v for k, v in base.items() if k != "impact"}):
            self.board("publish", "verificador", "poc", "poc", "--reply-to",
                       str(f["seq"]), "--meta", json.dumps(bad), ok=False)
        self.board("publish", "verificador", "poc", "poc", "--meta",
                   json.dumps(base), ok=False)  # sin reply-to
        for bad in (dict(channel="email", status="enviado"),
                    dict(channel="email", status="cve-assigned"),
                    dict(channel="email", status="sent", cve="CVE-x")):
            self.board("publish", "lider", "disclosure", "d", "--meta",
                       json.dumps(bad), ok=False)
    def test_cierre_exige_alcance_poc_independiente_y_divulgacion(self):
        self.init()
        acts = [a["action"] for a in self.board("next-actions")["actions"]]
        self.assertIn("seguridad-sin-alcance", acts)
        self.board("close", "--outcome", "success", "--reason", "ok", ok=False)
        self.board("publish", "lider", "security-scope", "alcance",
                   "--meta", json.dumps(SCOPE))
        f = self.finding()
        self.board("verdict", str(f["seq"]), "--by", "verificador",
                   "--status", "confirmed", "--final-severity", "alta",
                   "--reason", "reproducido", "--evidence", "poc")
        # PoC del propio autor no cuenta como independiente.
        poc = dict(command="./poc", environment="VM local", impact="root",
                   result="reproduced", safe_poc=True)
        self.board("publish", "auditor", "poc", "mi poc", "--reply-to",
                   str(f["seq"]), "--meta", json.dumps(poc))
        r = self.board("close", "--outcome", "success", "--reason", "ok",
                       ok=False)
        self.assertIn("poc_independiente", r.stderr + r.stdout)
        self.board("publish", "verificador", "poc", "poc independiente",
                   "--reply-to", str(f["seq"]), "--meta", json.dumps(poc))
        r = self.board("close", "--outcome", "success", "--reason", "ok",
                       ok=False)
        self.assertIn("divulgacion", r.stderr + r.stdout)
        self.board("publish", "lider", "disclosure", "reporte enviado",
                   "--meta", json.dumps(dict(
                       channel="security@ejemplo.invalid", status="sent",
                       embargo_until="2027-01-01")))
        snap = self.board("snapshot", "--security", "--json")["security"]
        self.assertTrue(snap["scope"]); self.assertEqual(snap["poc_missing"], [])
        out = self.board("close", "--outcome", "success", "--reason", "ok")
        self.assertTrue(all(out["success_criteria"].values()))
        self.assertEqual(self.board("report")["security"]["disclosure_status"],
                         "sent")
    def test_busqueda_negativa_no_finding(self):
        self.init()
        self.board("publish", "lider", "security-scope", "alcance",
                   "--meta", json.dumps(SCOPE))
        self.board("publish", "lider", "disclosure", "sin hallazgo",
                   "--meta", json.dumps(dict(
                       channel="interno", status="no-finding",
                       coverage="polkit: auth checks y helpers revisados")))
        out = self.board("close", "--outcome", "success", "--reason", "ok")
        self.assertTrue(all(out["success_criteria"].values()))
    def test_cli_real_smoke(self):
        # Frontera CLI real (argv/exit code), el resto va en proceso.
        cli_db = os.path.join(self.dir, "cli.db")
        r = subprocess.run([sys.executable, BOARD, "--db", cli_db,
                            "init", "--objective", "x", "--mode",
                            "seguridad", "--level", "expres"],
                           capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        r = subprocess.run([sys.executable, BOARD, "--db", cli_db,
                            "init", "--objective", "x", "--mode",
                            "seguridad", "--level", "profundo"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["mode"], "seguridad")

if __name__ == "__main__":
    unittest.main()

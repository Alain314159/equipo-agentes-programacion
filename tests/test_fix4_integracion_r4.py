#!/usr/bin/env python3
"""Integracion R4: kit ciego Capy1 conectado en enjambre.py y
advisory de coste sin duplicar en verify (residual f04/785)."""
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import enjambre  # noqa: E402
import harness  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
CODIGO = ("import sys\n"
          "data = sys.stdin.read()\n"
          "print('FALLO' if data.strip() == 'x' else 'ok')\n")


def finding():
    return {
        "id": "r4-demo",
        "titulo": "titulo que sesga",
        "notas": "NOTA-SECRETA-DEL-BUSCADOR",
        "razonamiento": "creo que la causa es el parser",
        "autor": "agente-buscador",
        "repro": {
            "archivos": [{"ruta": "repro.py", "contenido": CODIGO}],
            "entrada": "x\n",
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "FALLO",
                         "codigo_salida": 0},
        },
        "control": {
            "archivos": [{"ruta": "repro.py", "contenido": CODIGO}],
            "entrada": "y\n",
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "ok", "codigo_salida": 0},
        },
    }


class KitCiegoConectadoTest(unittest.TestCase):
    def test_verificador_claude_ciego_y_prompt_sin_notas(self):
        # Orden 2026-12-20: nada a Gemini; otro agente Muse
        # ciego, limitacion de misma familia declarada.
        r = enjambre.kit_ciego_para_verificar(finding(), "claude")
        self.assertEqual(r["verificador"], "agente-claude-ciego")
        self.assertIn("misma familia", r["limitacion"])
        self.assertNotIn("gemini", json.dumps(r).lower())
        self.assertEqual(r["sha256"], r["kit"]["sha256"])
        self.assertIn("notas", r["campos_excluidos"])
        for sesgo in ("NOTA-SECRETA-DEL-BUSCADOR", "agente-buscador",
                      "titulo que sesga", "claude"):
            self.assertNotIn(sesgo, r["prompt"])
        self.assertIn(r["sha256"], r["prompt"])
        r2 = enjambre.kit_ciego_para_verificar(finding(), "gemini")
        self.assertEqual(r2["verificador"], "agente-claude-ciego")

    def test_db_y_autor_van_juntos(self):
        with self.assertRaises(ValueError):
            enjambre.kit_ciego_para_verificar(
                finding(), "claude", db="/tmp/x.db")

    def test_produccion_exige_escaner_existente(self):
        kc = enjambre._kit_ciego_modulo()
        with mock.patch.object(kc, "_escanear",
                               return_value=([], "respaldo-minimo")):
            with self.assertRaises(kc.KitContaminado):
                enjambre.kit_ciego_para_verificar(finding(), "claude")

    def test_publica_sha256_en_pizarra(self):
        d = harness.tempdir(self)
        db = os.path.join(d, "b.db")
        enjambre.board(db, "init", "--objective", "x",
                       "--mode", "auditar")
        lider = enjambre.board(
            db, "agent", "lider", "--role", "lider",
            "--mint-token")["agent_token"]
        r = enjambre.kit_ciego_para_verificar(
            finding(), "claude", db=db, autor="lider",
            autor_token=lider)
        self.assertIn("seq", r["publicado"])
        snap = enjambre.board(db, "snapshot", "--json", "--full")
        self.assertIn(r["sha256"], json.dumps(snap))
        self.assertIn("kit-ciego", json.dumps(snap))
        # El prompt no se publica en la pizarra.
        self.assertNotIn("verificador independiente",
                         json.dumps(snap))

    def test_veredicto_solo_con_control_como_esperado(self):
        ok = enjambre.veredicto_kit_ciego(
            "PRUEBA: REPRODUCE\nCONTROL: COMO-ESPERADO\n"
            "EVIDENCIA: salida FALLO\n")
        self.assertTrue(ok["valido"])
        self.assertEqual(ok["resultado"], "confirmado")
        no = enjambre.veredicto_kit_ciego(
            "PRUEBA: NO-REPRODUCE\nCONTROL: COMO-ESPERADO\n")
        self.assertTrue(no["valido"])
        self.assertEqual(no["resultado"], "refutado")
        for texto in (
                "PRUEBA: REPRODUCE\nCONTROL: NO-COMO-ESPERADO\n",
                "PRUEBA: REPRODUCE\nCONTROL: NO-CONCLUYENTE\n",
                "PRUEBA: NO-CONCLUYENTE\nCONTROL: COMO-ESPERADO\n",
                "parece que reproduce, confia en mi\n"):
            v = enjambre.veredicto_kit_ciego(texto)
            self.assertFalse(v["valido"], texto)
            self.assertEqual(v["resultado"], "no-concluyente")

    def test_cli_kit_ciego_y_veredicto(self):
        d = harness.tempdir(self)
        ruta = os.path.join(d, "finding.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump(finding(), fh)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts",
                                          "enjambre.py"),
             "kit-ciego", ruta, "--familia-buscador", "claude"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["verificador"], "agente-claude-ciego")
        self.assertNotIn("gemini", r.stdout.lower())
        self.assertNotIn("NOTA-SECRETA", r.stdout)
        resp = os.path.join(d, "respuesta.txt")
        with open(resp, "w", encoding="utf-8") as fh:
            fh.write("PRUEBA: REPRODUCE\nCONTROL: NO-COMO-ESPERADO\n")
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts",
                                          "enjambre.py"),
             "kit-ciego-veredicto", resp],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertFalse(json.loads(r.stdout)["valido"])


class PuertaEscanerFpTest(unittest.TestCase):
    """La puerta unica no fabrica asignaciones: meta.authorization
    de security-scope es prosa, location=src/auth.py y evidence
    con "auth" son legitimos; un token en authorization cae."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "board_integracion_r4",
            os.path.join(ROOT, "scripts", "board.py"))
        cls.board = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.board)
        cls.db = sqlite3.connect(":memory:")

    def ok(self, campos):
        self.board._check_sin_secretos(self.db, campos, "publish")

    def bad(self, campos):
        with self.assertRaises(SystemExit):
            self.board._check_sin_secretos(self.db, campos, "publish")

    def test_legitimos_no_rechazados(self):
        self.ok([("summary", "alcance"), ("author", "lider", False),
                 ("meta", {"target": "polkit", "version": "124",
                           "authorization": "codigo abierto, "
                                            "laboratorio propio",
                           "lab": "VM local sin red",
                           "disclosure_contact":
                               "security@ejemplo.invalid"})])
        self.ok([("summary", "fuga"),
                 ("meta", {"location": "src/auth.py:10",
                           "scenario": "escenario real del fallo",
                           "evidence": "evidencia real del fallo",
                           "fix": "arreglo real del fallo",
                           "check": "comprobacion real"})])
        self.ok([("evidence", "suite auth verde, exit 0")])
        self.ok([("summary", "suite auth verde"),
                 ("meta", {"command": "python3 -m unittest",
                           "exit_code": 0, "sha": "abc1234"})])

    def test_secretos_siguen_rechazados(self):
        secreto = "Xk9mQ2wZ8pL4nR7t"
        for meta in ({"password": secreto},
                     {"a": {"api_key": secreto}},
                     {"a": ["password=", secreto]},
                     {"pin": 123456},
                     {"authorization": secreto},
                     {"authorization": "Bearer " + secreto * 2},
                     {"authorization": "Basic dXNlcjpwYXNzd29yZA=="}):
            self.bad([("summary", "x"), ("meta", meta)])
        self.bad([("summary", "password"), ("detail", secreto)])


class AdvisoryCoste785Test(unittest.TestCase):
    def test_verify_un_solo_advisory_con_sin_coste_ni_motivo(self):
        d = harness.tempdir(self)
        db = os.path.join(d, "b.db")
        enjambre.board(db, "init", "--objective", "x",
                       "--mode", "auditar")
        lider = enjambre.board(
            db, "agent", "lider", "--role", "lider",
            "--mint-token")["agent_token"]
        ana = enjambre.board(
            db, "agent", "ana", "--role", "impl",
            "--mint-token")["agent_token"]
        enjambre.board(db, "task", "t1", "--title", "tarea t1")
        claim = enjambre.board(db, "claim", "t1", "ana",
                               "--agent-token", ana)
        enjambre.board(
            db, "task-status", "t1", "done", "--by", "ana",
            "--lease-token", claim["lease_token"],
            "--agent-token", ana, "--evidence", "informe listo")
        # next-actions emite el accionable (without>0)...
        acts = [a for a in enjambre.board(db, "next-actions")
                ["actions"]
                if a["action"] == "coste-cobertura-parcial"]
        self.assertEqual(len(acts), 0)  # 570 auto-declarado
        enjambre.board(
            db, "close", "--outcome", "success", "--agent", "lider",
            "--agent-token", lider,
            "--report-resultado", "hecho",
            "--report-evidencia", "tests",
            "--report-pendiente", "ninguno",
            "--report-coverage", "zonas revisadas a fondo",
            "--input-tokens", "1")
        # ...y verify no lo duplica con el suyo de cost_coverage.
        v = enjambre.verify(db)
        coste = [a for a in v["advisories"]
                 if a["action"] == "coste-cobertura-parcial"]
        self.assertEqual(len(coste), 1, v["advisories"])
        self.assertIn("declarado desconocido", coste[0]["detail"])


if __name__ == "__main__":
    unittest.main()

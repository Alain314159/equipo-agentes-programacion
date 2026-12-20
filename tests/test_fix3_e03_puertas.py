#!/usr/bin/env python3
"""Regresiones fix3-e03 (R3 puertas): v02 574/576/579/580,
v14 F2/F3/F4/F6/F7/F8, 146 init TODO, 466 criterios duplicados."""
import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(__file__))
import harness

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "board", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
SHA = "0123456789abcdef0123456789abcdef01234567"
FUTURE = (datetime.now(timezone.utc)
          + timedelta(days=180)).date().isoformat()


class H(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")

    def runb(self, *args):
        return board.run_argv(["--db", self.db, *args])

    def ok(self, *args):
        text, code = self.runb(*args)
        self.assertEqual(code, 0, f"{args}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *args):
        text, code = self.runb(*args)
        self.assertNotEqual(code, 0, f"{args} debio fallar: {text}")
        return text

    def meta(self, **kw):
        return json.dumps(kw)

    def init(self, mode="arreglar", level="estandar"):
        return self.ok("init", "--objective", "probar puertas",
                       "--mode", mode, "--level", level)

    def agents(self):
        self.ok("agent", "lider", "--role", "lead")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("agent", "beto", "--role", "impl")


class PlaceholderTest(H):
    def test_579_diferimiento_redaccion(self):
        for txt in ("queda por redactar", "pendiente de redactar",
                    "sin redactar aun", "se anadira en breve",
                    "se agregara descripcion", "details to follow",
                    "details to follow soon",
                    "will be written soon", "en blanco todavia",
                    "blank for now", "queda por redactar verificado"):
            self.assertFalse(board._clean_text(txt, 2), txt)
            self.assertFalse(board._clean_text(txt, 10), txt)

    def test_f3_secuencias_diferimiento_coartada(self):
        for txt in ("primero segundo tercero",
                    "lunes martes miercoles",
                    "enero febrero marzo",
                    "rojo verde azul amarillo",
                    "norte sur este oeste", "alfa beta gama delta",
                    "αλφα βήτα γάμμα", "pendiente de revisión",
                    "a la espera", "en espera de datos",
                    "datos por confirmar",
                    "esto todavia no esta listo para entregar",
                    "no esta terminado todavia",
                    "falta terminar de escribir esto",
                    "queda por terminar de escribir",
                    "se terminara de escribir luego",
                    "lo escribo luego con calma",
                    "ya lo hare luego con calma",
                    "despues lo escribo con calma",
                    "no hay informacion todavia disponible aqui",
                    "pendente de definir", "texte de remplissage",
                    "noch zu tun", "a fazer", "à faire", "da fare",
                    "te doen", "per fer",
                    "texto de relleno para la entrega final del "
                    "documento completo revisado",
                    "coming soon for the final delivery of the "
                    "complete document reviewed",
                    "descripcion por completar en la entrega "
                    "final del documento",
                    "se agregara descripcion en la version final "
                    "del documento completo",
                    "will be added in the final version of the "
                    "complete document later",
                    "generic content to fill the required field "
                    "of the form completely",
                    "informacion generica de ejemplo para el "
                    "campo del formulario completo",
                    "ToDoLater", "comingSoon", "underConstruction",
                    "workInProgress", "fillInLater", "demo123",
                    "mock123", "stub123", "dummy123", "fake123",
                    "temp123", "example1"):
            self.assertFalse(board._clean_text(txt, 2), txt)
            self.assertFalse(board._clean_text(txt, 10), txt)

    def test_580_verificado_no_bloquea(self):
        for txt in ("en curso el despliegue verificado",
                    "mas tarde se confirmo el arreglo",
                    "texto provisional revisado y aprobado",
                    "cobertura completa de puertas con evidencia",
                    "foto en blanco y negro verificada"):
            self.assertTrue(board._clean_text(txt, 2), txt)
            self.assertTrue(board._clean_text(txt, 10), txt)

    def test_579_cli_finding_disclosure_coverage(self):
        self.init("auditar"); self.agents()
        for campo in ("scenario", "evidence", "fix", "check"):
            m = dict(location="scripts/board.py:1",
                     scenario="escenario real de la puerta",
                     evidence="evidencia real reproducida",
                     fix="arreglo real aplicado",
                     check="comprobacion real ejecutada")
            m[campo] = "queda por redactar"
            self.bad("publish", "ana", "finding", "hallazgo real",
                      "--meta", self.meta(**m))
        self.bad("publish", "ana", "placement", "post",
                 "--meta", self.meta(
                     url="https://example.com/post1",
                     channel="foro", status="published",
                     disclosure="details to follow soon"))
        self.bad("close", "--outcome", "success",
                 "--reason", "cierre con cobertura real",
                 "--agent", "lider",
                 "--report-coverage", "details to follow soon")


class EvidenceTest(H):
    def test_574_excepcion_y_cero_legitimo(self):
        for txt in ("sin fallos; salvo dos menores",
                    "sin fallos excepto dos",
                    "fallos: ninguno salvo dos",
                    "failed: none except two",
                    "no failures except two",
                    "no pasaron dos pruebas",
                    "no pasaron 2 pruebas", "no compila",
                    "hay regresiones", "no funciona el cierre"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)
        for txt in ("fallaron cero pruebas", "cero fallaron",
                    "zero tests failed", "0 tests failed",
                    "failed tests: none", "not one test failed"):
            self.assertFalse(
                board._evidence_declares_failure(txt), txt)

    def test_f2_vocabulario_fallo(self):
        for txt in ("tests are red", "suite is red", "CI red",
                    "build is red", "suite roja",
                    "tests didn't pass", "did not pass",
                    "not passing", "no tests passed",
                    "none passed", "0 passed", "passed: 0",
                    "no han pasado los tests",
                    "no superaron las pruebas",
                    "tests were skipped", "all tests skipped",
                    "not run", "never ran", "untested",
                    "not tested", "sin ejecutar", "no ejecutados",
                    "no se ejecutaron", "pendiente de ejecutar",
                    "aún fallan", "todavía fallan", "fallamos",
                    "fallaba", "fallaban", "se cayó la suite",
                    "se cayeron los tests", "no arranca",
                    "f4llaron", "fallar0n", "f a l l a r o n",
                    "fall-aron", "no es que no fallaran",
                    "difícil decir que no fallaron",
                    "os testes falharam", "les tests ont échoué",
                    "Tests fehlgeschlagen", "han fallat"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)

    def test_f6_negaciones_legitimas(self):
        for txt in ("sin ningun tipo de fallo",
                    "no hemos visto fallos",
                    "jamas se vio un error",
                    "nunca aparecio un fallo",
                    "tampoco hay fallos", "not one error",
                    "no se detecto error alguno", "sense errors",
                    "sin fallos ni errores", "error-free",
                    "42 passed, 0 skipped", "CI no esta en rojo",
                    "tests are not red", "sin regresiones",
                    "suite verde sin errores"):
            self.assertFalse(
                board._evidence_declares_failure(txt), txt)

    def test_f2_done_con_test_result_no_cierra(self):
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "arreglar puerta")
        c = self.ok("claim", "t1", "ana")
        self.ok("publish", "ana", "test-result", "suite verde",
                "--task", "t1", "--meta", self.meta(
                    command="python3 -m unittest", exit_code=0,
                    sha=SHA))
        for ev in ("tests are red", "no tests passed",
                   "not tested"):
            self.bad("task-status", "t1", "done", "--by", "ana",
                     "--lease-token", c["lease_token"],
                     "--evidence", ev)
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "suite verde sin ningun tipo de fallo")


class UrlTest(H):
    def test_f4_splits_fusionan(self):
        same = [("https://example.com/p?id=05",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?id=5&id=5",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?ｉｄ=5",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?id\u200b=5",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?article[id]=5",
                 "https://example.com/p?article_id=5"),
                ("https://example.com/p?id[0]=5",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?id.0=5",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?id=５",
                 "https://example.com/p?id=5"),
                ("https://example.com/p?id=٥",
                 "https://example.com/p?id=5"),
                ("https://example.com/paper#?id=5",
                 "https://example.com/paper?id=5"),
                ("https://www-2.example.com/paper",
                 "https://example.com/paper"),
                ("https://api-v1.example.com/paper",
                 "https://example.com/paper"),
                ("https://example.com/paper.php5",
                 "https://example.com/paper"),
                ("https://example.com/paper.html5",
                 "https://example.com/paper"),
                ("https://example.com/home.html",
                 "https://example.com/"),
                ("https://example.com../paper",
                 "https://example.com/paper"),
                ("https:example.com/paper",
                 "https://example.com/paper")]
        for a, b in same:
            self.assertEqual(board.norm_url(a), board.norm_url(b),
                             (a, b))
            n = board.norm_url(a, strict=True)
            self.assertEqual(board.norm_url(n, strict=True), n, a)

    def test_f4_tenant_sufijos_no_fusionan(self):
        for a, b in (("https://es.surge.sh/paper",
                      "https://surge.sh/paper"),
                     ("https://www.surge.sh/paper",
                      "https://surge.sh/paper"),
                     ("https://api.workers.dev/paper",
                      "https://workers.dev/paper"),
                     ("https://en.bitbucket.io/paper",
                      "https://bitbucket.io/paper"),
                     ("https://m.glitch.me/paper",
                      "https://glitch.me/paper"),
                     ("https://cdn.azurewebsites.net/paper",
                      "https://azurewebsites.net/paper"),
                     ("https://es.r2.dev/paper",
                      "https://r2.dev/paper")):
            self.assertNotEqual(board.norm_url(a),
                                board.norm_url(b), (a, b))

    def test_576_strict_no_fusiona_variantes(self):
        for a, b in (("https://example.com/p?id=ABC",
                      "https://example.com/p?id=abc"),
                     ("http://example.com/paper",
                      "https://example.com/paper"),
                     ("https://example.com/paper#seccion",
                      "https://example.com/paper"),
                     ("https://example.com/paper/",
                      "https://example.com/paper"),
                     ("https://user:clave@example.com/paper",
                      "https://example.com/paper"),
                     ("https://example.com:443/paper",
                      "https://example.com/paper")):
            self.assertNotEqual(board.norm_url(a, strict=True),
                                board.norm_url(b, strict=True),
                                (a, b))
            self.assertEqual(board.norm_url(a), board.norm_url(b),
                             (a, b))
            n = board.norm_url(a, strict=True)
            self.assertEqual(board.norm_url(n, strict=True), n, a)
            self.assertNotIn("clave", n)


class GlobApprovalInitTest(H):
    def test_f7_clase_caret_nega(self):
        self.assertTrue(board.pattern_match("[^a].py", "b.py"))
        self.assertFalse(board.pattern_match("[^a].py", "a.py"))
        self.assertTrue(board.patterns_overlap("[^a].py", "b.py"))
        self.assertFalse(board.patterns_overlap("[^a].py", "a.py"))
        self.init(); self.agents()
        self.ok("reserve", "ana", "--files", "src/[^a].py")
        self.bad("reserve", "beto", "--files", "src/b.py")
        self.ok("reserve", "beto", "--files", "src/a.py")

    def test_f8_approval_digitos_canonicalizan(self):
        self.assertEqual(
            board._canonical_approval_scope("retest_exception:١٢٣"),
            "retest_exception:123")
        self.assertEqual(
            board._canonical_approval_scope("retest_exception:１２３"),
            "retest_exception:123")
        self.assertTrue(
            board._valid_approval_scope("retest_exception:١٢٣"))
        self.assertFalse(
            board._valid_approval_scope("parity_exempt:tarea\u200b1"))
        self.assertFalse(
            board._valid_approval_scope("zone_change:t:а->b"))
        self.assertTrue(board._valid_approval_scope("parity_exempt:t1"))
        self.assertTrue(
            board._valid_approval_scope("zone_change:t1:vieja->-"))

    def test_146_init_objective_todo(self):
        self.bad("init", "--objective", "TODO", "--mode", "arreglar")
        self.bad("init", "--objective", "TBD", "--mode", "arreglar")
        self.bad("init", "--objective", "details to follow",
                 "--mode", "arreglar")
        self.ok("init", "--objective", "arreglar la puerta",
                "--mode", "arreglar")

    def test_466_criterios_sin_duplicar(self):
        self.init("desplegar", "profundo"); self.agents()
        self.ok("publish", "ana", "approval-request", "pedido",
                "--meta", self.meta(scope="deploy:web",
                                    expires=FUTURE))
        rep = self.ok("report")
        crit = rep["success_criteria"]
        self.assertIn("sin_solicitudes_pendientes", crit)
        self.assertNotIn("approval_request_pendiente", crit)
        # En otro modo la puerta por artefacto sigue bloqueando.
        self.ok("init", "--objective", "otro frente real",
                "--mode", "arreglar", "--force-new",
                "--agent", "lider", "--reason", "cambio de frente")
        self.ok("publish", "ana", "approval-request", "pedido",
                "--meta", self.meta(scope="deploy:web",
                                    expires=FUTURE))
        crit = self.ok("report")["success_criteria"]
        self.assertEqual(crit.get("approval_request_pendiente"),
                         False)


if __name__ == "__main__":
    unittest.main()

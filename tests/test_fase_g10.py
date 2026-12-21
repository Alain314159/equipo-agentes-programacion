#!/usr/bin/env python3
"""Fase g10: Gemini retirado, todo Muse (orden 2026-12-20).

Guarda de no-despacho: el worker y su detail no existen, ningun
script referencia el conector Gemini, pedir el revisor gemini en
pr_review (CLI, review_one, refute, call_model) se rechaza antes
de construir paquete o llamar a ningun modelo, y el verificador
del kit ciego es siempre un agente Muse. Compatibilidad: una
pizarra vieja con coste provider=gemini se sigue leyendo y
cerrando (registro historico, no despacho), y el escaner unico
sigue detectando claves de Google/Gemini como secreto.
Sin red ni modelos reales: dobles y pizarra temporal.
"""
import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import enjambre  # noqa: E402
import kit_ciego  # noqa: E402
import pr_review as pr  # noqa: E402
import _escaner  # noqa: E402


def finding():
    codigo = ("import sys\n"
              "data = sys.stdin.read()\n"
              "print('FALLO' if data.strip() == 'x' else 'ok')\n")
    return {
        "id": "g10-demo",
        "notas": "NOTA-SECRETA-DEL-BUSCADOR",
        "repro": {
            "archivos": [{"ruta": "repro.py", "contenido": codigo}],
            "entrada": "x\n",
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "FALLO",
                         "codigo_salida": 0},
        },
        "control": {
            "archivos": [{"ruta": "repro.py", "contenido": codigo}],
            "entrada": "y\n",
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "ok",
                         "codigo_salida": 0},
        },
    }


class RetiradaTest(unittest.TestCase):
    def test_worker_y_detail_no_existen(self):
        self.assertFalse(
            (ROOT / "scripts" / "gemini_worker.py").exists())
        self.assertFalse((ROOT / "detail" / "gemini.md").exists())

    def test_ningun_script_referencia_el_conector(self):
        for ruta in sorted((ROOT / "scripts").glob("*.py")):
            texto = ruta.read_text(encoding="utf-8")
            self.assertNotIn("gemini_worker", texto, ruta.name)
            self.assertNotIn("custom.gemini/bin", texto, ruta.name)
            self.assertNotIn("generativelanguage", texto, ruta.name)

    def test_docs_sin_detail_ni_worker(self):
        docs = [ROOT / "SKILL.md", ROOT / "README.md"]
        docs += sorted((ROOT / "detail").glob("*.md"))
        for ruta in docs:
            texto = ruta.read_text(encoding="utf-8")
            self.assertNotIn("detail/gemini.md", texto, ruta.name)
            self.assertNotIn("gemini_worker", texto, ruta.name)


class PuertaPrReviewTest(unittest.TestCase):
    def test_solo_glm_despachable(self):
        self.assertEqual(set(pr.REVISORES), {"glm"})
        self.assertEqual(set(pr.MODELS), {pr.GLM})
        self.assertFalse(hasattr(pr, "GEMINI"))

    def _main(self, extra):
        argv = ["pr_review.py", "--repo", "/repo", "--base",
                "main", "--public"] + extra
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pr, "build_package") as paquete, \
                mock.patch.object(pr, "review_one") as revision, \
                mock.patch.object(pr, "call_model") as modelo, \
                mock.patch.object(sys, "argv", argv), \
                redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                pr.main()
        return ctx.exception.code, err.getvalue(), (
            paquete, revision, modelo)

    def test_cli_rechaza_gemini_antes_de_todo(self):
        for reviewers in ("gemini", "Gemini", "gemini,glm",
                          "glm,gemini", " glm , gemini "):
            code, err, dobles = self._main(
                ["--reviewers", reviewers])
            self.assertEqual(code, 1, reviewers)
            self.assertIn("gemini rechazado", err, reviewers)
            for doble in dobles:
                doble.assert_not_called()

    def test_cli_dry_run_tambien_rechaza_gemini(self):
        code, err, dobles = self._main(
            ["--dry-run", "--reviewers", "gemini"])
        self.assertEqual(code, 1)
        self.assertIn("gemini rechazado", err)
        for doble in dobles:
            doble.assert_not_called()

    def test_api_interna_rechaza_gemini(self):
        with self.assertRaises(ValueError):
            pr.review_one("gemini", pr.GLM, "pkg", ["a.py"], 10)
        with self.assertRaises(ValueError):
            pr.refute([], "pkg", 10, reviewers=["gemini"])
        with mock.patch.object(pr.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                pr.call_model(
                    "/home/u/workspace/custom-connectors/"
                    "custom.gemini/bin/gemini.py", "hola", 10)
            run.assert_not_called()

    def test_default_es_glm_y_nunca_verde(self):
        def fake_review(name, script, pkg, files, timeout):
            return pr.ReviewResult(
                (name, [], 0.1, None, True, False, 0), 0, {})

        argv = ["pr_review.py", "--repo", "/repo", "--base",
                "main", "--public", "--ci-evidence",
                "gh run 123: success, 0 failed"]
        out = io.StringIO()
        with mock.patch.object(
                pr, "verify_visibility",
                return_value={"estado": "verificada-publica",
                              "repo_github": "o/r",
                              "detalle": "ok"}), \
                mock.patch.object(
                    pr, "build_package",
                    return_value=pr.PackageResult(
                        "pkg limpio", ["a.py"],
                        {"binarios": [], "diff_truncado": False,
                         "contexto_truncado": False})), \
                mock.patch.object(pr, "review_one",
                                  side_effect=fake_review) as rev, \
                mock.patch.object(sys, "argv", argv), \
                redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                pr.main()
        self.assertEqual(ctx.exception.code, 3)
        result = json.loads(out.getvalue())
        self.assertEqual(result["revisores_seleccionados"], ["glm"])
        self.assertFalse(result["verde"])
        rev.assert_called_once()


class KitCiegoClaudeTest(unittest.TestCase):
    def test_verificador_siempre_claude(self):
        for buscador in ("claude", "muse", "gemini", "google"):
            self.assertEqual(
                kit_ciego.familia_verificadora(buscador),
                "claude", buscador)
        with self.assertRaises(ValueError):
            kit_ciego.familia_verificadora("desconocida")

    def test_kit_con_buscador_historico_gemini(self):
        # Finding de un run viejo: verifica un agente Muse
        # ciego; el prompt no lleva notas ni familia.
        r = enjambre.kit_ciego_para_verificar(finding(), "gemini")
        self.assertEqual(r["verificador"], "agente-claude-ciego")
        self.assertNotIn("NOTA-SECRETA", r["prompt"])
        self.assertNotIn("gemini", r["prompt"].lower())
        with self.assertRaises(ValueError):
            enjambre.kit_ciego_para_verificar(finding(), "otra")


class PizarraViejaTest(unittest.TestCase):
    """Compatibilidad: coste gemini historico se lee y se cierra."""

    def board(self, db, *args):
        # En proceso (run_argv): 9 subprocesos board tardaban
        # ~25 s en esta VM y el peso CI por defecto es 2 s.
        import board as board_mod
        texto, code = board_mod.run_argv(["--db", db, *args])
        self.assertEqual(code, 0, texto)
        return json.loads(texto) if texto.strip() else {}

    def test_coste_gemini_historico_en_report(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "vieja.db")
            self.board(db, "init", "--objective", "x",
                       "--mode", "auditar")
            self.board(db, "agent", "lider", "--role", "lider")
            self.board(db, "agent", "gemini", "--role", "externo")
            self.board(db, "agent", "ana", "--role", "impl")
            self.board(db, "task", "t1", "--title", "vieja")
            # Fila tal como la dejo un run anterior a g10.
            con = sqlite3.connect(db)
            con.execute(
                "INSERT INTO usage(task_id,agent,provider,model,"
                "phase,input_tokens,output_tokens,cost_usd,ts,"
                "run_id,idempotency_key) VALUES"
                "('t1','gemini','gemini','gemini-2.5-flash',"
                "'mapa',5000,500,0,'2026-12-19T00:00:00+00:00',"
                "(SELECT run_id FROM run WHERE id=1),'vieja-1')")
            con.commit()
            con.close()
            # Coste nuevo Muse sobre la misma pizarra.
            self.board(db, "claim", "t1", "ana")
            self.board(db, "cost", "t1", "--agent", "ana",
                       "--input-tokens", "1000",
                       "--output-tokens", "200",
                       "--provider", "claude")
            rep = self.board(db, "report")
            self.assertEqual(
                rep["tokens_by_provider"]["gemini"]
                ["total_tokens"], 5500)
            self.assertEqual(
                rep["tokens_by_provider"]["claude"]
                ["total_tokens"], 1200)
            acciones = self.board(db, "next-actions")
            self.assertIn("actions", acciones)


class EscanerSeQuedaTest(unittest.TestCase):
    def test_fuente_unica_e_identidad(self):
        self.assertIs(pr.scan_secrets, _escaner.scan_secrets)
        self.assertIs(pr.redact_secrets, _escaner.redact_secrets)

    def test_clave_gemini_sigue_siendo_secreto(self):
        # Retirar el despacho no retira la deteccion: una clave
        # de Google/Gemini en el material sigue bloqueando.
        clave = "AIza" + "A" * 35
        hallazgos = _escaner.scan_secrets(
            f'GEMINI_API_KEY="{clave}"')
        self.assertTrue(hallazgos)
        self.assertNotIn(clave, repr(hallazgos))


if __name__ == "__main__":
    unittest.main()

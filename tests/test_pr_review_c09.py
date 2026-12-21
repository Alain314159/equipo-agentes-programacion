"""Regresion c09 (z28): pr_review fuera del bloque escaner comun.

Sin red ni APIs: modelos/gh dobles y repos temporales locales.
Secretos de juguete por concatenacion.
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import pr_review as pr

SECRETO = "secreto" + "Largo12345"


def finding(**kw):
    base = {"file": "A.kt", "line": 10, "severity": "P1",
            "title": "export lost on recreation",
            "scenario": "picker open rotation loses pending export",
            "evidence": "remember", "fix": "saveable", "check": "rotate",
            "confidence": 0.8, "sources": ["gemini"]}
    base.update(kw)
    return base


def run_main(extra_args=(), pkg="pkg limpio", meta=None, review=None,
             call_model=None):
    meta = {"binarios": [], "diff_truncado": False,
            "contexto_truncado": False} if meta is None else meta

    def fake_review(name, script, p, files, timeout):
        return pr.ReviewResult((name, [], 0.1, None, True, False, 0),
                               0, {})

    argv = ["pr_review.py", "--repo", "/repo", "--base", "main",
            "--public", "--ci-evidence",
            "gh run 123: success, 0 failed"] + list(extra_args)
    out, err = io.StringIO(), io.StringIO()
    patches = [
        mock.patch.object(pr, "verify_visibility", return_value={
            "estado": "verificada-publica", "repo_github": "o/r",
            "detalle": "ok"}),
        mock.patch.object(pr, "build_package", return_value=
                          pr.PackageResult(pkg, ["a.py"], meta)),
        mock.patch.object(pr, "review_one",
                          side_effect=review or fake_review),
        mock.patch.object(sys, "argv", argv),
    ]
    if call_model is not None:
        patches.append(mock.patch.object(pr, "call_model",
                                         side_effect=call_model))
    for patch in patches:
        patch.start()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                pr.main()
                code = 0
            except SystemExit as exc:
                code = exc.code
    finally:
        for patch in patches:
            patch.stop()
    return code, out.getvalue(), err.getvalue()


class VerdeDegradaC09Test(unittest.TestCase):
    def test_secreto_redactado_no_verde(self):
        code, out, _ = run_main(
            pkg='password = "' + SECRETO + '"\ncodigo\n')
        result = json.loads(out)
        self.assertTrue(result["redacciones_privacidad"])
        self.assertNotIn(SECRETO, out)
        self.assertFalse(result["verde"])
        self.assertTrue(result["degradado"])
        self.assertEqual(code, 3)
        self.assertTrue(any("redactad" in m
                            for m in result["motivos_no_verde"]))

    def test_contexto_truncado_no_verde(self):
        meta = {"binarios": [], "diff_truncado": False,
                "contexto_truncado": True}
        code, out, _ = run_main(meta=meta)
        result = json.loads(out)
        self.assertFalse(result["verde"])
        self.assertTrue(result["degradado"])
        self.assertEqual(code, 3)
        self.assertTrue(any("contexto" in m
                            for m in result["motivos_no_verde"]))

    def test_limpio_un_solo_revisor_no_verde(self):
        # g10: con GLM como unico revisor externo, limpio+CI
        # sigue sin ser verde (exige 2 revisores): exit 3.
        code, out, _ = run_main()
        self.assertEqual(code, 3)
        result = json.loads(out)
        self.assertFalse(result["verde"])
        self.assertTrue(any("2 revisores" in m
                            for m in result["motivos_no_verde"]))


class AllowUnverifiedC09Test(unittest.TestCase):
    def runner(self, published):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            if cmd[:3] == ["gh", "repo", "view"]:
                if cmd[3] == "o/publico":
                    return subprocess.CompletedProcess(
                        cmd, 0, json.dumps({"visibility": "PUBLIC",
                                            "isPrivate": False}), "")
                return subprocess.CompletedProcess(cmd, 1, "", "404")
            if cmd[:2] == ["git", "-C"]:
                return subprocess.CompletedProcess(
                    cmd, 0, "a" * 40 + "\n", "")
            if cmd[:2] == ["gh", "api"]:
                if published:
                    return subprocess.CompletedProcess(
                        cmd, 0, "a" * 40 + "\n", "")
                return subprocess.CompletedProcess(cmd, 1, "", "404")
            raise AssertionError(cmd)

        return run, calls

    def verify(self, published):
        run, calls = self.runner(published)
        out = pr.verify_visibility(
            "/repo", True, runner=run, which=lambda _: "/usr/bin/gh",
            remotes=["https://github.com/o/publico.git",
                     "https://github.com/o/dudoso.git"], head="HEAD")
        return out, calls

    def test_allow_unverified_no_salta_commit_sin_publicar(self):
        with self.assertRaises(pr.PrivacyBlocked):
            self.verify(published=False)

    def test_allow_unverified_con_commit_publicado_permite(self):
        out, calls = self.verify(published=True)
        self.assertEqual(out["estado"], "permitida-sin-verificar")
        self.assertTrue(out["commit_publicado"])
        self.assertTrue(any(c[:2] == ["gh", "api"] for c in calls))

    def test_remoto_percent_codificado_se_reconoce(self):
        self.assertEqual(pr.parse_github_remote(
            "https://github.com/%70rivado/secreto.git"),
            "privado/secreto")
        self.assertEqual(pr.parse_github_remote(
            "https://github.com/privado%2Fsecreto.git"),
            "privado/secreto")
        self.assertIsNone(pr.parse_github_remote(
            "https://github.com/o/r%2Fextra.git"))


class CiC09Test(unittest.TestCase):
    def test_tests_no_corridos_no_verde(self):
        for value in (
                "run 123 success, tests skipped",
                "run 123 success (only lint; tests not run)",
                "run 123 success, errors present in 3 tests",
                "run 123 passed, build cancelled afterwards",
                "run 123 success for lint only; the full test suite "
                "is still pending",
                "run 123 success, 3 skipped",
                "run 123 success, suite pending",
                "run 123 success, no se ejecutaron los tests"):
            ci = pr.ci_evidence_status(value)
            self.assertFalse(ci["cuenta_como_verde"], value)

    def test_cero_saltados_y_errores_si_verde(self):
        for value in ("run 123 success, 0 skipped, 0 errors",
                      "gh run 123: success, 0 failed",
                      "run 123 success, no errors, none skipped"):
            ci = pr.ci_evidence_status(value)
            self.assertTrue(ci["cuenta_como_verde"], value)

    def test_ruta_con_espacios_inexistente_no_verde(self):
        ci = pr.ci_evidence_status("/tmp/no existe/run 123 success.log")
        self.assertFalse(ci["cuenta_como_verde"])
        self.assertEqual(ci["estado"], "archivo-inexistente")

    def test_archivo_rojo_tras_20000_chars_no_verde(self):
        body = "run 123 success\n" + "x" * 21000 + \
            "\nbuild failed: 5 failures\n"
        with tempfile.NamedTemporaryFile(
                "w", suffix=".log", delete=False) as fh:
            fh.write(body)
            path = fh.name
        try:
            ci = pr.ci_evidence_status(path)
        finally:
            os.unlink(path)
        self.assertFalse(ci["cuenta_como_verde"])


class RepoTemporal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = self.tmp.name
        self.git("init", "-q")
        self.git("config", "user.email", "t@t.t")
        self.git("config", "user.name", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-C", self.repo, *args], check=True,
                       capture_output=True, text=True, timeout=30)

    def write(self, name, data):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(data)

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-qm", msg)


class NoAsciiC09Test(RepoTemporal):
    def test_cafe_no_se_pierde(self):
        self.write("café.py", "def cafe():\n    return 1\n")
        self.write("bin café.bin", b"\x00\x01")
        self.commit("base")
        self.write("café.py", "def cafe():\n    return 2\n")
        self.write("bin café.bin", b"\x00\x02\x03")
        self.commit("cambio")
        files = pr.changed_files(self.repo, "HEAD~1", "HEAD")
        self.assertIn("café.py", files)
        self.assertEqual(pr.added_lines(self.repo, "HEAD~1", "HEAD")
                         .get("café.py"), [2])
        self.assertEqual(pr._binary_files(self.repo, "HEAD~1", "HEAD"),
                         ["bin café.bin"])
        pkg, _ = paquete = pr.build_package(
            self.repo, "HEAD~1", "HEAD", 30000)
        self.assertIn("## café.py", pkg)
        self.assertIn("unidad `cafe`", pkg)
        self.assertIn("café.py", pr.cited_files(pkg))
        v = pr.valid_finding(
            {"file": "café.py", "line": 2, "severity": "P2",
             "title": "titulo", "scenario": "escenario",
             "evidence": "return 2", "fix": "corregir",
             "check": "probar", "confidence": 0.5}, files)
        self.assertIsNotNone(v)
        self.assertEqual(paquete.meta["binarios"], ["bin café.bin"])


class CapsContextoC09Test(RepoTemporal):
    def test_cap_unidades_marca_contexto_truncado(self):
        text = "".join(f"def f{i}():\n    return {i}\n\n"
                       for i in range(6))
        meta = {}
        pr.enclosing_units(text, [2, 5, 8, 11, 14, 17], meta=meta)
        self.assertTrue(meta.get("contexto_truncado"))

    def test_build_package_propaga_cap_unidades(self):
        body = "".join(f"def f{i}():\n    return {i}\n\n"
                       for i in range(6))
        self.write("a.py", body)
        self.commit("base")
        self.write("a.py", body.replace("return", "return 1 +"))
        self.commit("cambio")
        _pkg, _files = paquete = pr.build_package(
            self.repo, "HEAD~1", "HEAD", 30000)
        self.assertTrue(paquete.meta["contexto_truncado"])

    def test_cap_llamadores_marca_contexto_truncado(self):
        self.write("a.py", "def objetivo():\n    return 1\n")
        for i in range(6):
            self.write(f"uso{i}.py", "objetivo()\n")
        self.commit("base")
        meta = {}
        pr.callers(self.repo, "HEAD", ["objetivo"], ["a.py"], meta=meta)
        self.assertTrue(meta.get("contexto_truncado"))


class SalidaModeloC09Test(unittest.TestCase):
    def test_tope_hallazgos_por_muestra_degrada(self):
        payload = json.dumps({"findings": [
            {"file": "a.py", "line": i + 1, "severity": "P3",
             "title": f"hallazgo {i}", "scenario": f"escenario {i}",
             "confidence": 0.5} for i in range(100)]})
        with mock.patch.object(pr, "call_model",
                               return_value=(payload, 0.1, None, False)):
            result = pr.review_one("glm", "x", "pkg", ["a.py"], 10)
        _n, findings, _s, _e, _ok, degraded, _pf = result
        self.assertLessEqual(len(findings), 16)
        self.assertGreaterEqual(result.descartados, 84)
        self.assertTrue(degraded)

    def test_dedup_muchos_no_cuelga(self):
        items = [finding(line=i + 1, title=f"titulo distinto {i}",
                         scenario=f"escenario unico numero {i} pasa")
                 for i in range(400)]
        start = time.time()
        out = pr.dedup(items)
        self.assertEqual(len(out), 400)
        self.assertLess(time.time() - start, 5)

    def test_salida_modelo_enorme_no_parsea(self):
        huge = '{"findings":[' + " " * 300000 + "]}"
        self.assertIsNone(pr.parse_findings(huge))

    def test_overflow_y_bool_descartados(self):
        for kw in ({"line": 1e400}, {"confidence": 10 ** 400},
                   {"confidence": True}, {"severity": True},
                   {"line": float("inf")}):
            v, motivo = pr._valid_finding_reason(finding(**kw), ["A.kt"])
            self.assertIsNone(v, kw)
            self.assertTrue(motivo, kw)


class RefutadorCitaC09Test(unittest.TestCase):
    def refute_with(self, reason):
        findings = [finding()]
        payload = json.dumps({"verdicts": [{
            "index": 0, "verdict": "rejected", "reason": reason}]})
        with mock.patch.object(pr, "call_model",
                               return_value=(payload, 0.1, None, False)):
            info = pr.refute(findings, "## A.kt\n9: guarda\n", 10)
        return findings, info

    def test_rechazo_generico_sin_cita_no_mata(self):
        findings, info = self.refute_with(
            "eso esta bien cubierto seguro")
        self.assertEqual(findings[0]["verdict"], "uncertain")
        self.assertTrue(info["glm"]["degradado"])

    def test_rechazo_cita_ajena_no_mata(self):
        findings, info = self.refute_with(
            "Otro.kt:9 guarda el estado en rememberSaveable")
        self.assertEqual(findings[0]["verdict"], "uncertain")
        self.assertTrue(info["glm"]["degradado"])

    def test_rechazo_con_cita_del_paquete_si_mata(self):
        findings, info = self.refute_with(
            "A.kt:9 guarda el estado en rememberSaveable")
        self.assertEqual(findings[0]["verdict"], "rejected")
        self.assertTrue(info["glm"]["parse_ok"])


class SalidaReescaneadaC09Test(unittest.TestCase):
    def test_secreto_en_hallazgo_y_error_no_sale(self):
        p3 = finding(severity="P3",
                     title='password = "' + SECRETO + '"',
                     evidence='password = "' + SECRETO + '"')

        def review(name, script, pkg, files, timeout):
            found = [dict(p3)] if name == "glm" else []
            err = 'password = "' + SECRETO + '"' \
                if name == "glm" else None
            return pr.ReviewResult(
                (name, found, 0.1, err, True, False, 0), 0, {})

        def refute_model(script, prompt, timeout):
            return json.dumps({"verdicts": [{
                "index": 0, "verdict": "confirmed",
                "reason": "A.kt:10 lo confirma"}]}), 0.1, None, False

        code, out, _ = run_main(review=review,
                                call_model=refute_model)
        result = json.loads(out)
        self.assertNotIn(SECRETO, out)
        self.assertGreaterEqual(result["redacciones_salida"], 1)
        self.assertFalse(result["verde"])
        self.assertEqual(code, 3)

    def test_out_imposible_no_pierde_json_ni_exit(self):
        code, out, err = run_main(
            extra_args=["--out", "/tmp/c09-no-dir-xyz/x.json"])
        result = json.loads(out)
        # JSON no se pierde; exit degradado de un solo revisor
        # (g10), no el del --out imposible.
        self.assertFalse(result["verde"])
        self.assertEqual(code, 3)
        self.assertIn("--out", err)


class DryRunValidaC09Test(unittest.TestCase):
    def dry(self, extra):
        argv = ["pr_review.py", "--repo", "/repo", "--base", "main",
                "--dry-run"] + extra
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pr, "build_package", return_value=
                               pr.PackageResult("pkg seco", ["a.py"],
                                                {})), \
                mock.patch.object(sys, "argv", argv), \
                redirect_stdout(out), redirect_stderr(err):
            try:
                pr.main()
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_revisor_desconocido_falla(self):
        code, out, _ = self.dry(["--reviewers", "bogus"])
        self.assertNotEqual(code, 0)
        self.assertNotIn("pkg seco", out)

    def test_dry_run_out_sin_directorio_falla(self):
        code, out, _ = self.dry(["--out", "/tmp/c09-no-dir-xyz/x.json"])
        self.assertNotEqual(code, 0)
        self.assertNotIn("pkg seco", out)

    def test_dry_run_valido_imprime_paquete(self):
        code, out, _ = self.dry([])
        self.assertEqual(code, 0)
        self.assertIn("pkg seco", out)


if __name__ == "__main__":
    unittest.main()

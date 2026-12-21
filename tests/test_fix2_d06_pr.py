"""Fix2 d06 (R2 v08/v09): pr_review fuera del escaner.

Sin gh/modelos reales: mocks y repos git temporales locales.
Seqs pr_review 405, 406, 408, 410, 412, 413 y, portadas del
worker retirado en g10, las puertas compartidas 468 (env git
heredado) y 458 (rutas sensibles) contra pr_review.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import pr_review as pr  # noqa: E402

def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True,
                   capture_output=True, text=True, timeout=30)


def make_repo(base, name="repo", files=None, slug="publico/repo"):
    repo = os.path.join(base, name)
    os.makedirs(repo)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@t.t")
    git(repo, "config", "user.name", "t")
    for rel, texto in (files or {"README.md": "# publico\n",
                                 "app.py": "def publica():\n"
                                           "    pass\n"}).items():
        path = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(texto)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "base")
    if slug:
        git(repo, "remote", "add", "origin",
            f"https://github.com/{slug}.git")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


class GitEnvHeredado468Test(unittest.TestCase):

    def test_git_config_count_no_inyecta_remoto(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d, slug=None)
            env = {"GIT_CONFIG_COUNT": "1",
                   "GIT_CONFIG_KEY_0": "remote.origin.url",
                   "GIT_CONFIG_VALUE_0":
                       "https://github.com/publico/repo.git"}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(pr._git_remote_urls(repo), [])
                # Sin remoto GitHub verificable manda la
                # atestacion --public y el estado lo dice; el
                # remoto inyectado por env no verifica nada.
                out = pr.verify_visibility(repo)
                self.assertEqual(out["estado"],
                                 "atestada-sin-verificar")

    def test_env_saneado_no_conserva_config_global(self):
        # 766: GIT_CONFIG_GLOBAL del entorno ya no manda; el
        # config global real se lee por HOME anclado, no por env.
        with mock.patch.dict(os.environ, {
                "GIT_DIR": "/x/.git", "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_GLOBAL": "/tmp/globalconfig",
                "GH_HOST": "evil.example"}):
            env = pr._env_saneado()
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("GIT_CONFIG_COUNT", env)
        self.assertNotIn("GH_HOST", env)
        self.assertNotIn("GIT_CONFIG_GLOBAL", env)
        self.assertNotIn("GIT_CONFIG_NOSYSTEM", env)


class RutasSensibles458Test(unittest.TestCase):
    def test_nombres_458(self):
        for nombre in ("prod.env", "config.env", "ssh_key",
                       "deploy_key", "signing-key.txt", "keystore",
                       "vault.kdbx", "clave.ppk", "vpn.ovpn",
                       "mnemonic.txt", "seed.txt", "cookies.txt",
                       "session.json", "jwt.txt", "bearer.txt",
                       "totp.txt", ".git/config", "kube-config",
                       "mycredentials.json"):
            self.assertTrue(
                pr._ruta_sensible("/tmp/x/" + nombre), nombre)
        for nombre in ("tokenizer.py", "app.py", "auth.py"):
            self.assertFalse(
                pr._ruta_sensible("/tmp/x/" + nombre), nombre)


class CiVerde405Test(unittest.TestCase):
    def test_variantes_no_verde(self):
        for variante in ("tests timed out", "suite aborted",
                         "0 tests ran", "no tests were executed",
                         "tests were omitted", "suite incomplete",
                         "job killed", "tests deselected: 12",
                         "12 tests excluded",
                         "checks did not complete",
                         "workflow terminated", "tests not started"):
            ci = pr.ci_evidence_status(
                f"run 123 success, {variante}")
            self.assertFalse(ci["cuenta_como_verde"], variante)
            self.assertEqual(ci["estado"], "roja-aportada", variante)

    def test_cero_no_es_rojo(self):
        for value in ("run 123 success, 0 skipped, no errors",
                      "run 123 success, 0 excluded, 0 omitted",
                      "run 123 success, passed with skips"):
            self.assertTrue(
                pr.ci_evidence_status(value)["cuenta_como_verde"],
                value)


class JsonAnidado406Test(unittest.TestCase):
    def test_recursion_no_crash(self):
        profundo = '{"findings":' + "[" * 50000 + "]" * 50000 + "}"
        self.assertIsNone(pr.parse_json(profundo))
        self.assertIsNone(pr.parse_findings(profundo))
        self.assertIsNone(pr.parse_verdicts(
            '{"verdicts":' + "[" * 50000))
        self.assertEqual(pr.parse_findings('{"findings":[]}'), [])


class Extensiones408Test(unittest.TestCase):
    def test_extensiones_con_unidad_o_marca(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "t@t.t")
            git(repo, "config", "user.name", "t")
            nombres = ["h.py", "a.mjs", "b.cjs", "c.mts", "d.cts",
                       "e.pyw", "f.kts", "g.sql", "Makefile", "I.PY"]
            for nombre in nombres:
                with open(os.path.join(repo, nombre), "w") as fh:
                    fh.write("function f() { return 1; }\n"
                             "def g():\n    return 1\n"
                             "fun h() = 1\nSELECT 1;\nall:\n\techo 1\n")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "base")
            for nombre in nombres:
                with open(os.path.join(repo, nombre), "a") as fh:
                    fh.write("# cambio\n")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "cambio")
            pkg, _files = paquete = pr.build_package(
                repo, "HEAD~1", "HEAD", 60000)
            # sql/Makefile sin unidad: marca, no verde en silencio.
            self.assertTrue(paquete.meta["contexto_truncado"])
            for nombre in ("a.mjs", "b.cjs", "c.mts", "d.cts",
                           "e.pyw", "f.kts", "I.PY"):
                self.assertIn(f"## {nombre}", pkg, nombre)
            # 412: el checklist no viaja dentro del paquete.
            self.assertNotIn("CHECKLIST DE BORDES", pkg)


class CitaRefutador410Test(unittest.TestCase):
    PKG = ("## Diff\n```diff\ndiff --git a/a.py b/a.py\n"
           "--- a/a.py\n+++ b/a.py\n@@ -8,3 +8,3 @@\n x\n+y\n z\n"
           "```\n## Unidades envolventes (codigo en head, "
           "con numeros)\n## a.py\n--- unidad `f` lineas 8-10\n"
           "8: x\n9: guarda\n10: acusado\n")

    def test_cita_decorativa_no_comprueba(self):
        finding = {"file": "a.py", "line": 10}
        for reason in ("a.py:10 eso esta bien seguro",
                       "a.py:999999 la guarda lo impide seguro",
                       "otro/repo/a.py:9 la guarda lo impide"):
            self.assertFalse(
                pr._cita_comprobable(reason, finding, self.PKG),
                reason)
        self.assertTrue(pr._cita_comprobable(
            "a.py:9 guarda el estado antes", finding, self.PKG))


class DeclRe413Test(unittest.TestCase):
    def test_export_async_arrow(self):
        for linea, nombre in (
                ("export function f() {", "f"),
                ("async def f():", "f"),
                ("const f = () => {", "f"),
                ("export const f = () => {", "f"),
                ("export async function f() {", "f"),
                ("const f = async (x) => {", "f")):
            m = pr.DECL_RE.match(linea)
            self.assertIsNotNone(m, linea)
            self.assertEqual(m.group(2) or m.group(4), nombre, linea)
        self.assertIsNone(pr.DECL_RE.match("const x = 1"))
        texto = ("export const f = () => {\n  return 1;\n};\n"
                 "async def g():\n    return 2\n")
        out = pr.enclosing_units(texto, [2])
        self.assertIn("unidad `f`", out)


if __name__ == "__main__":
    unittest.main()

"""Fix3 e06 (R3 v06): pr_review fuera del escaner.

Seqs 582-593 (las del worker retirado en g10 se fueron con el;
quedan las de pr_review y las puertas compartidas portadas).
Sin gh/red/modelos reales: mocks y repos git temporales.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import pr_review as pr  # noqa: E402


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True,
                   capture_output=True, text=True, timeout=30,
                   env={k: v for k, v in os.environ.items()
                        if not k.startswith("GIT_")})


def make_repo(base, name, files, remote=None):
    repo = os.path.join(base, name)
    os.makedirs(repo)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@t.t")
    git(repo, "config", "user.name", "t")
    for rel, texto in files.items():
        with open(os.path.join(repo, rel), "w") as fh:
            fh.write(texto)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "base")
    if remote:
        git(repo, "remote", "add", "origin", remote)
    return repo


def commit_change(repo, rel, texto):
    with open(os.path.join(repo, rel), "w") as fh:
        fh.write(texto)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "cambio")


def finding(**kw):
    base = {"file": "src/a.py", "line": 2, "severity": "P1",
            "title": "titulo real", "scenario": "escenario real",
            "evidence": "evidencia citada", "fix": "arreglo",
            "check": "comprobacion", "confidence": 0.8,
            "sources": ["gemini"]}
    base.update(kw)
    return base


class EnvPr582Test(unittest.TestCase):
    def test_git_dir_ajeno_no_cambia_paquete_ni_remotos(self):
        with tempfile.TemporaryDirectory() as d:
            pub = make_repo(d, "pub", {"a.py": "x = 1\n"},
                            "https://github.com/o/pub.git")
            commit_change(pub, "a.py", "x = 2\n")
            priv = make_repo(d, "priv",
                             {"secreto.py": "SECRETO_PRIVADO = 1\n"},
                             "https://github.com/o/priv.git")
            commit_change(priv, "secreto.py", "SECRETO_PRIVADO = 2\n")
            env = {"GIT_DIR": os.path.join(priv, ".git"),
                   "GIT_WORK_TREE": priv,
                   "GIT_CONFIG_COUNT": "1",
                   "GIT_CONFIG_KEY_0": "remote.origin.url",
                   "GIT_CONFIG_VALUE_0":
                       "https://github.com/o/priv.git",
                   "GH_HOST": "evil.example"}
            with mock.patch.dict(os.environ, env):
                pkg, _files = pr.build_package(
                    pub, "HEAD~1", "HEAD", 30000)
                urls = pr._git_remote_urls(pub)
            self.assertNotIn("SECRETO_PRIVADO", pkg)
            self.assertIn("x = 2", pkg)
            self.assertEqual(urls, ["https://github.com/o/pub.git"])

    def test_runner_recibe_env_saneado(self):
        vistos = []

        def runner(cmd, **kw):
            vistos.append(kw.get("env") or {})
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"visibility": "PUBLIC",
                                    "isPrivate": False}), "")

        with mock.patch.dict(os.environ,
                             {"GIT_DIR": "/ajeno/.git",
                              "GH_HOST": "evil.example"}):
            pr.verify_visibility(
                "/repo", True, runner=runner,
                which=lambda _: "/usr/bin/gh",
                remotes=["https://github.com/o/pub.git"])
        self.assertTrue(vistos)
        for env in vistos:
            self.assertNotIn("GIT_DIR", env)
            self.assertNotIn("GH_HOST", env)


class CitaHallazgo583584Test(unittest.TestCase):
    PKG = ("+++ b/src/a.py\n@@ -1,3 +1,3 @@\n x=1\n y=2\n z=3\n")

    def test_linea_inexistente_y_basename_ajeno(self):
        lineas = pr._lineas_del_paquete(self.PKG)
        self.assertIsNotNone(pr.valid_finding(
            finding(), ["src/a.py"], lineas))
        self.assertIsNone(pr.valid_finding(
            finding(line=999999), ["src/a.py"], lineas))
        self.assertIsNone(pr.valid_finding(
            finding(file="otro/repo/a.py"), ["src/a.py"], lineas))
        v = pr.valid_finding(finding(file="a.py"), ["src/a.py"],
                             lineas)
        self.assertEqual(v["file"], "src/a.py")

    def test_evidencia_fix_check_vacios(self):
        for campo in ("evidence", "fix", "check"):
            self.assertIsNone(pr.valid_finding(
                finding(**{campo: "  "}), ["src/a.py"]), campo)
            self.assertIsNone(pr.valid_finding(
                finding(**{campo: ""}), ["src/a.py"]), campo)

    def test_cita_also_no_comprueba(self):
        a = finding(line=2, title="mismo fallo",
                    scenario="escenario identico")
        b = finding(line=3, title="mismo fallo",
                    scenario="escenario identico",
                    sources=["glm"])
        out = pr.dedup([a, b])
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["also"])
        self.assertEqual(out[0]["also"][0]["file"], "src/a.py")
        self.assertFalse(pr._cita_comprobable(
            "la guarda de src/a.py:3 lo impide", out[0], self.PKG))
        self.assertFalse(pr._cita_comprobable(
            "la guarda de src/a.py:2 lo impide", out[0], self.PKG))
        self.assertTrue(pr._cita_comprobable(
            "la guarda de src/a.py:1 lo impide", out[0], self.PKG))
        # also legado sin file: tampoco comprueba.
        legado = finding(line=2, also=[{"line": 3}])
        self.assertFalse(pr._cita_comprobable(
            "src/a.py:3 lo impide seguro", legado, self.PKG))


class Hostil586Test(unittest.TestCase):

    def test_enteros_5000_digitos_no_tumban(self):
        grande = "9" * 5000
        pkg = "## a.py\n1: x\n2: y\n"
        self.assertFalse(pr._cita_comprobable(
            f"a.py:{grande} lo impide", finding(line=1), pkg))
        lineas_pr = pr._lineas_del_paquete(
            f"+++ b/a.py\n@@ -1,1 +{grande},1 @@\n+x\n")
        self.assertFalse(lineas_pr.get("a.py"))


class Ci589Test(unittest.TestCase):
    def test_variantes_no_verde(self):
        for valor in (
                "windows not tested, linux success run 123",
                "untested on windows, success run 123",
                "all checks passed except docs, run 123",
                "partial success, tests passed, run 123",
                "3 quarantined flaky, success run 123",
                "todo verde, 2 pruebas sin correr, run 123",
                "deployment blocked, tests passed run 123",
                "linux only, success run 123"):
            ci = pr.ci_evidence_status(valor)
            self.assertFalse(ci["cuenta_como_verde"], valor)
        self.assertTrue(pr.ci_evidence_status(
            "gh run 123: success, 0 failed, 0 flaky")
            ["cuenta_como_verde"])

    def test_evidencia_enorme_no_cuelga(self):
        body = "not " + "a " * 250000 + "success run 123"
        inicio = time.time()
        pr.ci_evidence_status(body)
        self.assertLess(time.time() - inicio, 2.0)


class Rutas590Test(unittest.TestCase):
    def test_nombres_residuales(self):
        for nombre in (".gitconfig", "topsecret.txt",
                       "passwords.txt", "tokens.txt",
                       "privatekey.txt", "master.p8", "backup.gpg",
                       "key.asc", ".authinfo", "myvault.kdb",
                       "logins.json"):
            self.assertTrue(
                pr._ruta_sensible("/tmp/x/" + nombre), nombre)
            self.assertTrue(
                pr._ruta_sensible("/tmp/x/" + nombre), nombre)
        self.assertTrue(pr._ruta_sensible(
            "/home/u/.config/git/config"))
        self.assertTrue(pr._ruta_sensible(
            "/home/u/.local/share/keyrings/login.keyring"))
        self.assertFalse(pr._ruta_sensible("/tmp/x/notas.txt"))

    def test_hardlink_a_clave(self):
        with tempfile.TemporaryDirectory() as d:
            clave = os.path.join(d, "id_rsa")
            with open(clave, "w") as fh:
                fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                         "contenido\n")
            enlace = os.path.join(d, "notas.txt")
            os.link(clave, enlace)
            self.assertTrue(pr._ruta_sensible(enlace))
            self.assertTrue(pr._ruta_sensible(enlace))

    def test_pr_out_symlink_y_sensible(self):
        with tempfile.TemporaryDirectory() as d:
            destino = os.path.join(d, "config")
            os.makedirs(os.path.join(d, ".git"))
            git_config = os.path.join(d, ".git", "config")
            with open(git_config, "w") as fh:
                fh.write("original")
            enlace = os.path.join(d, "salida.json")
            os.symlink(git_config, enlace)
            with self.assertRaises(pr.PrivacyBlocked):
                pr._check_out(enlace, force=True)
            with open(destino, "w") as fh:
                fh.write("previo")
            with self.assertRaises(pr.PrivacyBlocked):
                pr._check_out(destino)
            ruta = pr._check_out(destino, force=True)
            pr._write_out(ruta, "nuevo", force=True)
            with open(destino) as fh:
                self.assertEqual(fh.read(), "nuevo")
            with open(git_config) as fh:
                self.assertEqual(fh.read(), "original")


class EstadoCitas592Test(unittest.TestCase):


    def test_cita_makefile_y_espacios(self):
        pkg = ("## Unidades envolventes (codigo)\n## Makefile\n"
               "1: all:\n2: build\n## mi archivo.py\n3: x=1\n")
        f = {"file": "Makefile", "line": 1, "also": []}
        self.assertTrue(pr._cita_comprobable(
            "ver Makefile:2, la guarda existe", f, pkg))
        self.assertTrue(pr._cita_comprobable(
            "ver mi archivo.py:3, la guarda existe", f, pkg))
        self.assertFalse(pr._cita_comprobable(
            "ver Makefile:1, la guarda existe", f, pkg))


class Residual593Test(unittest.TestCase):
    def test_topes_pr(self):
        with self.assertRaises(ValueError):
            pr.build_package("/repo", "a", "b", pr.MAX_BUDGET + 1)


if __name__ == "__main__":
    unittest.main()

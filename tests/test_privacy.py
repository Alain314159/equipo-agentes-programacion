"""Puerta de privacidad (#20/#28): escaneo, --public y visibilidad.

Sin red: los secretos son falsos y se construyen por concatenacion;
gh se sustituye por un runner falso o un script falso en PATH.
"""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import gemini_worker as gw
import pr_review as pr

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "scripts")
FAKE_GHP = "ghp_" + "A" * 36
FAKE_SK = "sk-" + "b" * 32
FAKE_PASS = "s3cr3t-" + "value-123456"


class ScanTest(unittest.TestCase):
    def assert_kind(self, text, kind, secret=None):
        for mod in (gw, pr):
            findings = mod.scan_secrets(text)
            self.assertIn(kind, [f["tipo"] for f in findings],
                          f"{mod.__name__}: {text[:40]!r} -> {findings}")
            if secret:
                self.assertNotIn(secret, repr(findings))

    def test_detects_secrets(self):
        cases = [
            (f"token = {FAKE_GHP}", "token-github", FAKE_GHP),
            (f"clave {FAKE_SK}", "clave-api", FAKE_SK),
            ("key AIza" + "C" * 35, "clave-api-google", None),
            ("aws AKIA" + "D" * 16, "clave-aws", None),
            ("Authorization: Bearer " + "e" * 30, "bearer", "e" * 30),
            ("url postgres://user:" + FAKE_PASS + "@host/db",
             "credencial-url", FAKE_PASS),
            (f'password = "{FAKE_PASS}"', "secreto-asignado", FAKE_PASS),
            (f"api_key: {FAKE_PASS}", "secreto-asignado", FAKE_PASS),
            ("-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n"
             "-----END RSA " + "PRIVATE KEY-----", "clave-privada",
             None),
            ('"password": "' + FAKE_PASS + '"', "secreto-asignado",
             FAKE_PASS),
            ('secret_key = "' + FAKE_PASS + '"', "secreto-asignado",
             FAKE_PASS),
            ("Authorization: Token " + "z" * 24, "autorizacion",
             "z" * 24),
            ("jwt eyJ" + "f" * 12 + "." + "g" * 12 + "." + "h" * 8,
             "jwt", None),
        ]
        for text, kind, secret in cases:
            with self.subTest(kind=kind):
                self.assert_kind(text, kind, secret)

    def test_detects_pii_in_sensitive_context(self):
        email = "maria.perez@" + "correo.es"
        self.assert_kind(f'cliente_email = "{email}"',
                         "email-sensible", email)
        self.assert_kind('telefono_cliente = "+53 ' + '6123 4567"',
                         "telefono-sensible", "6123")

    def test_clean_code_passes(self):
        clean = [
            'password = os.environ["DB_PASSWORD"]',
            "token = get_token()",
            'api_key = "example-placeholder-key"',
            'secret = "changeme"',
            'password = ""',
            'soporte = "ayuda@empresa.com"',
            'usuario_email = "ana@example.com"',
            "version = 2026.12.18  # fecha 2026-12-18",
            "timeout = 120000",
            'val token = "Bearer " + session.token',
            "fun login(password: String, token: String) {}",
        ]
        for text in clean:
            with self.subTest(text=text):
                self.assertEqual(gw.scan_secrets(text), [])
                self.assertEqual(pr.scan_secrets(text), [])

    def test_line_numbers(self):
        findings = pr.scan_secrets(f"ok\nok\nx = {FAKE_GHP}\n")
        self.assertEqual(findings[0]["linea"], 3)


class RedactTest(unittest.TestCase):
    def test_redacts_without_leaking(self):
        email = "maria@" + "correo.es"
        text = (f'val apiKey = "{FAKE_SK}"\n'
                f'cliente = "{email}"\n'
                "fun ok() = 1\n")
        redacted, findings = pr.redact_secrets(text)
        self.assertNotIn(FAKE_SK, redacted)
        self.assertNotIn(email, redacted)
        self.assertIn("[REDACTADO:", redacted)
        self.assertIn("fun ok() = 1", redacted)
        self.assertEqual(len(findings), 2)
        self.assertNotIn(FAKE_SK, repr(findings))

    def test_redacts_private_key_block(self):
        text = ("-----BEGIN " + "PRIVATE KEY-----\nSECRETO\n"
                "-----END " + "PRIVATE KEY-----\nresto")
        redacted, _ = pr.redact_secrets(text)
        self.assertNotIn("SECRETO", redacted)
        self.assertIn("resto", redacted)


class GeminiGateTest(unittest.TestCase):
    def test_require_public(self):
        with self.assertRaises(gw.PrivacyBlocked):
            gw.require_public(False, "review")
        gw.require_public(True, "review")  # no lanza

    def test_call_gemini_blocks_before_network(self):
        boom = AssertionError("no debe llamar al conector")
        with mock.patch.object(gw.subprocess, "run", side_effect=boom):
            with self.assertRaises(gw.PrivacyBlocked):
                gw.call_gemini("hola")  # sin --public
            with self.assertRaises(gw.PrivacyBlocked) as ctx:
                gw.call_gemini(f"clave {FAKE_SK}", public=True)
            self.assertNotIn(FAKE_SK, str(ctx.exception))

    def test_public_flag_both_positions(self):
        p = gw.build_parser()
        a = p.parse_args(["--public", "ask", "--prompt-file", "x"])
        self.assertTrue(a.public)
        a = p.parse_args(["ask", "--prompt-file", "x", "--public"])
        self.assertTrue(a.public)
        a = p.parse_args(["ask", "--prompt-file", "x"])
        self.assertFalse(a.public)

    def run_cli(self, args, prompt_text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as fh:
            fh.write(prompt_text)
            path = fh.name
        try:
            return subprocess.run(
                [sys.executable,
                 os.path.join(SCRIPTS, "gemini_worker.py")]
                + [x.replace("{P}", path) for x in args],
                capture_output=True, text=True, timeout=60)
        finally:
            os.unlink(path)

    def test_cli_without_public_blocked(self):
        r = self.run_cli(["ask", "--prompt-file", "{P}"], "hola")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--public", r.stderr)

    def test_cli_with_public_but_secret_blocked(self):
        r = self.run_cli(["--public", "ask", "--prompt-file", "{P}"],
                         f"revisa esto {FAKE_GHP}")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(FAKE_GHP, r.stdout + r.stderr)
        self.assertIn("privacidad", r.stderr)


class FakeRunner:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.returncode = stdout, returncode
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, self.returncode,
                                           self.stdout, "")


class VisibilityTest(unittest.TestCase):
    REMOTE = ["https://github.com/owner/repo.git"]

    def verify(self, mod, runner, allow=False, remotes=None,
               which=lambda _: "/usr/bin/gh"):
        return mod.verify_visibility(
            "/repo", allow, runner=runner, which=which,
            remotes=self.REMOTE if remotes is None else remotes)

    def test_parse_remote(self):
        for url in ("git@github.com:owner/repo.git",
                    "https://github.com/owner/repo",
                    "ssh://git@github.com/owner/repo.git"):
            self.assertEqual(pr.parse_github_remote(url), "owner/repo")
        self.assertIsNone(pr.parse_github_remote("https://gitlab.com/o/r"))

    def test_public_verified(self):
        runner = FakeRunner(json.dumps(
            {"visibility": "PUBLIC", "isPrivate": False}))
        for mod in (pr, gw):
            out = self.verify(mod, runner)
            self.assertEqual(out["estado"], "verificada-publica")
        self.assertEqual(runner.calls[0][:4],
                         ["gh", "repo", "view", "owner/repo"])

    def test_private_blocks_even_with_allow_unverified(self):
        runner = FakeRunner(json.dumps(
            {"visibility": "PRIVATE", "isPrivate": True}))
        for mod in (pr, gw):
            with self.assertRaises(mod.PrivacyBlocked):
                self.verify(mod, runner, allow=True)

    def test_unverifiable_blocks_unless_allow(self):
        runner = FakeRunner("", returncode=1)
        with self.assertRaises(pr.PrivacyBlocked):
            self.verify(pr, runner)
        out = self.verify(pr, runner, allow=True)
        self.assertEqual(out["estado"], "permitida-sin-verificar")

    def test_no_gh_or_no_remote_is_attested_not_verified(self):
        out = self.verify(pr, FakeRunner(), which=lambda _: None)
        self.assertEqual(out["estado"], "atestada-sin-verificar")
        out = self.verify(pr, FakeRunner(), remotes=[])
        self.assertEqual(out["estado"], "atestada-sin-verificar")
        self.assertIsNone(out["repo_github"])


class PrReviewIntegrationTest(unittest.TestCase):
    """Repo git temporal + gh falso: sin red, sin modelos."""

    # Plantilla una vez por proceso y copytree por test: el setUp
    # repetia 8 operaciones git (init/config/2 commits/remote).
    _template = None

    @classmethod
    def _plantilla(cls):
        if cls._template is None:
            tpl = tempfile.mkdtemp()
            atexit.register(shutil.rmtree, tpl, ignore_errors=True)

            def git(*args):
                subprocess.run(["git", "-C", tpl, *args], check=True,
                               capture_output=True, text=True, timeout=30)

            def write(name, text):
                with open(os.path.join(tpl, name), "w") as fh:
                    fh.write(text)

            git("init", "-q")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            write("A.py", "x = 1\n")
            git("add", ".")
            git("commit", "-qm", "base")
            write("A.py", f'x = 2\napi_key = "{FAKE_PASS}"\n')
            git("add", ".")
            git("commit", "-qm", "cambio")
            git("remote", "add", "origin",
                "https://github.com/owner/repo.git")
            cls._template = tpl
        return cls._template

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = self.tmp.name
        shutil.copytree(self._plantilla(), self.repo, dirs_exist_ok=True)

    def git(self, *args):
        subprocess.run(["git", "-C", self.repo, *args], check=True,
                       capture_output=True, text=True, timeout=30)

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w") as fh:
            fh.write(text)

    def run_pr(self, *args, env=None):
        return subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "pr_review.py"),
             "--repo", self.repo, "--base", "HEAD~1", *args],
            capture_output=True, text=True, timeout=120, env=env)

    def test_dry_run_redacts_secret(self):
        r = self.run_pr("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(FAKE_PASS, r.stdout)
        self.assertIn("[REDACTADO:", r.stdout)
        self.assertIn("redactado", r.stderr)

    def test_no_verificable_blocks_before_reviewers(self):
        # 766: un gh falso en el PATH del entorno ya no se usa
        # (PATH seguro) y un remoto no verificable bloquea antes
        # de revisores igual que un privado (la rama PRIVATE con
        # gh real la cubren los unitarios de auditoria_pr_review).
        # Slug GitHub inexistente: gh real no lo verifica y la
        # puerta bloquea; el gh falso de PATH no manda.
        self.git("remote", "set-url", "origin",
                 "https://github.com/enjambre-test-766-inexistente/"
                 "repo-inexistente-766.git")
        bindir = os.path.join(self.repo, "bin")
        os.makedirs(bindir)
        gh = os.path.join(bindir, "gh")
        with open(gh, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "echo '{\"visibility\":\"PRIVATE\","
                     "\"isPrivate\":true}'\n")
        os.chmod(gh, 0o755)
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"])
        r = self.run_pr("--public", env=env)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("PRIVATE", r.stderr)
        self.assertIn("bloqueado", r.stderr)
        self.assertIn("Nada ha salido", r.stderr)
        self.assertNotIn("hallazgos", r.stdout)

    def test_without_public_blocked(self):
        r = self.run_pr()
        self.assertEqual(r.returncode, 1)
        self.assertIn("--public", r.stderr)


if __name__ == "__main__":
    unittest.main()

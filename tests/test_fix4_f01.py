#!/usr/bin/env python3
"""fix4-f01: escaner R4 (seq 704, 788-795).

Puerta unica de escritura en board (meta con claves, numeros,
topics/files/namespace, etiqueta+valor entre campos, token de
agente normalizado; task/verdict/remember/agent tambien),
prefijo de log CEF/syslog, idiomas/nombre desconocido con
token fuerte, ReDoS ZW/a-, operadores/codificaciones,
FP de estado con prosa y glifos encerrados.
"""
import base64
import hashlib
import importlib.util
import json
import os
import sys
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import harness  # noqa: E402
import _escaner as esc  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "board_fix4_f01", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)

S = "Xk9mQ2wZ8pL4nR7t"


def bloquea(texto):
    return bool(esc.scan_secrets(texto))


class EscanerR4Test(unittest.TestCase):
    def test_789_prefijo_log(self):
        for texto in (f"note: password={S}",
                      f"host app: password={S}",
                      f"x|password={S}",
                      f"user=ana|password={S}"):
            self.assertTrue(bloquea(texto), texto)
            self.assertNotIn(S, esc.redact_secrets(texto)[0])

    def test_791_idiomas_y_debiles(self):
        for nombre in ("密碼", "비밀번호", "كلمةالسر", "סיסמה",
                       "पासवर्ड", "գաղտնաբառ", "პაროლი",
                       "nenosiri", "lykilord", "pasfhocal",
                       "cyfrinair", "kennwort", "zugangsdaten",
                       "credenziali", "credenciais",
                       "inloggegevens", "seed", "master_seed",
                       "totp_seed", "salt", "pepper", "nonce",
                       "entropy", "nombre_desconocido"):
            self.assertTrue(bloquea(f"{nombre}={S}"), nombre)
        self.assertFalse(bloquea("seed=42"))
        self.assertFalse(bloquea("entropy=3.5"))
        self.assertFalse(bloquea(f"request_id={S}"))
        self.assertFalse(bloquea(f"hash={S}"))

    def test_704_glifos_y_compuestos(self):
        for texto in (f"🅿🅰🆂🆂🆆🅾🆁🅳={S}",
                      f"🇵🇦🇸🇸🇼🇴🇷🇩={S}",
                      f"⒫⒜⒮⒮⒲⒪⒭⒟={S}",
                      f"pass\ufe0fword={S}",
                      f"pass\U000e0061word={S}",
                      f"p@ssw0rd={S}", f"pa$$word={S}",
                      f"pasword={S}", f"pazzword={S}",
                      f"gizli_anahtar={S}",
                      f"chiave_segreta={S}",
                      f"salainen_avain={S}",
                      f"password (encoded): {S}",
                      f"password = [[{S}]]",
                      f'echo {S} | passwd --stdin ana'):
            self.assertTrue(bloquea(texto), texto[:40])

    def test_793_operadores_codificaciones(self):
        b64 = base64.b64encode(f"password={S}".encode()).decode()
        for texto in (f"password::={S}", f"password=:{S}",
                      f"password ≫ {S}", f"password ~ {S}",
                      f"password becomes {S}",
                      f"password vale {S}",
                      "password=&#88;&#107;9mQ2wZ8pL4nR7t",
                      b64.rstrip("="),
                      f"password={S}".encode().hex(),
                      "cGFzc3dvcmQ=hunter2",
                      "eyJhbGciOiJIUzI1NiJ9.\n"
                      "eyJzdWIiOiIxIn0.\nabc123XYZ9",
                      "BEGIN PRIVATE KEY\n"
                      "MIIEvQIBADANBg==\nEND PRIVATE KEY",
                      f"printf '%s' {S} | gcloud secrets "
                      "versions add app --data-file=-"):
            self.assertTrue(bloquea(texto), texto[:50])
        self.assertFalse(bloquea(
            "la cabecera BEGIN PRIVATE KEY se usa asi"))

    def test_794_fp_estado(self):
        for texto in ("password: required en formulario",
                      "secret: rotated ayer",
                      "api_key: revoked por seguridad",
                      "auth: enabled en produccion",
                      "otp: enabled para admin",
                      "secret_ref: vault://prod/app",
                      "CREATE TABLE users (id INT, "
                      "password VARCHAR(255))",
                      "password: Contraseña",
                      "passport_photo=IMG_1234.jpg"):
            self.assertFalse(bloquea(texto), texto)
        # La passphrase de verdad sigue bloqueando.
        self.assertTrue(bloquea(
            "password: correct horse battery staple"))

    def test_792_redos_lineal(self):
        for texto in (("pass\u200bword=" + S + " ") * 500,
                      "a-" * 15000):
            ini = time.process_time()
            esc.scan_secrets(texto)
            self.assertLess(time.process_time() - ini, 2.0)


class PuertaBoardR4Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        self.ok("init", "--objective", "probar",
                "--mode", "arreglar")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("agent", "beto", "--role", "impl")

    def runb(self, *args):
        return board.run_argv(["--db", self.db, *args])

    def ok(self, *args):
        text, code = self.runb(*args)
        self.assertEqual(code, 0, f"{args}: {text}")
        return text

    def bad(self, *args):
        text, code = self.runb(*args)
        self.assertNotEqual(code, 0, f"{args} debio fallar")
        self.assertNotIn(S, text)
        return text

    def test_788_publish_meta_y_campos(self):
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"password": S}))
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"a": {"api_key": S}}))
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"a": ["password=", S]}))
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"pin": 123456}))
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"card": 4111111111111111}))
        self.bad("publish", "ana", "note", "x",
                 "--topics", "password=" + S)
        self.bad("publish", "ana", "note", "x",
                 "--files", "password=" + S + ".py")
        self.bad("publish", "ana", "note", "x",
                 "--namespace", "password=" + S)
        self.bad("publish", "ana", "note", "password:",
                 "--detail", S)
        self.ok("publish", "ana", "note", "verde", "--meta",
                json.dumps({"command": "pytest -q",
                            "exit_code": 0,
                            "sha": "0123456789abcdef"}))

    def test_790_otras_superficies(self):
        self.bad("task", "t1", "--title", "password=" + S)
        self.bad("task", "t2", "--title", "titulo real",
                 "--detail", "password=" + S)
        self.bad("task", "t3", "--title", "titulo real",
                 "--meta", json.dumps({"password": S}))
        self.bad("agent", "caro", "--role", "password=" + S)
        self.ok("publish", "ana", "finding",
                "hallazgo real de prueba", "--meta",
                json.dumps({
                    "location": "scripts/x.py:1",
                    "scenario": "escenario real",
                    "evidence": "evidencia real",
                    "fix": "arreglo real",
                    "check": "comprobacion real"}))
        self.bad("verdict", "1", "--by", "beto",
                 "--status", "confirmed",
                 "--final-severity", "alta",
                 "--reason", "confirmado con evidencia real",
                 "--evidence", "password=" + S)
        mem = os.path.join(self.dir, "mem.md")
        self.bad("remember", "password=" + S, "--path", mem)
        self.assertFalse(os.path.exists(mem))

    def test_795_token_agente(self):
        token = "ab" * 32
        conn = board.connect(self.db)
        try:
            conn.execute(
                "UPDATE agents SET token_hash=? WHERE name=?",
                (hashlib.sha256(token.encode()).hexdigest(),
                 "ana"))
            conn.commit()
        finally:
            conn.close()
        for args in (
                ("publish", "beto", "note", "huella x" + token),
                ("publish", "beto", "note",
                 "huella " + token.upper()),
                ("publish", "beto", "note",
                 "huella " + token[:32] + " " + token[32:]),
                ("publish", "beto", "note", "huella " + "-".join(
                    token[i:i + 8] for i in range(0, 64, 8))),
                ("publish", "beto", "note", "x",
                 "--files", token + ".py"),
                ("publish", "beto", "note", "x",
                 "--topics", token[:32])):
            text, code = self.runb(*args)
            self.assertNotEqual(code, 0, args)
            self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()

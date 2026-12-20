#!/usr/bin/env python3
"""fix3-e01: publish de board.py con escaner de secretos (614).

La pizarra es memoria compartida: summary/detail/evidence/meta
con un secreto/PII se rechazan sin imprimir el valor; el texto
legitimo de trabajo (esquema OpenAPI, .env.example vacio,
metadatos de fecha) sigue publicando. Tambien el token de un
agente pelado (64hex cuyo sha256 casa con agents.token_hash).
"""
import hashlib
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board_fix3_e01", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)

S = "Xk9mQ2wZ8pL4nR7t"


class PublishEscanerTest(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        self.ok("init", "--objective", "probar",
                "--mode", "arreglar")
        self.ok("agent", "ana", "--role", "impl")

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

    def test_secreto_en_cada_campo_rechaza(self):
        self.bad("publish", "ana", "note",
                 "token=" + S)
        self.bad("publish", "ana", "note", "detalle",
                 "--detail", "password: " + S)
        self.bad("publish", "ana", "note", "evidencia",
                 "--evidence", "ghp_" + "a" * 36)
        self.bad("publish", "ana", "note", "meta",
                 "--meta", json.dumps(
                     {"scenario": "api_key=" + S}))

    def test_mensaje_claro_sin_valor(self):
        text = self.bad("publish", "ana", "note", "x",
                        "--detail", "token=" + S)
        self.assertIn("publish rechazado", text)
        self.assertIn("detail", text)
        self.assertIn("REDACTED", text)

    def test_legitimo_publica(self):
        self.ok("publish", "ana", "note",
                "esquema password type string minLength 8",
                "--detail",
                '{"password":{"type":"string",'
                '"minLength":8}}')
        self.ok("publish", "ana", "note",
                "env de ejemplo vacio y metadato de fecha",
                "--detail",
                "DB_PASSWORD=\nDB_HOST=localhost\n"
                'password_changed_at = "2026-01-01"')
        self.ok("publish", "ana", "test-result", "verde",
                "--meta", json.dumps(
                    {"command": "pytest -q", "exit_code": 0,
                     "sha": "0123456789abcdef"}))

    def test_token_agente_pelado_rechaza(self):
        token = "ab" * 32
        db = board.connect(self.db)
        try:
            db.execute(
                "UPDATE agents SET token_hash=? WHERE name=?",
                (hashlib.sha256(token.encode()).hexdigest(),
                 "ana"))
            db.commit()
        finally:
            db.close()
        # Pelado tiene forma de SHA-256: solo lo caza el hash
        # conocido. Publica beto (sin token) para no chocar con
        # la puerta de identidad de ana.
        self.ok("agent", "beto", "--role", "impl")
        text, code = self.runb(
            "publish", "beto", "note", "huella " + token)
        self.assertNotEqual(code, 0, text)
        self.assertIn("token-agente", text)
        self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()

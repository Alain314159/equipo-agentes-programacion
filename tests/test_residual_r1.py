#!/usr/bin/env python3
"""Residuales verificacion R4 grupo A (r1 escaner/texto).

704 entidades HTML/octal tras `password (encoded):`, 791 nombres
con espacio en JSON pegado en detail y CLI hindi, 793 entidades
HTML sin comillas, 794 FP «api key: revocada» y OpenAPI inline,
795 meta de 9000 entradas validada por tamano antes de escanear,
705 evidencia que no declaraba, 712 `hasn't failed`, 720
placeholder min10 (secuencias y diferimiento).
"""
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
    "board_residual_r1", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)

S = "Xk9mQ2wZ8pL4nR7t"
SHA = "0123456789abcdef0123456789abcdef01234567"


def entidades(s, hexa=False):
    return "".join(f"&#x{ord(c):x};" if hexa else f"&#{ord(c)};"
                   for c in s)


def octal(s, sep="", barra=True):
    return sep.join(("\\%03o" if barra else "%03o") % ord(c)
                    for c in s)


def bloquea(texto):
    return bool(esc.scan_secrets(texto))


class EscanerResidualTest(unittest.TestCase):
    def test_704_encoded_entidades_y_octal(self):
        for valor in (entidades(S), entidades(S, hexa=True),
                      octal(S), octal(S, sep=" "),
                      octal(S, barra=False),
                      octal(S, sep=" ", barra=False)):
            for texto in (f"password (encoded): {valor}",
                          f"password (encoded) = {valor}"):
                self.assertTrue(bloquea(texto), texto[:60])
                self.assertNotIn(valor,
                                 esc.redact_secrets(texto)[0])

    def test_793_entidades_sin_comillas(self):
        for valor in (entidades(S), entidades(S, hexa=True)):
            for texto in (f"password={valor}",
                          f"password = {valor}",
                          f"password: {valor}",
                          f"--password {valor}",
                          f"--password={valor}"):
                self.assertTrue(bloquea(texto), texto[:60])
                self.assertNotIn(valor,
                                 esc.redact_secrets(texto)[0])
        # Controles: entidad de texto publico sin nombre sensible
        # y placeholder codificado no bloquean.
        self.assertFalse(bloquea(
            "saludo: " + entidades("hola mundo")))
        self.assertFalse(bloquea(
            "password=" + entidades("example")))

    def test_791_nombres_con_espacio_json_y_cli(self):
        for nombre in ("master password", "كلمة السر",
                       "خفیہ لفظ", "нууц үг", "गुप्त शब्द",
                       "gizli anahtar"):
            texto = json.dumps({nombre: S}, ensure_ascii=False)
            self.assertTrue(bloquea(texto), nombre)
            self.assertNotIn(S, esc.redact_secrets(texto)[0])
        # CLI hindi: nombre con espacio, con guion y pelado.
        for texto in (f"--गुप्त शब्द {S}", f"--गुप्त-शब्द {S}",
                      f"--पासवर्ड {S}", f"--कूट शब्द {S}"):
            self.assertTrue(bloquea(texto), texto)
            self.assertNotIn(S, esc.redact_secrets(texto)[0])
        # Control: clave JSON con espacio sin sensibilidad y
        # valor de estado no bloquean.
        self.assertFalse(bloquea(json.dumps(
            {"build status": "green"})))
        self.assertFalse(bloquea(json.dumps(
            {"master password": "example"})))

    def test_794_fp_api_key_revocada_y_openapi(self):
        for texto in (
                "api key: revocada por seguridad",
                "api key: revocada",
                "api_key: revocada por seguridad",
                "secret: rotated ayer",
                '{"openapi":"3.0.0","components":'
                '{"securitySchemes":{"ApiKeyAuth":'
                '{"type":"apiKey","name":"X-API-Key",'
                '"in":"header"}}}}',
                '{"type":"apiKey","name":"X-API-Key",'
                '"in":"header"}',
                "securitySchemes:\n  ApiKeyAuth:\n"
                "    type: apiKey\n    name: X-API-Key\n"
                "    in: header"):
            self.assertFalse(bloquea(texto), texto[:70])
        # El valor de verdad tras el esquema sigue bloqueando.
        for texto in (f"api key: {S}",
                      '{"type":"apiKey","name":"X-API-Key",'
                      f'"in":"header","value":"{S}"}}',
                      f'password: "revocada por seguridad"'):
            self.assertTrue(bloquea(texto), texto[:70])


class Evidencia705712Test(unittest.TestCase):
    def test_705_frases_declaran(self):
        for txt in ("0/42 tests passed", "41/42 tests passed",
                    "42 tests, 0 green", "red build",
                    "red CI todavia", "won't compile",
                    "fails to build", "la suite exploto",
                    "quedan 3 rojos", "❌ tests", "✗ 3 tests",
                    "FAIL: test_x", "returned non-zero",
                    "no esta verde", "ningun check paso",
                    "cero checks en verde", "0 checks passed",
                    "rojo todavia", "nada funciona",
                    "nothing works", "se cayo todo",
                    "todo se cayo", "tests didn't pass"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)

    def test_712_hasnt_failed_no_declara(self):
        for txt in ("hasn't failed", "haven't failed",
                    "hadn't failed", "has not failed",
                    "suite hasn't failed yet",
                    "not one test failed", "never failed",
                    "42/42 tests passed", "checks en verde",
                    "rojo corregido y suite verde",
                    "red build fixed, now green",
                    "sin ❌ en la suite", "FAIL: none",
                    "tests didn't fail"):
            self.assertFalse(
                board._evidence_declares_failure(txt), txt)
        # La negacion no lava el fallo de otra clausula.
        self.assertTrue(board._evidence_declares_failure(
            "hasn't failed before; red build now"))


class Placeholder720Test(unittest.TestCase):
    def test_720_secuencias_y_diferimiento_min10(self):
        for txt in ("un deux trois quatre",
                    "eins zwei drei vier",
                    "um dois tres quatro",
                    "een twee drie vier",
                    "ichi ni san shi go", "yi er san si wu",
                    "hana dul set net",
                    "alpha bravo charlie delta echo",
                    "the quick brown fox jumps over",
                    "primavera verano otono invierno",
                    "spring summer autumn winter",
                    "rouge vert bleu jaune",
                    "quedan detalles por pulir luego aqui",
                    "esto se completa en la siguiente "
                    "iteracion",
                    "rellenar cuando haya datos definitivos "
                    "aqui",
                    "contenido temporal mientras tanto aqui "
                    "mismo",
                    "fill this in when details arrive please",
                    "sample content only not final version",
                    "draft only final wording pending review",
                    "details will follow in due course soon",
                    "more information coming at a later date",
                    "content to be supplied by the client",
                    "texto a completar cuando llegue la "
                    "informacion",
                    "se completara cuando esten los datos "
                    "finales",
                    "contenido de ejemplo para probar el "
                    "diseno"):
            self.assertFalse(board._clean_text(txt, 10), txt)

    def test_720_controles_reales_pasan(self):
        for txt in ("cobertura completa de puertas con "
                    "evidencia",
                    "pendiente de revision del cliente, "
                    "aprobado ayer por lider",
                    "en curso el despliegue verificado",
                    "detalles del arreglo verificados en la "
                    "suite",
                    "la siguiente iteracion incluye el "
                    "despliegue verificado",
                    "contenido temporal retirado y version "
                    "final aprobada"):
            self.assertTrue(board._clean_text(txt, 10), txt)
            self.assertTrue(board._clean_text(txt, 2), txt)


class PuertaBoardResidualTest(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        self.ok("init", "--objective", "probar residuales",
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

    def test_791_704_793_detail_no_publica(self):
        for detalle in (
                json.dumps({"master password": S}),
                json.dumps({"كلمة السر": S},
                           ensure_ascii=False),
                "password (encoded): " + entidades(S),
                "password (encoded): " + octal(S, sep=" "),
                "password=" + entidades(S, hexa=True)):
            self.bad("publish", "ana", "note", "nota real",
                     "--detail", detalle)

    def test_794_detail_publica(self):
        self.ok("publish", "ana", "note", "estado real",
                "--detail",
                "api key: revocada por seguridad")
        self.ok("publish", "ana", "note", "esquema real",
                "--detail",
                '{"type":"apiKey","name":"X-API-Key",'
                '"in":"header"}')

    def test_795_meta_9000_tamano_antes_de_escanear(self):
        meta = {f"k{i}": 0 for i in range(9000)}
        ini = time.process_time()
        text, code = self.runb(
            "publish", "ana", "note", "meta enorme",
            "--meta", json.dumps(meta))
        self.assertNotEqual(code, 0)
        self.assertLess(time.process_time() - ini, 1.0)
        # publish() directo con dict: la validacion de tamano
        # va antes que el escaner (si escaneara, explotaria).
        real = board._ESCANER_PUBLISH

        class Explota:
            @staticmethod
            def scan_secrets(texto):
                raise AssertionError("escaneo antes de tamano")

        board._ESCANER_PUBLISH = Explota
        try:
            with self.assertRaises(SystemExit) as ctx:
                board.publish(board.connect(self.db), "ana",
                              "note", "meta enorme",
                              meta=meta)
        finally:
            board._ESCANER_PUBLISH = real
        self.assertIn("meta", str(ctx.exception))

    def _done_con_evidencia(self, evidencia, ok=True):
        self.ok("task", "t1", "--title", "arreglar puerta")
        claim = json.loads(self.ok("claim", "t1", "ana"))
        self.ok("publish", "ana", "test-result", "suite verde",
                "--task", "t1", "--meta", json.dumps(
                    {"command": "python3 -m unittest",
                     "exit_code": 0, "sha": SHA}))
        args = ("task-status", "t1", "done", "--by", "ana",
                "--lease-token", claim["lease_token"],
                "--evidence", evidencia)
        return self.ok(*args) if ok else self.bad(*args)

    def test_705_done_red_build_no_cierra(self):
        self._done_con_evidencia("red build", ok=False)

    def test_712_done_hasnt_failed_cierra(self):
        self._done_con_evidencia(
            "suite hasn't failed, todo verde")

    def test_720_finding_escenario_placeholder(self):
        self.bad("publish", "ana", "finding",
                 "hallazgo real de prueba", "--meta",
                 json.dumps({
                     "location": "scripts/board.py:1",
                     "scenario": "un deux trois quatre",
                     "evidence": "evidencia real reproducida",
                     "fix": "arreglo real aplicado",
                     "check": "comprobacion real ejecutada"}))


if __name__ == "__main__":
    unittest.main()

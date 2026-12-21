#!/usr/bin/env python3
"""fix4-f13: kit de reproduccion congelado, verificador ciego.

Leccion Capy 1: el verificador (otro agente Muse ciego desde
g10, Gemini retirado) solo ve la prueba
(codigo/entrada/comando/esperado) junto a su control, nunca las
notas ni el razonamiento del buscador. La puerta rechaza kit
contaminado aunque se recalcule el hash.
"""
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "kit_ciego_fix4_f13", os.path.join(ROOT, "scripts", "kit_ciego.py"))
kit_ciego = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit_ciego)

CODIGO = ("import sys\n"
          "data = sys.stdin.read()\n"
          "print('FALLO' if data.strip() == 'x' else 'ok')\n")


def finding():
    return {
        "id": "f13-demo",
        "titulo": "titulo que sesga",
        "notas": "NOTA-SECRETA-DEL-BUSCADOR",
        "razonamiento": "creo que la causa es el parser",
        "hipotesis": "desbordamiento",
        "severidad": "alta",
        "confianza": 0.9,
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


class ConstruccionTest(unittest.TestCase):
    def test_solo_lista_blanca_sin_notas(self):
        kit = kit_ciego.construir_kit(finding())
        self.assertEqual(set(kit), {"schema", "id", "prueba",
                                    "control", "sha256"})
        texto = json.dumps(kit)
        for filtrado in ("NOTA-SECRETA", "razonamiento", "hipotesis",
                         "severidad", "confianza", "agente-buscador",
                         "titulo que sesga", "parser"):
            self.assertNotIn(filtrado, texto)
        self.assertEqual(kit["prueba"]["entrada"], "x\n")
        self.assertEqual(kit["control"]["entrada"], "y\n")

    def test_campos_excluidos_solo_nombres(self):
        self.assertEqual(
            kit_ciego.campos_excluidos(finding()),
            ["autor", "confianza", "hipotesis", "notas",
             "razonamiento", "severidad", "titulo"])

    def test_alias_y_formas_cortas(self):
        kit = kit_ciego.construir_kit({
            "finding_id": "alias-1",
            "code": "print(1)\n", "ruta": "a.py",
            "input": "hola", "command": "python3 a.py",
            "expected": "1",
            "negative_control": {
                "code": "print(2)\n", "command": ["python3", "a.py"],
                "expected": {"stdout_contains": "2",
                             "exit_code": 0}},
        })
        self.assertEqual(kit["id"], "alias-1")
        self.assertEqual(kit["prueba"]["comando"],
                         ["python3", "a.py"])
        self.assertEqual(kit["prueba"]["esperado"],
                         {"salida_contiene": "1"})
        self.assertEqual(kit["control"]["esperado"],
                         {"salida_contiene": "2", "codigo_salida": 0})
        self.assertTrue(kit_ciego.verificar_kit(kit)["ok"])

    def test_sin_control_no_construye(self):
        f = finding()
        del f["control"]
        with self.assertRaises(kit_ciego.KitContaminado) as ctx:
            kit_ciego.construir_kit(f)
        self.assertTrue(any("sin control" in m
                            for m in ctx.exception.motivos))

    def test_control_identico_no_construye(self):
        f = finding()
        f["control"] = copy.deepcopy(f["repro"])
        with self.assertRaises(kit_ciego.KitContaminado) as ctx:
            kit_ciego.construir_kit(f)
        self.assertTrue(any("identico" in m
                            for m in ctx.exception.motivos))

    def test_secreto_en_campo_permitido_no_construye(self):
        f = finding()
        f["repro"]["entrada"] = "token=" + "Xk9mQ2wZ8pL4nR7t"
        with self.assertRaises(kit_ciego.KitContaminado) as ctx:
            kit_ciego.construir_kit(f)
        self.assertTrue(any("secreto" in m
                            for m in ctx.exception.motivos))
        self.assertNotIn("Xk9mQ2wZ8pL4nR7t", str(ctx.exception))


class CongelacionYPuertaTest(unittest.TestCase):
    def setUp(self):
        self.kit = kit_ciego.construir_kit(finding())

    def test_hash_es_sha256_canonico(self):
        sin_hash = {k: v for k, v in self.kit.items()
                    if k != "sha256"}
        esperado = hashlib.sha256(json.dumps(
            sin_hash, sort_keys=True, ensure_ascii=False,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(self.kit["sha256"], esperado)
        resultado = kit_ciego.verificar_kit(self.kit)
        self.assertTrue(resultado["ok"], resultado)
        self.assertEqual(resultado["escaner"], "existente")

    def test_alterar_un_byte_rompe_hash(self):
        kit = copy.deepcopy(self.kit)
        kit["prueba"]["entrada"] = "z\n"
        resultado = kit_ciego.verificar_kit(kit)
        self.assertFalse(resultado["ok"])
        self.assertTrue(any("sha256 no coincide" in m
                            for m in resultado["motivos"]))

    def test_notas_rechazadas_aunque_se_recalcule_hash(self):
        kit = copy.deepcopy(self.kit)
        kit["notas"] = "el buscador cree que..."
        kit["sha256"] = kit_ciego.congelar(kit)
        resultado = kit_ciego.verificar_kit(kit)
        self.assertFalse(resultado["ok"])
        self.assertTrue(any("prohibido" in m
                            for m in resultado["motivos"]))

    def test_razonamiento_anidado_rechazado(self):
        kit = copy.deepcopy(self.kit)
        kit["prueba"]["razonamiento"] = "porque si"
        kit["sha256"] = kit_ciego.congelar(kit)
        self.assertFalse(kit_ciego.verificar_kit(kit)["ok"])

    def test_campo_desconocido_rechazado(self):
        kit = copy.deepcopy(self.kit)
        kit["prueba"]["sorpresa"] = 1
        kit["sha256"] = kit_ciego.congelar(kit)
        resultado = kit_ciego.verificar_kit(kit)
        self.assertFalse(resultado["ok"])
        self.assertTrue(any("no permitido" in m
                            for m in resultado["motivos"]))

    def test_marcador_dentro_del_codigo_rechazado(self):
        kit = copy.deepcopy(self.kit)
        kit["prueba"]["archivos"][0]["contenido"] = \
            "# nota del buscador: es el parser\n" + CODIGO
        kit["sha256"] = kit_ciego.congelar(kit)
        resultado = kit_ciego.verificar_kit(kit)
        self.assertFalse(resultado["ok"])
        self.assertTrue(any("marcador" in m
                            for m in resultado["motivos"]))

    def test_sin_control_o_sin_hash_rechazado(self):
        for clave in ("control", "sha256"):
            kit = copy.deepcopy(self.kit)
            del kit[clave]
            if clave != "sha256":
                kit["sha256"] = kit_ciego.congelar(kit)
            self.assertFalse(
                kit_ciego.verificar_kit(kit)["ok"], clave)

    def test_secreto_rechazado_sin_imprimir_valor(self):
        kit = copy.deepcopy(self.kit)
        secreto = "ghp_" + "a" * 36
        kit["control"]["entrada"] = secreto
        kit["sha256"] = kit_ciego.congelar(kit)
        resultado = kit_ciego.verificar_kit(kit)
        self.assertFalse(resultado["ok"])
        self.assertTrue(any("secreto" in m
                            for m in resultado["motivos"]))
        self.assertNotIn(secreto, json.dumps(resultado))

    def test_ruta_que_escapa_rechazada(self):
        kit = copy.deepcopy(self.kit)
        kit["prueba"]["archivos"][0]["ruta"] = "../fuera.py"
        kit["sha256"] = kit_ciego.congelar(kit)
        self.assertFalse(kit_ciego.verificar_kit(kit)["ok"])

    def test_respaldo_si_escaner_no_importable(self):
        original = kit_ciego._ESCANER
        kit_ciego._ESCANER = None
        try:
            limpio = kit_ciego.verificar_kit(self.kit)
            self.assertTrue(limpio["ok"], limpio)
            self.assertEqual(limpio["escaner"], "respaldo-minimo")
            exigido = kit_ciego.verificar_kit(
                self.kit, exigir_escaner_existente=True)
            self.assertFalse(exigido["ok"])
            kit = copy.deepcopy(self.kit)
            kit["prueba"]["entrada"] = "ghp_" + "b" * 36
            kit["sha256"] = kit_ciego.congelar(kit)
            self.assertFalse(kit_ciego.verificar_kit(kit)["ok"])
        finally:
            kit_ciego._ESCANER = original


class VerificadorClaudeTest(unittest.TestCase):
    def test_verificador_siempre_claude(self):
        # g10: nada despacha a Gemini; verifica un agente Muse
        # ciego sea quien sea el buscador ("gemini" solo vale
        # como registro historico de un run viejo).
        for buscador in ("claude", "Muse", "anthropic",
                         "Gemini", "google"):
            self.assertEqual(
                kit_ciego.familia_verificadora(buscador),
                "claude", buscador)
        with self.assertRaises(ValueError):
            kit_ciego.familia_verificadora("desconocida")

    def test_prompt_ciego_sin_datos_del_buscador(self):
        kit = kit_ciego.construir_kit(finding())
        prompt = kit_ciego.prompt_verificador(kit, "claude")
        self.assertIn(kit["sha256"], prompt)
        self.assertIn("PRUEBA:", prompt)
        self.assertIn("CONTROL:", prompt)
        for filtrado in ("NOTA-SECRETA", "claude", "agente-buscador",
                         "razonamiento"):
            self.assertNotIn(filtrado, prompt)

    def test_prompt_rechaza_kit_contaminado(self):
        kit = kit_ciego.construir_kit(finding())
        kit["prueba"]["entrada"] = "alterado"
        with self.assertRaises(kit_ciego.KitContaminado):
            kit_ciego.prompt_verificador(kit, "gemini")


class CliTest(unittest.TestCase):
    def run_cli(self, *args, entrada=None):
        return subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "kit_ciego.py"), *args],
            input=entrada, capture_output=True, text=True, timeout=60)

    def test_build_y_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            f_ruta = os.path.join(tmp, "finding.json")
            k_ruta = os.path.join(tmp, "kit.json")
            with open(f_ruta, "w", encoding="utf-8") as fh:
                json.dump(finding(), fh)
            build = self.run_cli("build", "--in", f_ruta,
                                 "--out", k_ruta)
            self.assertEqual(build.returncode, 0, build.stderr)
            resumen = json.loads(build.stdout)
            self.assertTrue(resumen["ok"])
            self.assertIn("notas", resumen["excluidos"])
            verify = self.run_cli("verify", k_ruta)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertTrue(json.loads(verify.stdout)["ok"])
            with open(k_ruta, encoding="utf-8") as fh:
                kit = json.load(fh)
            kit["control"]["entrada"] = "alterado\n"
            with open(k_ruta, "w", encoding="utf-8") as fh:
                json.dump(kit, fh)
            verify = self.run_cli("verify", k_ruta)
            self.assertEqual(verify.returncode, 2)
            self.assertFalse(json.loads(verify.stdout)["ok"])

    def test_build_por_stdin_stdout(self):
        build = self.run_cli("build",
                             entrada=json.dumps(finding()))
        self.assertEqual(build.returncode, 0, build.stderr)
        kit = json.loads(build.stdout)
        self.assertNotIn("notas", kit)
        self.assertTrue(kit_ciego.verificar_kit(kit)["ok"])


if __name__ == "__main__":
    unittest.main()

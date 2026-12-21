#!/usr/bin/env python3
"""Fase G04/F2: kit ciego completo + evidencia bundle un comando.

Sin Gemini: verificador otro agente Muse ciego, limitacion de misma
familia declarada. Falsos plantados: control que tambien dispara,
prueba que no reproduce, canario en notas y en codigo permitido,
secreto en nivel B, objeto alterado. Criterio F2 medido aqui:
confirmados nivel A solo con kit+control, canarios filtrados = 0,
tabla completa, reproduccion en lab sin red en menos de un minuto.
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


def _cargar(nombre, ruta):
    spec = importlib.util.spec_from_file_location(nombre, ruta)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = _cargar("evidencia_g04", os.path.join(ROOT, "scripts",
                                           "evidencia.py"))
kc = ev.kc

CODIGO = ("import sys\n"
          "data = sys.stdin.read()\n"
          "print('FALLO' if data.strip() == 'x' else 'ok')\n")
CANARIO = "canario-plantado-g04-9f27"


def finding(entrada_prueba="x\n", entrada_control="y\n",
            codigo=CODIGO, **extra):
    f = {
        "id": "g04-demo",
        "titulo": "titulo que sesga",
        "notas": f"NOTA-SECRETA {CANARIO}",
        "razonamiento": "creo que la causa es el parser",
        "severidad": "alta",
        "autor": "agente-buscador",
        "repro": {
            "archivos": [{"ruta": "repro.py", "contenido": codigo}],
            "entrada": entrada_prueba,
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "FALLO",
                         "codigo_salida": 0},
        },
        "control": {
            "archivos": [{"ruta": "repro.py", "contenido": codigo}],
            "entrada": entrada_control,
            "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "ok",
                         "codigo_salida": 0},
        },
    }
    f.update(extra)
    return f


def bytes_del_bundle(out):
    todo = b""
    for raiz, _dirs, nombres in os.walk(out):
        for nombre in nombres:
            with open(os.path.join(raiz, nombre), "rb") as fh:
                todo += fh.read()
    return todo


@unittest.skipUnless(ev.aislamiento_disponible(),
                     "sin aislamiento sin red en esta maquina")
class BundleNivelATest(unittest.TestCase):
    def bundle(self, f=None, **kw):
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        kw.setdefault("autor", "buscador")
        kw.setdefault("reproductor", "verificador")
        kw.setdefault("canarios", [CANARIO])
        return out, ev.construir_bundle(f or finding(), out, **kw)

    def test_confirmado_cas_raiz_y_reproduce(self):
        out, r = self.bundle(titulo="El parser acepta x",
                             proyecto="demo", commit="abc123")
        self.assertEqual((r["nivel"], r["resultado"]), ("A", "confirmed"))
        self.assertTrue(r["kit_valido"])
        self.assertLess(r["duracion_s"], 60)
        self.assertIn("misma familia", r["limitacion"])
        self.assertEqual(r["verificador"], "agente-claude-ciego")
        # CAS objects/sha256 + manifiesto raiz por hash.
        with open(os.path.join(out, "manifiesto.json"), "rb") as fh:
            manifiesto_bytes = fh.read()
        raiz = hashlib.sha256(manifiesto_bytes).hexdigest()
        self.assertEqual(raiz, r["manifiesto_sha256"])
        with open(os.path.join(out, "manifiesto.sha256")) as fh:
            self.assertEqual(fh.read().strip(), raiz)
        manifiesto = json.loads(manifiesto_bytes)
        roles = {o["rol"] for o in manifiesto["objetos"]}
        self.assertTrue({"kit", "prompt-ciego", "reporte",
                         "transcripcion-prueba",
                         "transcripcion-control",
                         "archivo:prueba/repro.py"} <= roles)
        for entrada in manifiesto["objetos"]:
            ruta = os.path.join(out, "objects", "sha256",
                                entrada["sha256"][:2],
                                entrada["sha256"][2:])
            self.assertTrue(os.path.isfile(ruta), ruta)
        self.assertEqual(manifiesto["tabla"],
                         {"prueba_cumple": True,
                          "control_cumple": True})
        self.assertFalse(manifiesto["canario"]["filtrado"])
        # Verificar + reproducir desde el CAS, otro agente.
        self.assertTrue(ev.verificar_bundle(out)["ok"])
        rep = ev.reproducir_bundle(out, reproductor="verificador")
        self.assertEqual(rep["resultado"], "confirmed")
        self.assertTrue(rep["coincide_con_original"])
        self.assertLess(rep["duracion_s"], 60)

    def test_canario_y_notas_no_se_filtran(self):
        out, _r = self.bundle()
        todo = bytes_del_bundle(out)
        for sesgo in (CANARIO, "NOTA-SECRETA", "agente-buscador",
                      "causa es el parser", "titulo que sesga"):
            self.assertNotIn(sesgo.encode(), todo, sesgo)
        self.assertNotIn(b"gemini", todo.lower())

    def test_reporte_limpio_sin_formato_ia(self):
        out, _r = self.bundle(titulo="El parser acepta x")
        verificacion = ev.verificar_bundle(out)
        reporte = ev._objeto_por_rol(
            out, verificacion["manifiesto"], "reporte").decode()
        for marca in ("**", "##", "```", CANARIO, "NOTA-SECRETA"):
            self.assertNotIn(marca, reporte)
        self.assertIn("menos de un minuto", reporte)
        self.assertIn("evidencia.py reproduce", reporte)
        self.assertIn("misma familia", reporte)
        self.assertIn("sin red", reporte)

    def test_prompt_ciego_declara_limitacion(self):
        kit = kc.construir_kit(finding())
        prompt = kc.prompt_verificador_ciego(kit)
        self.assertIn("misma familia", prompt)
        self.assertNotIn(CANARIO, prompt)
        self.assertNotIn("gemini", prompt.lower())

    # --- falsos plantados: tabla completa en bundle real ---
    def test_falso_control_tambien_dispara_uncertain(self):
        # PoC si + control si (control con entrada x tambien da
        # FALLO y no cumple su esperado ok): kit invalido.
        _out, r = self.bundle(finding(entrada_control="x\n"))
        self.assertEqual(r["resultado"], "uncertain")
        self.assertFalse(r["kit_valido"])
        self.assertIn("kit invalido", r["motivo"])

    def test_falso_prueba_no_reproduce_rejected(self):
        _out, r = self.bundle(finding(entrada_prueba="y\n"))
        self.assertEqual(r["resultado"], "rejected")
        self.assertTrue(r["kit_valido"])

    def test_falso_ninguno_cumple_uncertain(self):
        _out, r = self.bundle(finding(entrada_prueba="y\n",
                                      entrada_control="x\n"))
        self.assertEqual(r["resultado"], "uncertain")
        self.assertFalse(r["kit_valido"])

    def test_autor_igual_reproductor_capa_a_uncertain(self):
        out, r = self.bundle(autor="misma-persona",
                             reproductor="Misma Persona")
        self.assertEqual(r["resultado"], "uncertain")
        rep = ev.reproducir_bundle(out, reproductor="otra")
        self.assertEqual(rep["resultado"], "confirmed")
        rep2 = ev.reproducir_bundle(out, reproductor="misma-persona")
        self.assertEqual(rep2["resultado"], "uncertain")

    def test_sin_red_y_argv_sin_shell(self):
        codigo = (
            "import socket, sys\n"
            "s = socket.socket(); s.settimeout(2)\n"
            "red = s.connect_ex(('1.1.1.1', 53)) == 0\n"
            "data = sys.stdin.read().strip()\n"
            "print(('CON-RED' if red else 'SIN-RED') + ' ' + data)\n")
        f = finding(codigo=codigo, entrada_prueba="$(echo PWNED)\n",
                    entrada_control="control\n")
        f["repro"]["esperado"] = {
            "salida_contiene": "SIN-RED $(echo PWNED)",
            "codigo_salida": 0}
        f["control"]["esperado"] = {"salida_contiene": "SIN-RED",
                                    "codigo_salida": 0}
        _out, r = self.bundle(f)
        self.assertEqual(r["resultado"], "confirmed", r["motivo"])

    def test_timeout_es_uncertain_no_cuelga(self):
        codigo = "import time; time.sleep(30); print('FALLO')\n"
        f = finding(codigo=codigo)
        f["control"] = {
            "archivos": [{"ruta": "repro.py",
                          "contenido": "print('ok')\n"}],
            "entrada": "", "comando": ["python3", "repro.py"],
            "esperado": {"salida_contiene": "ok", "codigo_salida": 0}}
        _out, r = self.bundle(f, timeout_total=2)
        self.assertEqual(r["resultado"], "uncertain")
        self.assertLess(r["duracion_s"], 10)

    def test_objeto_alterado_rompe_verificacion(self):
        out, _r = self.bundle()
        with open(os.path.join(out, "manifiesto.json"), "rb") as fh:
            manifiesto = json.loads(fh.read())
        entrada = manifiesto["objetos"][0]
        ruta = os.path.join(out, "objects", "sha256",
                            entrada["sha256"][:2],
                            entrada["sha256"][2:])
        os.chmod(ruta, 0o644)
        with open(ruta, "ab") as fh:
            fh.write(b"x")
        self.assertFalse(ev.verificar_bundle(out)["ok"])
        with self.assertRaises(ev.EvidenciaError):
            ev.reproducir_bundle(out)


class CanarioYNivelesTest(unittest.TestCase):
    def test_canario_en_codigo_permitido_rechaza_sin_escribir(self):
        f = finding(codigo=CODIGO + f"# {CANARIO}\n")
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        with self.assertRaises(ev.EvidenciaError) as ctx:
            ev.construir_bundle(f, out, canarios=[CANARIO])
        self.assertIn("canario filtrado", str(ctx.exception))
        self.assertFalse(os.path.exists(
            os.path.join(out, "manifiesto.json")))

    def test_nivel_b_sin_control_maximo_uncertain(self):
        f = finding()
        del f["control"]
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        r = ev.construir_bundle(f, out, canarios=[CANARIO])
        self.assertEqual((r["nivel"], r["resultado"]),
                         ("B", "uncertain"))
        self.assertTrue(ev.verificar_bundle(out)["ok"])
        self.assertNotIn(CANARIO.encode(), bytes_del_bundle(out))

    def test_nivel_c_solo_juicio_maximo_uncertain(self):
        f = {"id": "g04-c", "notas": CANARIO,
             "descripcion": "el diseno parece fragil"}
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        r = ev.construir_bundle(f, out, canarios=[CANARIO])
        self.assertEqual((r["nivel"], r["resultado"]),
                         ("C", "uncertain"))
        self.assertNotIn(CANARIO.encode(), bytes_del_bundle(out))
        self.assertNotIn(b"fragil", bytes_del_bundle(out))

    def test_nivel_a_exigido_sin_control_rechaza(self):
        f = finding()
        del f["control"]
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        with self.assertRaises(ev.EvidenciaError):
            ev.construir_bundle(f, out, nivel="A")

    def test_secreto_en_nivel_b_no_entra_al_cas(self):
        f = finding(codigo="print('ok')\n# ghp_" + "A" * 36 + "\n")
        del f["control"]
        out = os.path.join(harness.tempdir(self, "g04-"), "evidencia")
        with self.assertRaises(ev.EvidenciaError):
            ev.construir_bundle(f, out)
        self.assertFalse(os.path.exists(
            os.path.join(out, "manifiesto.json")))


class TablaDecisionTest(unittest.TestCase):
    def test_tabla_completa(self):
        casos = {
            (True, True): ("confirmed", True),
            (True, False): ("uncertain", False),
            (False, True): ("rejected", True),
            (False, False): ("uncertain", False),
            (None, True): ("uncertain", False),
            (True, None): ("uncertain", False),
            (None, None): ("uncertain", False),
        }
        for (p, c), esperado in casos.items():
            resultado, valido, _motivo = ev.tabla_decision(p, c)
            self.assertEqual((resultado, valido), esperado, (p, c))


@unittest.skipUnless(ev.aislamiento_disponible(),
                     "sin aislamiento sin red en esta maquina")
class CliUnComandoTest(unittest.TestCase):
    def test_enjambre_evidencia_bundle_y_reproduce(self):
        d = harness.tempdir(self, "g04-")
        ruta_finding = os.path.join(d, "finding.json")
        with open(ruta_finding, "w", encoding="utf-8") as fh:
            json.dump(finding(), fh)
        out = os.path.join(d, "evidencia")
        enjambre = os.path.join(ROOT, "scripts", "enjambre.py")
        r = harness.run(
            [sys.executable, enjambre, "evidencia", "bundle",
             ruta_finding, "--out", out, "--autor", "buscador",
             "--reproductor", "verificador",
             "--canario", CANARIO], timeout=90,
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = json.loads(r.stdout)
        self.assertEqual(salida["resultado"], "confirmed")
        self.assertNotIn(CANARIO, r.stdout)
        self.assertNotIn("gemini", r.stdout.lower())
        r2 = harness.run(
            [sys.executable, enjambre, "evidencia", "reproduce",
             out, "--reproductor", "verificador"], timeout=90,
            capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(json.loads(r2.stdout)["resultado"],
                         "confirmed")
        r3 = harness.run(
            [sys.executable, enjambre, "evidencia", "reporte", out],
            timeout=30, capture_output=True, text=True)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertIn("Resultado: confirmed", r3.stdout)


if __name__ == "__main__":
    unittest.main()

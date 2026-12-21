#!/usr/bin/env python3
"""Fase g08: priorizacion de programas por probabilidad de cobro.

Datos de EJEMPLO ficticios: ningun programa real ni dato de pago real.
Lo que se prueba: filtros duros de Alain, desconocido declarado que
nunca se rellena, procedencia exigida y reproducibilidad.
"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "priorizacion_cobro_g08",
    os.path.join(ROOT, "scripts", "priorizacion_cobro.py"))
cobro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cobro)


def factor(valor, procedencia="EJEMPLO: fuente ficticia de prueba"):
    return {"valor": valor, "procedencia": procedencia}


def programa(nombre="EJEMPLO completo", **cambios):
    base = {
        "nombre": nombre,
        "historial_pago": factor("pagado_verificado"),
        "tiempo_respuesta_dias": factor(3),
        "tabla_real": factor("publicada_verificable"),
        "metodo_pago": factor(["cripto"]),
        "kyc": factor("sin_kyc"),
        "coste_envio": factor(0),
    }
    base.update(cambios)
    return base


def unico(prog):
    return cobro.priorizar({"programas": [prog]})["programas"][0]


class TestPuntuacionConocida(unittest.TestCase):
    def test_todo_conocido_puntuacion_puntual(self):
        r = unico(programa())
        self.assertEqual(r["estado"], "elegible")
        # 35 + 20*0.8 + 20 + 15 + 5 + 5
        self.assertEqual(r["puntuacion"], 96.0)
        self.assertEqual(r["intervalo"], [96.0, 96.0])
        self.assertEqual(r["cobertura_pct"], 100)
        self.assertEqual(r["posicion"], 1)

    def test_tarjeta_regalo_pasa_el_filtro(self):
        r = unico(programa(metodo_pago=factor(["paypal", "tarjeta_regalo"])))
        self.assertEqual(r["estado"], "elegible")

    def test_procedencia_viaja_en_la_salida(self):
        r = unico(programa())
        self.assertEqual(r["factores"]["kyc"]["procedencia"],
                         "EJEMPLO: fuente ficticia de prueba")


class TestDesconocidoDeclarado(unittest.TestCase):
    def test_factor_ausente_es_desconocido_no_inventado(self):
        prog = programa()
        del prog["historial_pago"]
        r = unico(prog)
        self.assertEqual(r["estado"], "elegible")  # no es filtro duro
        self.assertEqual(r["puntuacion"], "desconocido")
        # minimo sin historial; maximo con su peso entero (35)
        self.assertEqual(r["intervalo"], [61.0, 96.0])
        self.assertEqual(r["cobertura_pct"], 65)
        f = r["factores"]["historial_pago"]
        self.assertEqual(f["estado"], "desconocido")
        self.assertEqual(f["subpuntuacion"], "desconocido")
        self.assertIsNone(f["valor"])

    def test_desconocido_explicito_y_null(self):
        for bruto in ("desconocido", None, {"valor": "desconocido",
                                           "procedencia": "EJEMPLO"}):
            r = unico(programa(tabla_real=bruto))
            self.assertEqual(r["puntuacion"], "desconocido")
            self.assertEqual(r["intervalo"], [76.0, 96.0])

    def test_valor_sin_procedencia_se_degrada_a_desconocido(self):
        for bruto in ({"valor": "pagado_verificado"},
                      {"valor": "pagado_verificado", "procedencia": "  "},
                      "pagado_verificado"):  # valor pelado, sin fuente
            r = unico(programa(historial_pago=bruto))
            self.assertEqual(r["puntuacion"], "desconocido")
            self.assertIn("procedencia",
                          r["factores"]["historial_pago"]["motivo"])
            self.assertEqual(r["intervalo"], [61.0, 96.0])

    def test_todo_desconocido_intervalo_total(self):
        r = unico({"nombre": "EJEMPLO sin datos"})
        self.assertEqual(r["puntuacion"], "desconocido")
        self.assertEqual(r["intervalo"], [0.0, 100.0])
        self.assertEqual(r["cobertura_pct"], 0)


class TestFiltrosDuros(unittest.TestCase):
    def test_metodo_sin_cripto_ni_tarjeta_excluye(self):
        r = unico(programa(metodo_pago=factor(["paypal", "banco"])))
        self.assertEqual(r["estado"], "excluido")
        self.assertIsNone(r["puntuacion"])
        self.assertIsNone(r["intervalo"])
        self.assertTrue(any("metodo_pago" in m
                            for m in r["motivos_exclusion"]))

    def test_kyc_documento_y_selfie_excluyen(self):
        for kyc in ("documento", "documento_selfie"):
            r = unico(programa(kyc=factor(kyc)))
            self.assertEqual(r["estado"], "excluido", kyc)
            self.assertTrue(any("kyc" in m for m in r["motivos_exclusion"]))

    def test_pagar_por_enviar_excluye(self):
        r = unico(programa(coste_envio=factor(5)))
        self.assertEqual(r["estado"], "excluido")
        self.assertTrue(any("coste_envio" in m
                            for m in r["motivos_exclusion"]))

    def test_filtro_no_pasa_por_puntuacion_alta(self):
        # Todo lo demas perfecto no rescata un filtro duro violado.
        r = unico(programa(tiempo_respuesta_dias=factor(1),
                           kyc=factor("documento_selfie")))
        self.assertEqual(r["estado"], "excluido")

    def test_filtro_duro_desconocido_es_no_verificable(self):
        for campo in ("metodo_pago", "kyc", "coste_envio"):
            prog = programa()
            del prog[campo]
            r = unico(prog)
            self.assertEqual(r["estado"], "no_verificable", campo)
            self.assertEqual(r["no_verificable_por"], [campo])
            self.assertEqual(r["puntuacion"], "desconocido")

    def test_excluido_manda_sobre_no_verificable(self):
        prog = programa(kyc=factor("documento"))
        del prog["metodo_pago"]
        r = unico(prog)
        self.assertEqual(r["estado"], "excluido")
        self.assertEqual(r["no_verificable_por"], ["metodo_pago"])


class TestOrdenYReproducibilidad(unittest.TestCase):
    def test_orden_elegible_no_verificable_excluido(self):
        entrada = {"programas": [
            programa("EJEMPLO excluido", kyc=factor("documento")),
            {"nombre": "EJEMPLO sin datos"},
            programa("EJEMPLO flojo",
                     historial_pago=factor("impago_reportado")),
            programa("EJEMPLO bueno"),
        ]}
        salida = cobro.priorizar(entrada)
        self.assertEqual([p["nombre"] for p in salida["programas"]],
                         ["EJEMPLO bueno", "EJEMPLO flojo",
                          "EJEMPLO sin datos", "EJEMPLO excluido"])
        self.assertEqual([p["posicion"] for p in salida["programas"]],
                         [1, 2, 3, 4])

    def test_desconocido_no_supera_a_lo_demostrado(self):
        # Intervalo [61, 96] ordena por su minimo (61), no por el maximo
        # supuesto: un 70 demostrado va delante.
        parcial = programa("EJEMPLO parcial")
        del parcial["historial_pago"]
        demostrado = programa(
            "EJEMPLO demostrado",
            historial_pago=factor("sin_pagos_conocidos"),   # 10.5
            tiempo_respuesta_dias=factor(20),               # 8
            tabla_real=factor("publicada_sin_verificar"))   # 10 -> 53.5
        salida = cobro.priorizar({"programas": [demostrado, parcial]})
        self.assertEqual(salida["programas"][0]["nombre"], "EJEMPLO parcial")
        self.assertEqual(salida["programas"][0]["intervalo"], [61.0, 96.0])
        self.assertEqual(salida["programas"][1]["puntuacion"], 53.5)

    def test_misma_entrada_misma_salida(self):
        entrada = {"programas": [programa("EJEMPLO b"), programa("EJEMPLO a")]}
        uno = json.dumps(cobro.priorizar(entrada), sort_keys=True)
        dos = json.dumps(cobro.priorizar(entrada), sort_keys=True)
        self.assertEqual(uno, dos)
        # Empate total: desempata el nombre, no el orden de entrada.
        nombres = [p["nombre"]
                   for p in cobro.priorizar(entrada)["programas"]]
        self.assertEqual(nombres, ["EJEMPLO a", "EJEMPLO b"])

    def test_politica_declarada_en_salida(self):
        politica = cobro.priorizar({"programas": []})["politica"]
        self.assertEqual(sum(politica["pesos"].values()), 100)
        self.assertEqual(politica["filtros_duros"]["coste_envio_maximo"], 0)


class TestEntradaInvalida(unittest.TestCase):
    def test_valor_fuera_de_catalogo(self):
        with self.assertRaises(cobro.EntradaInvalida):
            unico(programa(historial_pago=factor("pagado_seguramente")))

    def test_numeros_negativos_y_tipos(self):
        for campo, valor in (("coste_envio", -1),
                             ("tiempo_respuesta_dias", "rapido"),
                             ("metodo_pago", "cripto"),
                             ("metodo_pago", [])):
            with self.assertRaises(cobro.EntradaInvalida, msg=campo):
                unico(programa(**{campo: factor(valor)}))

    def test_sin_nombre_duplicado_y_campo_sobrante(self):
        with self.assertRaises(cobro.EntradaInvalida):
            cobro.priorizar({"programas": [{"kyc": factor("sin_kyc")}]})
        with self.assertRaises(cobro.EntradaInvalida):
            cobro.priorizar({"programas": [programa(), programa()]})
        with self.assertRaises(cobro.EntradaInvalida):
            unico(programa(pais=factor("EJEMPLO")))


class TestCLI(unittest.TestCase):
    def correr(self, entrada):
        return subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "priorizacion_cobro.py"), "-"],
            input=json.dumps(entrada), capture_output=True, text=True,
            timeout=60)

    def test_cli_stdin_json(self):
        proc = self.correr({"programas": [programa()]})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        salida = json.loads(proc.stdout)
        self.assertEqual(salida["programas"][0]["puntuacion"], 96.0)

    def test_cli_entrada_invalida_codigo_2(self):
        proc = self.correr({"programas": [
            programa(kyc=factor("huella_dactilar"))]})
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error", proc.stderr)


if __name__ == "__main__":
    unittest.main()

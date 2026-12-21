"""fix4-f09 sobra/falta: guarda de constantes/imports (726),
recorte de repo_map y ratchet de la zona propia (723 en miniatura:
techo por fichero propio, no global, para no pisar a otros clusters;
el presupuesto de retirada de la ronda es decision de integracion).
"""
import collections
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import repo_map  # noqa: E402
import test_codigo_muerto as guarda  # noqa: E402

RAIZ = os.path.join(os.path.dirname(__file__), "..")
VACIO = collections.Counter()


def cadaveres(fuente, fichero="plantado.py", en_tests=VACIO,
              en_ajenos=VACIO):
    return guarda.muertos(fichero, fuente, en_tests, en_ajenos)


class GuardaPlantadaTest(unittest.TestCase):
    def test_constante_muerta_detectada(self):
        self.assertEqual(
            cadaveres("MUERTA_XYZ = 1\n"),
            ["plantado.py:1 constante MUERTA_XYZ"])

    def test_constante_reasignada_muerta_detectada(self):
        # Reasignar no es usar: dos definiciones, cero usos.
        hallados = cadaveres("MUERTA_XYZ = 1\nMUERTA_XYZ = 2\n")
        self.assertEqual(len(hallados), 2)

    def test_constante_usada_no_es_cadaver(self):
        self.assertEqual(cadaveres("VIVA_XYZ = 1\nprint(VIVA_XYZ)\n"), [])
        # Uso solo en otro fichero (tests/otro script) tambien vive.
        self.assertEqual(
            cadaveres("VIVA_XYZ = 1\n",
                      en_ajenos=collections.Counter({"VIVA_XYZ": 1})),
            [])

    def test_import_muerto_detectado(self):
        self.assertEqual(
            cadaveres("import json\n"),
            ["plantado.py:1 import json"])
        self.assertEqual(
            cadaveres("from os import path as ruta_xyz\n"),
            ["plantado.py:1 import ruta_xyz"])

    def test_import_usado_no_es_cadaver(self):
        self.assertEqual(cadaveres("import json\nprint(json)\n"), [])
        # Citado en literal (anotacion en string / __all__) cuenta.
        self.assertEqual(
            cadaveres("import json\n__all__ = ['json']\n"), [])
        self.assertEqual(
            cadaveres("from __future__ import annotations\n"), [])

    def test_definicion_muerta_sigue_detectada(self):
        self.assertEqual(
            cadaveres("def nadie_xyz():\n    pass\n"),
            ["plantado.py:1 definicion nadie_xyz"])

    def test_reexport_declarado_no_es_cadaver(self):
        # La excepcion del shim pr_review vale solo en su fichero.
        fuente = "from _escaner import scan_secrets\n"
        self.assertEqual(cadaveres(fuente, fichero="pr_review.py"), [])
        self.assertEqual(len(cadaveres(fuente)), 1)


class RepoMapRecorteTest(unittest.TestCase):
    def test_alias_de_extension_comparten_patrones(self):
        for alias, base in ((".tsx", ".ts"), (".jsx", ".js"),
                            (".mjs", ".js"), (".h", ".c"),
                            (".hpp", ".cpp"), (".cc", ".cpp")):
            self.assertIs(repo_map.PATTERNS[alias],
                          repo_map.PATTERNS[base])
            self.assertIn(alias, repo_map.COMPILED)
        self.assertFalse(hasattr(repo_map, "_alias"))

    def test_anota_truncado_fusiona_y_tolera_none(self):
        stats = {"truncation_reasons": ["deadline"]}
        repo_map._anota_truncado(stats, {"max_edges"})
        self.assertTrue(stats["truncated"])
        self.assertEqual(stats["truncation_reasons"],
                         ["deadline", "max_edges"])
        repo_map._anota_truncado(None, {"max_edges"})
        stats2 = {}
        repo_map._anota_truncado(stats2, set())
        self.assertEqual(stats2, {})

    def test_render_colas_omitidos_y_parcial(self):
        files = {f"f{i}.py": ([(f"Sym{i}", 1)], set())
                 for i in range(30)}
        out = repo_map.render("/tmp/repo", files, {}, 400,
                              truncated=True)
        self.assertLessEqual(len(out), 400)
        self.assertIn("parcial", out)

    def test_php_admite_ambas_familias_de_comentario(self):
        limpio = repo_map.strip_comments(
            "# fuera\n// fuera\nclass Queda {}\n", ".php")
        self.assertIn("Queda", limpio)
        self.assertNotIn("fuera", limpio)


class RatchetZonaTest(unittest.TestCase):
    """723 en la zona propia: estos ficheros no crecen sin retirar.
    Techos = lineas tras fix4-f09 (repo_map 545->540 en 3c8643d)."""

    def test_techos_de_zona(self):
        for rel, techo in (("scripts/repo_map.py", 540),
                           ("tests/test_codigo_muerto.py", 132)):
            with open(os.path.join(RAIZ, rel), encoding="utf-8") as fh:
                lineas = sum(1 for _ in fh)
            self.assertLessEqual(
                lineas, techo,
                f"{rel}: {lineas} > {techo}; retirar antes de crecer")


if __name__ == "__main__":
    unittest.main()

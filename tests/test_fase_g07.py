"""Fase g07: memoria de patrones de seguridad confirmados.

Plantillas con formato y procedencia citada (solo confirmados reales
de pizarras/informes; genericas marcadas sin confirmar), indice en la
lectura obligatoria de seguridad contado en el presupuesto de
arranque, y perfiles que lo referencian. Incluye clon limpio: la
biblioteca (manifiesto+perfiles+skills+patrones) funciona copiada a
una raiz nueva, sin depender del workspace original.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATRONES = ROOT / "patrones-seguridad"
sys.path.insert(0, str(ROOT / "scripts"))
import enjambre  # noqa: E402

SECCIONES = ["## Patrón", "## Señales de búsqueda", "## Dónde mirar",
             "## PoC tipo", "## Falsos positivos", "## Procedencia"]
ESTADOS = {"confirmado-poc", "confirmado", "confirmado-codigo",
           "generica-sin-confirmar"}
CORTO = {"confirmado-poc": "poc", "confirmado": "conf",
         "confirmado-codigo": "codigo",
         "generica-sin-confirmar": "gen-sin-confirmar"}


def plantillas():
    return sorted(p for p in PATRONES.rglob("*.md")
                  if p.name not in ("INDICE.md", "README.md"))


def plan_seguridad(perfil="auditor-codigo-c"):
    return {
        "objective": "auditar el frente de seguridad real",
        "mode": "seguridad", "level": "profundo",
        "agents": [{"name": "coord",
                    "perfil": "coordinador-deduplicador"},
                   {"name": "aud", "perfil": perfil},
                   {"name": "ver",
                    "perfil": "verificador-independiente"}],
        "tasks": [
            {"id": "alc", "agent": "aud", "kind": "scope",
             "title": "alcance autorizado del frente",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "t1", "agent": "aud", "kind": "read",
             "files": ["src/x.py"], "title": "auditar el modulo x",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "rev", "agent": "ver", "kind": "review",
             "reviews": "t1", "depends": ["t1"],
             "title": "verificar el hallazgo x",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "coordina", "agent": "coord", "kind": "integration",
             "title": "coordinar el frente completo",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"}]}


class PlantillasTest(unittest.TestCase):
    def test_formato_estado_y_procedencia(self):
        ps = plantillas()
        self.assertGreaterEqual(len(ps), 16)
        for p in ps:
            texto = p.read_text(encoding="utf-8")
            with self.subTest(p.name):
                self.assertTrue(texto.startswith("# "))
                m = re.search(r"^Estado: (\S+)$", texto, re.M)
                self.assertIsNotNone(m)
                estado = m.group(1)
                self.assertIn(estado, ESTADOS)
                posiciones = [texto.index(s) for s in SECCIONES]
                self.assertEqual(posiciones, sorted(posiciones))
                for s in SECCIONES:
                    cuerpo = texto.split(s, 1)[1].split("\n## ", 1)[0]
                    self.assertGreater(len(cuerpo.strip()), 40, s)
                procedencia = texto.split("## Procedencia", 1)[1]
                if estado == "generica-sin-confirmar":
                    # Marcada y apartada: nunca como confirmada.
                    self.assertEqual(p.parent.name, "genericas")
                    self.assertIn("SIN CONFIRMAR", texto)
                    self.assertIn("Sin procedencia", procedencia)
                else:
                    self.assertEqual(p.parent, PATRONES)
                    # Cita real: informe/pizarra con seq o numero.
                    self.assertRegex(
                        procedencia,
                        r"(informe|findings-verificados|seq \d+)")
                    self.assertRegex(procedencia, r"(#\d+|seq \d+)")

    def test_siembra_solo_confirmados_citados(self):
        # Las 4 con PoC independiente de buscar-fallos-linux constan
        # con su seq de PoC; sudo/systemd como confirmado-codigo
        # (sin PoC ejecutada, no se maquilla).
        por_id = {p.name[:3]: p.read_text(encoding="utf-8")
                  for p in plantillas()}
        for pid, seq in (("p01", "seq 166"), ("p02", "seq 170"),
                         ("p03", "seq 168"), ("p04", "seq 164")):
            self.assertIn("Estado: confirmado-poc", por_id[pid])
            self.assertIn(seq, por_id[pid])
        for pid in ("p13", "p14"):
            self.assertIn("Estado: confirmado-codigo", por_id[pid])
            self.assertIn("sin PoC ejecutada", por_id[pid])
        # Ejemplos pedidos: inicializacion y oraculo constan
        # confirmados; rol que drena y fee-on-transfer, genericas.
        self.assertIn("#20", por_id["p08"])
        self.assertIn("#14", por_id["p05"])
        self.assertIn("Estado: generica-sin-confirmar", por_id["g01"])
        self.assertIn("Estado: generica-sin-confirmar", por_id["g02"])

    def test_indice_exacto_estado_y_bytes(self):
        indice = (PATRONES / "INDICE.md").read_text(encoding="utf-8")
        lineas = [l for l in indice.splitlines()
                  if l.startswith("- ")]
        self.assertEqual(len(lineas), len(plantillas()))
        for p in plantillas():
            rel = str(p.relative_to(PATRONES))[:-3]
            estado = re.search(r"^Estado: (\S+)$",
                               p.read_text(encoding="utf-8"),
                               re.M).group(1)
            patron = (r"^- " + re.escape(rel) + r" \["
                      + CORTO[estado] + r"\] .+ \("
                      + str(p.stat().st_size) + r" B\)$")
            self.assertRegex(indice, "(?m)" + patron)
        # El indice entra en cada arranque de seguridad: acotado.
        self.assertLessEqual((PATRONES / "INDICE.md").stat().st_size,
                             2048)


class LanzadorPerfilesTest(unittest.TestCase):
    def test_indice_en_lectura_solo_seguridad_y_en_brief(self):
        indice = str(PATRONES / "INDICE.md")
        self.assertIn(indice, enjambre._rutas_lectura("seguridad"))
        self.assertNotIn(indice, enjambre._rutas_lectura("arreglar"))
        self.assertEqual(
            enjambre._bytes_lectura("seguridad")
            - enjambre._bytes_lectura("arreglar"),
            # modo-seguridad vs modo-arreglar + indice
            (ROOT / "detail/modo-seguridad.md").stat().st_size
            - (ROOT / "detail/modo-arreglar.md").stat().st_size
            + (PATRONES / "INDICE.md").stat().st_size)
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(plan_seguridad(),
                                os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            brief = pathlib.Path(
                m["briefs"]["aud"]).read_text(encoding="utf-8")
            self.assertIn("patrones-seguridad/INDICE.md", brief)
            self.assertEqual(m["avisos_presupuesto"], [])

    def test_todos_los_perfiles_referencian_y_caben(self):
        manifiesto = json.loads(
            (ROOT / "manifiesto.json").read_text(encoding="utf-8"))
        for nombre, datos in manifiesto["perfiles"].items():
            texto = (ROOT / datos["archivo"]).read_text(
                encoding="utf-8")
            self.assertIn("patrones-seguridad/INDICE.md", texto,
                          nombre)
            p = plan_seguridad(perfil=nombre)
            errs, infos = enjambre._validate(p)
            self.assertEqual(errs, [], nombre)
            estimado = enjambre._estimado_arranque(
                p, p["agents"][1], infos["aud"], "coord")
            self.assertLessEqual(
                estimado, enjambre.PRESUPUESTO_DEFECTO_BYTES,
                f"{nombre}: arranque {estimado} sobre el defecto "
                f"{enjambre.PRESUPUESTO_DEFECTO_BYTES} con el indice "
                "de patrones contado")

    def test_clon_limpio_perfiles_y_patrones(self):
        # Copia limpia de la biblioteca a otra raiz: el lanzador de
        # la copia resuelve perfiles e indice dentro de la copia.
        with tempfile.TemporaryDirectory() as d:
            clon = pathlib.Path(d) / "clon"
            for parte in ("manifiesto.json", "SKILL.md"):
                (clon / parte).parent.mkdir(parents=True,
                                            exist_ok=True)
                shutil.copy2(ROOT / parte, clon / parte)
            for parte in ("perfiles", "skills", "detail",
                          "patrones-seguridad", "scripts"):
                shutil.copytree(
                    ROOT / parte, clon / parte,
                    ignore=shutil.ignore_patterns("__pycache__"))
            spec = importlib.util.spec_from_file_location(
                "enjambre_clon", clon / "scripts/enjambre.py")
            clon_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(clon_mod)
            self.assertEqual(
                os.path.realpath(clon_mod.PERFILES_DEFECTO),
                os.path.realpath(clon))
            rutas = clon_mod._rutas_lectura("seguridad")
            self.assertIn(str(clon / "patrones-seguridad/INDICE.md"),
                          rutas)
            for r in rutas:
                self.assertTrue(os.path.isfile(r), r)
            p = plan_seguridad()
            self.assertEqual(clon_mod.validate(p), [])
            m = clon_mod.launch(p, str(clon / "b.db"),
                                str(clon / "briefs"))
            brief = pathlib.Path(
                m["briefs"]["aud"]).read_text(encoding="utf-8")
            self.assertIn(str(clon / "patrones-seguridad/INDICE.md"),
                          brief)
            self.assertEqual(m["avisos_presupuesto"], [])


if __name__ == "__main__":
    unittest.main()

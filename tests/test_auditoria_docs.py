#!/usr/bin/env python3
"""Smoke de documentacion (auditoria 2026-12-20, seq 93-97/113):

- Los bloques bash del README que usan scripts/ se ejecutan tal cual,
  en orden, en una copia temporal del repo: uso rapido hasta
  `close --outcome success`, auditoria con agentes registrados y seq
  real, lanzador validate/launch/verify, investigar y campana. Si un
  comando del README se rompe, este test (y CI) se pone rojo.
- El README menciona el lanzador y los perfiles (enjambre.py,
  perfiles_dir): la doc no puede quedarse atras del HEAD.
- pyproject.toml no puede volver a declarar un paquete vacio
  instalable en silencio (py-modules = []): o no hay pyproject
  (pip install . falla claro) o declara modulos reales.

Solo biblioteca estandar.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
README = os.path.join(ROOT, "README.md")
TIMEOUT = 180


def bloques_bash(texto):
    return re.findall(r"```bash\n(.*?)```", texto, re.DOTALL)


class ReadmeSmokeTest(unittest.TestCase):
    def test_bloques_readme_ejecutables_tal_cual(self):
        with open(README, encoding="utf-8") as fh:
            texto = fh.read()
        # El bloque de clone/unittest no se ejecuta (url de ejemplo y la
        # suite ya corre en CI); todo bloque que toca scripts/ si.
        todos = bloques_bash(texto)
        bloques = [b for b in todos if "scripts/" in b]
        # Ningun bloque puede escaparse del smoke por no mencionar
        # scripts/: el unico exento es el de clone (url de ejemplo).
        exentos = [b for b in todos if "scripts/" not in b]
        self.assertEqual(len(exentos), 1, exentos)
        self.assertIn("git clone", exentos[0])
        self.assertGreaterEqual(
            len(bloques), 4,
            "se esperaban uso rapido, auditoria, lanzador e "
            "investigar/campana como bloques ejecutables")
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(os.path.join(ROOT, "scripts"),
                            os.path.join(tmp, "scripts"),
                            ignore=shutil.ignore_patterns("__pycache__"))
            guion = "set -euo pipefail\n" + "\n".join(bloques)
            r = subprocess.run(["bash", "-c", guion], cwd=tmp,
                               capture_output=True, text=True,
                               timeout=TIMEOUT)
            self.assertEqual(
                r.returncode, 0,
                "bloques README fallaron:\n" + r.stdout[-3000:]
                + r.stderr[-3000:])
            # El uso rapido cerro en success de verdad, no de boquilla.
            self.assertIn('"outcome": "success"', r.stdout)
            self.assertIn('"informe_final": true', r.stdout)
            # La auditoria confirmo el hallazgo publicado.
            self.assertIn("Hallazgos confirmados", r.stdout)
            # El lanzador monto pizarra y briefs; verify avisa sin cierre.
            self.assertTrue(os.path.exists(
                os.path.join(tmp, "work", "lanzador", "briefs", "impl.md")))
            self.assertIn("verify sale 1", r.stdout)

    def test_readme_menciona_lanzador_y_perfiles(self):
        with open(README, encoding="utf-8") as fh:
            texto = fh.read()
        for marca in ("scripts/enjambre.py", "perfiles_dir",
                      "manifiesto.json", "validate", "launch", "verify"):
            self.assertIn(marca, texto)


class PyprojectTest(unittest.TestCase):
    def test_sin_paquete_vacio_instalable_en_silencio(self):
        ruta = os.path.join(ROOT, "pyproject.toml")
        if not os.path.exists(ruta):
            # Sin pyproject ni setup.py, `pip install .` falla con un
            # error claro ("Directory '.' is not installable") en vez
            # de instalar un paquete vacio. Es el estado actual.
            self.assertFalse(os.path.exists(os.path.join(ROOT, "setup.py")))
            return
        with open(ruta, encoding="utf-8") as fh:
            texto = fh.read()
        self.assertNotRegex(
            texto, r"py-modules\s*=\s*\[\s*\]",
            "pyproject declara un paquete vacio: pip install . "
            "instalaria solo dist-info, en silencio")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Smoke de documentacion (auditoria 2026-12-20, seq 93-97/113):

- Los bloques bash del README que usan scripts/ se ejecutan tal cual,
  en orden, en una copia temporal del repo: uso rapido hasta
  `close --outcome success`, auditoria con agentes registrados y seq
  real, lanzador validate/launch/verify, investigar y campana. Si un
  comando del README se rompe, este test (y CI) se pone rojo.
- El README menciona el lanzador y los perfiles (enjambre.py,
  perfiles_dir): la doc no puede quedarse atras del HEAD. El bloque
  con perfil se ejecuta de verdad: la copia temporal lleva tambien
  manifiesto.json/perfiles/skills/SKILL.md/detail, sin lo que un plan
  con perfil valido fallaba en el harness aunque funcionara en el repo.
- SKILL.md es nucleo corto con carga progresiva: presupuesto de bytes
  del nucleo y cada modo en su detail/modo-<modo>.md referenciado.
- CI: checkout sin credenciales persistidas, push solo a main,
  cancelacion solo en PR, smoke no duplicado, dependabot agrupado.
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
            len(bloques), 5,
            "se esperaban uso rapido, auditoria, lanzador, perfil e "
            "investigar/campana como bloques ejecutables")
        self.assertTrue(
            any('"perfil":' in b for b in bloques),
            "ningun bloque ejecutable usa perfil")
        with tempfile.TemporaryDirectory() as tmp:
            for nombre in ("scripts", "perfiles", "skills", "detail"):
                shutil.copytree(
                    os.path.join(ROOT, nombre), os.path.join(tmp, nombre),
                    ignore=shutil.ignore_patterns("__pycache__"))
            for nombre in ("manifiesto.json", "SKILL.md"):
                shutil.copy(os.path.join(ROOT, nombre),
                            os.path.join(tmp, nombre))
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
            # El ejemplo con perfil monto briefs con el perfil dentro.
            brief = os.path.join(tmp, "work", "perfil", "briefs",
                                 "verificador.md")
            self.assertTrue(os.path.exists(brief))
            with open(brief, encoding="utf-8") as fh:
                self.assertIn("verificador-independiente", fh.read())

    def test_readme_menciona_lanzador_y_perfiles(self):
        with open(README, encoding="utf-8") as fh:
            texto = fh.read()
        for marca in ("scripts/enjambre.py", "perfiles_dir",
                      "manifiesto.json", "validate", "launch", "verify"):
            self.assertIn(marca, texto)


class SkillCargaProgresivaTest(unittest.TestCase):
    MODOS = ("arreglar", "crear", "auditar", "refactorizar", "optimizar",
             "investigar", "desplegar", "seguridad", "datos", "campana")

    def test_nucleo_corto_y_modos_en_detail(self):
        ruta = os.path.join(ROOT, "SKILL.md")
        with open(ruta, encoding="utf-8") as fh:
            nucleo = fh.read()
        # Presupuesto: el monolito era 58.473 B; el nucleo no puede
        # volver a crecer a eso sin que este test lo ponga rojo.
        self.assertLessEqual(os.path.getsize(ruta), 16000)
        self.assertNotIn("## Modo ", nucleo)
        for modo in self.MODOS:
            detail = os.path.join(ROOT, "detail", "modo-%s.md" % modo)
            self.assertTrue(os.path.exists(detail), detail)
            self.assertIn("detail/modo-%s.md" % modo, nucleo)
            with open(detail, encoding="utf-8") as fh:
                self.assertIn("## Modo ", fh.read())
        for comun in ("brief", "pizarra", "verificacion", "gemini"):
            self.assertTrue(os.path.exists(
                os.path.join(ROOT, "detail", "%s.md" % comun)), comun)
            self.assertIn("detail/%s.md" % comun, nucleo)


class CiDocsTest(unittest.TestCase):
    def _leer(self, *partes):
        with open(os.path.join(ROOT, *partes), encoding="utf-8") as fh:
            return fh.read()

    def test_workflow_sin_duplicar_ni_token_persistido(self):
        wf = self._leer(".github", "workflows", "test.yml")
        # Cada checkout sin credenciales persistidas.
        lineas = [l.strip() for l in wf.splitlines()]
        self.assertEqual(
            sum(1 for l in lineas if l.startswith("- uses: actions/checkout@")),
            lineas.count("persist-credentials: false"))
        # push solo a main (el PR cubre las ramas) y cancelacion
        # solo en pull_request: main nunca se cancela a si mismo.
        self.assertIn("branches: [main]", wf)
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == "
            "'pull_request' }}", wf)
        self.assertIn("head.repo.full_name", wf)
        # Smoke no duplicado: el discover ya incluye el test de docs.
        self.assertNotIn("test_auditoria_docs.py' -v", wf)
        self.assertIn("unittest discover -s tests -v", wf)
        # Acciones fijadas por SHA completo con version exacta.
        for linea in wf.splitlines():
            if "uses: actions/" in linea:
                self.assertRegex(linea, r"@[0-9a-f]{40} # v\d+\.\d+\.\d+")

    def test_dependabot_agrupado_y_gitignore_work(self):
        dep = self._leer(".github", "dependabot.yml")
        self.assertIn("groups:", dep)
        self.assertIn('patterns: ["*"]', dep)
        self.assertIn("work/", self._leer(".gitignore").splitlines())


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

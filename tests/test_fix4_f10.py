#!/usr/bin/env python3
"""Guarda de deriva R4 v12-docs (742, 745, 749-751, 754).

Cada finding era doc que no ensenaba lo que el codigo hace (exec a
medias, efectos de close/launch, force-new sin forma autenticada,
residuales solo en docstring/informe, numeros caducos con techos
casi llenos, onboarding/CI caduco). Si la doc vuelve a perderlo,
esto pone rojo sin correr el smoke lento del README. La forma
documentada de force-new y los efectos de close se ejecutan de
verdad contra una pizarra temporal.
"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
CUATRO = (("SKILL.md",), ("README.md",), ("detail", "pizarra.md"),
          ("skills", "enjambre-seguridad", "SKILL.md"))


def _norm(texto):
    texto = unicodedata.normalize("NFKD", texto)
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", texto.casefold())


def _doc(*partes):
    with open(os.path.join(ROOT, *partes), encoding="utf-8") as fh:
        return _norm(fh.read())


class ExecDocsTest(unittest.TestCase):
    """742: opciones de exec y defecto 83968 donde se buscan."""

    def test_opciones_exec_documentadas_son_las_del_codigo(self):
        with open(os.path.join(ROOT, "scripts", "enjambre.py"),
                  encoding="utf-8") as fh:
            codigo = fh.read()
        bloque = codigo.split("def _cli_exec")[1].split("os.execvpe")[0]
        opciones = set(re.findall(r'add_argument\("(--[a-z-]+)"', bloque))
        self.assertEqual(opciones, {
            "--raiz", "--escribible", "--lectura", "--red",
            "--permitir-red-sin-aislar", "--env", "--heredar-env"})
        # Donde se busca exec: nucleo, README, brief y extracto
        # (pizarra es comandos de la pizarra, no del lanzador).
        for partes in (("SKILL.md",), ("README.md",),
                       ("detail", "brief.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = _doc(*partes)
            for opcion in sorted(opciones):
                self.assertIn(opcion, texto, (partes, opcion))
            self.assertIn("83968", texto, partes)

    def test_escribible_dentro_de_raiz_y_residuales_bwrap(self):
        for partes in (("README.md",), ("detail", "brief.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = _doc(*partes)
            self.assertIn("dentro de `--raiz`", texto, partes)
            self.assertIn("socket dentro de la zona", texto, partes)
            self.assertIn("`.git`", texto, partes)
        skill = _doc("SKILL.md")
        self.assertIn("socket en la zona declarada alcanzable", skill)
        self.assertIn("`.git` legible", skill)


class ForceNewYEfectosTest(unittest.TestCase):
    """749/745: forma autenticada, reactivacion y efectos secundarios."""

    def test_documentado_en_las_cuatro_docs(self):
        for partes in CUATRO:
            texto = _doc(*partes)
            for marca in ("init --force-new --agent <lider>",
                          "--reason", "agents_reactivated",
                          "agent-status", "bak-auto-close",
                          "bak-auto-launch", "runs.jsonl",
                          "agents_reconciled_done"):
                self.assertIn(marca, texto, (partes, marca))
        for partes in (("README.md",), ("detail", "pizarra.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = _doc(*partes)
            for marca in ("reserve", "remember"):
                self.assertIn(marca, texto, (partes, marca))
        self.assertIn("bak-auto-launch", _doc("detail", "brief.md"))

    def test_forma_documentada_se_ejecuta_y_close_deja_efectos(self):
        board = os.path.join(ROOT, "scripts", "board.py")

        def corre(*args, env=None):
            r = subprocess.run(
                [sys.executable, board, "--db", db, *args],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, **(env or {})})
            self.assertEqual(r.returncode, 0, (args, r.stdout, r.stderr))
            return json.loads(r.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "board.db")
            corre("init", "--objective", "Docs f10", "--mode",
                  "arreglar", "--level", "estandar")
            token = corre("agent", "lider", "--role", "lead",
                          "--mint-token")["agent_token"]
            corre("agent", "viejo", "--role", "impl")
            corre("agent-status", "viejo", "done")
            # Sin la firma documentada, force-new sobre activo falla.
            r = subprocess.run(
                [sys.executable, board, "--db", db, "init",
                 "--objective", "Otro", "--mode", "arreglar",
                 "--level", "estandar", "--force-new"],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0)
            salida = corre(
                "init", "--objective", "Otro run", "--mode", "arreglar",
                "--level", "estandar", "--force-new", "--agent",
                "lider", "--reason", "run anterior abandonado",
                env={"ENJAMBRE_AGENT_TOKEN": token})
            self.assertIn("viejo", salida["agents_reactivated"])
            cierre = corre(
                "close", "--outcome", "abandoned", "--agent", "lider",
                "--reason", "prueba de efectos",
                env={"ENJAMBRE_AGENT_TOKEN": token})
            self.assertIn("lider", cierre["agents_reconciled_done"])
            self.assertTrue(
                glob.glob(db + ".bak-auto-close-*"),
                "close no dejo bak-auto-close")
            with open(os.path.join(tmp, "runs.jsonl"),
                      encoding="utf-8") as fh:
                linea = json.loads(fh.read().strip().splitlines()[-1])
            self.assertEqual(linea["outcome"], "abandoned")


class ResidualesTest(unittest.TestCase):
    """750: residuales donde se buscan, no solo en el informe."""

    def test_residuales_en_su_doc(self):
        verif = _doc("detail", "verificacion.md")
        for marca in ("pixeles de imagen sin ocr", "`--out` existente",
                      "sin `--force` falla temprano", "mnemonic sin",
                      "wordlist bip39", "totp", "caducidad",
                      "foto de 2026-12-17/20"):
            self.assertIn(marca, verif, marca)
        gemini = _doc("detail", "gemini.md")
        self.assertIn("pixeles de imagen sin ocr", gemini)
        self.assertIn("sin `--force` falla temprano", gemini)
        for partes in (("detail", "pizarra.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = _doc(*partes)
            for marca in ("board-replaced", "socket muerto se borra",
                          "0600"):
                self.assertIn(marca, texto, (partes, marca))
        readme = _doc("README.md")
        self.assertIn("mnemonic sin wordlist bip39", readme)
        self.assertIn("totp base32 pelado exige digito", readme)


class CaducosYTechosTest(unittest.TestCase):
    """751: sin numeros/frases caducas y con margen bajo el techo."""

    def test_sin_frases_caducas(self):
        docs = list(CUATRO) + [("detail", n) for n in
                               sorted(os.listdir(
                                   os.path.join(ROOT, "detail")))
                               if n.endswith(".md")]
        for partes in docs:
            texto = _doc(*partes)
            self.assertNotIn("58 kb", texto, partes)
            self.assertNotIn("no autenticacion", texto, partes)
            self.assertNotIn("sin autenticacion", texto, partes)

    def test_margen_bajo_techo(self):
        # Antes: SKILL 30 B y pizarra 21 B de margen; cualquier
        # arreglo exigia recortar o subir el techo en silencio.
        self.assertLessEqual(
            os.path.getsize(os.path.join(ROOT, "SKILL.md")), 16000 - 300)
        detalle = os.path.join(ROOT, "detail")
        for nombre in sorted(os.listdir(detalle)):
            if nombre.endswith(".md"):
                self.assertLessEqual(
                    os.path.getsize(os.path.join(detalle, nombre)),
                    10000 - 150, nombre)


class OnboardingCiTest(unittest.TestCase):
    """754: clone real, matriz Python y opciones de ci_local."""

    def test_readme_onboarding_y_ci(self):
        readme = _doc("README.md")
        self.assertIn(
            "git clone https://github.com/alain314159/"
            "equipo-agentes-programacion.git", readme)
        self.assertNotIn("<url-de-este-repo>", readme)
        self.assertIn("3.10–3.13", readme)
        self.assertIn("3.14+ sin probar", readme)
        self.assertNotIn("python 3.10 o superior", readme)
        self.assertIn("~800 tests", readme)
        self.assertIn("~467 s", readme)
        with open(os.path.join(ROOT, "ci_local.py"),
                  encoding="utf-8") as fh:
            ci = fh.read()
        for opcion in ("--lint-only", "--tests-only", "--no-install",
                       "--shard", "--list-shard", "--python-version",
                       "--docs-python"):
            self.assertIn(opcion, ci, opcion)
            self.assertIn(opcion, readme, opcion)
        self.assertIn("ruff==0.17.8", readme)
        self.assertIn("sin hashes", readme)
        self.assertIn("fuera de dependabot", readme)


if __name__ == "__main__":
    unittest.main()

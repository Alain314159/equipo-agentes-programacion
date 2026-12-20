#!/usr/bin/env python3
"""Regresion auditoria Enjambre 2026-12-20, cluster auxiliares.

seq 86-87 repo_map (unico auxiliar que queda; los demas se
retiraron en fix3-e07 por no tener llamador).
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
import repo_map  # noqa: E402


def _tmp(test):
    """mkdtemp con limpieza: sin esto cada corrida dejaba dirs."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, ignore_errors=True)
    return d


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class RepoMapSeguridadTest(unittest.TestCase):
    def setUp(self):
        self.dir = _tmp(self)
        self.outside = _tmp(self)
        write(os.path.join(self.dir, "core.py"), "class Motor:\n    pass\n")
        write(os.path.join(self.outside, "secret.py"),
              "def secreto_fuera():\n    pass\n")

    def test_symlink_que_escapa_no_se_lee(self):  # seq 86
        try:
            os.symlink(os.path.join(self.outside, "secret.py"),
                       os.path.join(self.dir, "link.py"))
            os.symlink(self.outside, os.path.join(self.dir, "dirlink"))
            # Ni siquiera un symlink a un regular dentro de la raiz:
            # solo archivos regulares.
            os.symlink(os.path.join(self.dir, "core.py"),
                       os.path.join(self.dir, "alias.py"))
        except OSError:
            self.skipTest("sin symlinks")
        files = repo_map.collect(self.dir)
        self.assertEqual(sorted(files), ["core.py"])

    def test_fifo_no_cuelga(self):  # seq 86
        if not hasattr(os, "mkfifo"):
            self.skipTest("sin mkfifo")
        os.mkfifo(os.path.join(self.dir, "a.py"))
        out = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "repo_map.py"), self.dir],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("core.py", out.stdout)
        self.assertNotIn("a.py", out.stdout)

    def test_lectura_acotada(self):  # seq 86/87
        write(os.path.join(self.dir, "grande.py"),
              "def enorme():\n    pass\n" + "# x\n" * 400_000)
        files = repo_map.collect(self.dir)
        self.assertNotIn("grande.py", files)

    def test_strip_lineal_sin_cerrar(self):  # seq 87
        t0 = time.monotonic()
        self.assertEqual(repo_map.strip_comments("/* " * 200_000), "")
        self.assertLess(time.monotonic() - t0, 5)
        # Lineas estables y bloque sin cerrar descartado hasta EOF.
        self.assertEqual(
            repo_map.strip_comments("a /* x\ny */ b // c\nd # e\nf"),
            "a \n b \nd \nf")
        self.assertEqual(repo_map.strip_comments("a /* abierto\nb"), "a \n")

    def test_pagerank_sin_explosion_de_aristas(self):  # seq 87
        files = {f"f{i}.py": ([("Comun", 1)], {"Comun"})
                 for i in range(600)}
        t0 = time.monotonic()
        rank = repo_map.pagerank(files)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(len(rank), 600)
        self.assertAlmostEqual(sum(rank.values()), 1.0, places=6)

    def test_presupuesto_de_trabajo_real(self):  # seq 87
        for i in range(20):
            write(os.path.join(self.dir, f"m{i:02d}.py"),
                  f"def funcion_{i}():\n    pass\n")
        stats = {}
        files = repo_map.collect(self.dir, max_files=5, stats=stats)
        self.assertEqual(len(files), 5)
        self.assertTrue(stats["truncated"])
        stats = {}
        files = repo_map.collect(self.dir, max_total_bytes=10, stats=stats)
        self.assertLessEqual(stats["bytes_read"], 10)
        self.assertTrue(stats["truncated"])
        out = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "repo_map.py"), self.dir,
             "--max-files", "3", "--budget", "4000"],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("mapa parcial", out.stdout)




if __name__ == "__main__":
    unittest.main()

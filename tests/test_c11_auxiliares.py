#!/usr/bin/env python3
"""Regresiones c11: repo_map (r1 z30; los demas auxiliares
se retiraron en fix3-e07 por no tener llamador)."""
import os
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)
import harness  # noqa: E402
import repo_map  # noqa: E402


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class RepoMapC11Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)

    def test_kotlin_regex_acotada(self):
        write(os.path.join(self.dir, "A.kt"),
              "data " * 3900 + "!\n" + "data class Real(val x: Int)\n")
        t0 = time.monotonic()
        files = repo_map.collect(self.dir)
        self.assertLess(time.monotonic() - t0, 2)
        self.assertIn("Real", [n for n, _ in files["A.kt"][0]])

    def test_scandir_acotado(self):
        for i in range(300):
            write(os.path.join(self.dir, f"f{i:03d}.txt"), "x")
        materialized = [0]
        real_scandir = os.scandir

        class Counting:
            def __init__(self, it):
                self.it = it

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.it.close()

            def __iter__(self):
                for e in self.it:
                    materialized[0] += 1
                    yield e

        stats = {}
        with mock.patch.object(os, "scandir",
                               lambda p: Counting(real_scandir(p))):
            repo_map.collect(self.dir, max_entries=10, stats=stats)
        self.assertLessEqual(materialized[0], 11)
        self.assertTrue(stats["truncated"])
        self.assertIn("max_entries", stats["truncation_reasons"])

    def test_truncamiento_senalado(self):
        deep = self.dir
        for i in range(70):
            deep = os.path.join(deep, f"d{i}")
        write(os.path.join(deep, "deep.py"), "def deep():\n    pass\n")
        write(os.path.join(self.dir, "grande.py"),
              "def g():\n    pass\n" + "# x\n" * 400_000)
        write(os.path.join(self.dir, "muchos.py"),
              "".join(f"def f{i}():\n    pass\n" for i in range(1500)))
        stats = {}
        repo_map.collect(self.dir, stats=stats)
        self.assertTrue(stats["truncated"])
        for reason in ("max_depth", "file_too_large",
                       "max_symbols_per_file"):
            self.assertIn(reason, stats["truncation_reasons"])
        out = repo_map.render(self.dir, {}, {}, 120, truncated=True)
        self.assertIn("parcial", out)
        self.assertLessEqual(len(out), 120)

    def test_strip_comments_por_lenguaje(self):
        write(os.path.join(self.dir, "a.py"),
              'PATRON = "/*"\ndef visible():\n    pass\n'
              "class Oculta:\n    pass\n")
        write(os.path.join(self.dir, "b.py"),
              "x = 10 // 3\ndef tras_division():\n    pass\n")
        files = repo_map.collect(self.dir)
        self.assertEqual([n for n, _ in files["a.py"][0]],
                         ["visible", "Oculta"])
        self.assertIn("tras_division", [n for n, _ in files["b.py"][0]])
        self.assertIn("#include", repo_map.strip_comments(
            "#include <x>\nint f() { return 1; } // c\n", ".c"))

    def test_inyeccion_markdown_ansi(self):
        evil = "evil\n- `falso.py` — X:1 \x1b[31mROJO.py"
        files = {evil: ([("f", 1)], set())}
        out = repo_map.render("/tmp/raiz\x1b[31m", files, {}, 4000)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\n- `falso.py`", out)
        self.assertEqual(out.count("\n- `"), 1)

    def test_bom_y_unicode(self):
        with open(os.path.join(self.dir, "bom.py"), "wb") as fh:
            fh.write(b"\xef\xbb\xbfdef primera():\n    pass\n"
                     b"def \xc3\xb1andu():\n    pass\n"
                     b"class Io:\n    pass\n")
        write(os.path.join(self.dir, "usa.py"), "x = Io()\ny = ñandu()\n")
        files = repo_map.collect(self.dir)
        names = [n for n, _ in files["bom.py"][0]]
        self.assertIn("primera", names)
        self.assertIn("ñandu", names)
        self.assertIn("Io", files["usa.py"][1])




if __name__ == "__main__":
    unittest.main()

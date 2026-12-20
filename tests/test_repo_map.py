#!/usr/bin/env python3
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "scripts", "repo_map.py")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import repo_map  # noqa: E402


class RepoMapTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.write("core.py", "class Motor:\n    pass\n\ndef arrancar():\n    pass\n")
        self.write("a.py", "from core import Motor\nm = Motor()\n")
        self.write("b.py", "from core import Motor, arrancar\narrancar()\n")
        self.write("suelto.py", "def nadie_me_usa():\n    pass\n")
        os.makedirs(os.path.join(self.dir, "node_modules"))
        self.write("node_modules/x.js", "class Ignorada {}\n")

    def write(self, rel, text):
        with open(os.path.join(self.dir, rel), "w") as fh:
            fh.write(text)

    def test_simbolos_y_ranking(self):
        files = repo_map.collect(self.dir)
        self.assertIn("core.py", files)
        self.assertNotIn(os.path.join("node_modules", "x.js"), files)
        names = [n for n, _ in files["core.py"][0]]
        self.assertEqual(names, ["Motor", "arrancar"])
        rank = repo_map.pagerank(files)
        self.assertGreater(rank["core.py"], rank["suelto.py"])

    def test_presupuesto_y_cli(self):
        out = subprocess.run([sys.executable, SCRIPT, self.dir, "--budget", "300"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertLessEqual(len(out.stdout), 300)
        self.assertIn("core.py", out.stdout)
        self.assertIn("Motor:1", out.stdout)


if __name__ == "__main__":
    unittest.main()

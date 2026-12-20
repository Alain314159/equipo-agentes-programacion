#!/usr/bin/env python3
"""check_branches con un repo git temporal, sin red.

main: f.txt="uno". feat-a: f.txt="A" (limpia contra base, choca con
feat-c). feat-c: f.txt="C". feat-b: anade b.txt (limpia con todas).
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "scripts", "check_branches.py")
OID = re.compile(r"^[0-9a-f]{40}$")


class CheckBranchesTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@t")
        self.git("config", "user.name", "T")
        self.commit("base", {"f.txt": "uno\n"})
        self.branch("feat-a", {"f.txt": "A\n"})
        self.branch("feat-c", {"f.txt": "C\n"})
        self.branch("feat-b", {"b.txt": "b\n"})
        self.git("checkout", "-q", "main")

    def git(self, *argv):
        r = subprocess.run(["git", "-C", self.repo, *argv],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.strip()

    def commit(self, msg, files):
        for name, text in files.items():
            with open(os.path.join(self.repo, name), "w") as fh:
                fh.write(text)
        self.git("add", ".")
        self.git("commit", "-qm", msg)

    def branch(self, name, files):
        self.git("checkout", "-q", "-b", name, "main")
        self.commit(name, files)
        self.git("checkout", "-q", "main")

    def run_check(self, *argv, repo=None, base="main"):
        r = subprocess.run(
            [sys.executable, SCRIPT, "--repo", repo or self.repo,
             "--base", base, *argv],
            capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        return r.returncode, json.loads(r.stdout)  # siempre JSON

    def test_limpio_pares_y_base_con_gate_y_oids(self):
        code, out = self.run_check("feat-a", "feat-b")
        self.assertEqual(code, 0, out)
        self.assertTrue(out["all_clean"])
        gate = out["gate"]
        self.assertTrue(gate["all_clean"])
        self.assertTrue(gate["ok"])
        self.assertEqual(gate["checked"], 3)  # 2 contra base + 1 par
        self.assertEqual(gate["conflicts"], 0)
        self.assertEqual(gate["errors"], 0)
        self.assertEqual(set(gate["tree_oids"]),
                         {"main..feat-a", "main..feat-b", "feat-a..feat-b"})
        for oid in gate["tree_oids"].values():
            self.assertRegex(oid, OID)
        kinds = {(c["a"], c["b"]): c["kind"] for c in out["checks"]}
        self.assertEqual(kinds[("main", "feat-a")], "base")
        self.assertEqual(kinds[("feat-a", "feat-b")], "pair")
        for check in out["checks"]:
            self.assertTrue(check["clean"])
            self.assertEqual(check["conflicted_files"], [])
            self.assertEqual(check["tree_oid"],
                             gate["tree_oids"][f"{check['a']}..{check['b']}"])
            self.assertRegex(check["a_oid"], OID)
            self.assertRegex(check["b_oid"], OID)
        # El OID del par es el arbol fusionado de verdad: trae ambos
        # cambios (f.txt de feat-a y b.txt de feat-b).
        tree = gate["tree_oids"]["feat-a..feat-b"]
        names = self.git("ls-tree", "--name-only", tree).splitlines()
        self.assertEqual(sorted(names), ["b.txt", "f.txt"])
        self.assertEqual(self.git("show", f"{tree}:f.txt"), "A")

    def test_conflicto_en_par_pero_limpio_contra_base(self):
        code, out = self.run_check("feat-a", "feat-c")
        self.assertEqual(code, 1, out)
        self.assertFalse(out["all_clean"])
        self.assertFalse(out["gate"]["ok"])
        self.assertEqual(out["gate"]["conflicts"], 1)
        por_par = {(c["a"], c["b"]): c for c in out["checks"]}
        self.assertTrue(por_par[("main", "feat-a")]["clean"])
        self.assertTrue(por_par[("main", "feat-c")]["clean"])
        choque = por_par[("feat-a", "feat-c")]
        self.assertFalse(choque["clean"])
        self.assertEqual(choque["conflicted_files"], ["f.txt"])
        # Tambien en conflicto hay OID de arbol (con marcadores dentro).
        self.assertRegex(choque["tree_oid"], OID)
        self.assertEqual(out["gate"]["tree_oids"]["feat-a..feat-c"],
                         choque["tree_oid"])
        contenido = self.git("show", f"{choque['tree_oid']}:f.txt")
        self.assertIn("<<<<<<<", contenido)

    def test_ref_inexistente_no_es_limpia_ni_conflicto(self):
        code, out = self.run_check("feat-a", "no-existe")
        self.assertEqual(code, 2, out)
        self.assertEqual(out["missing_refs"], ["no-existe"])
        self.assertFalse(out["all_clean"])
        self.assertFalse(out["gate"]["ok"])
        self.assertEqual(out["gate"]["conflicts"], 0)
        self.assertGreaterEqual(out["gate"]["errors"], 1)
        # Lo comprobable se comprueba: main..feat-a consta limpio.
        self.assertEqual([(c["a"], c["b"], c["clean"])
                          for c in out["checks"]],
                         [("main", "feat-a", True)])
        self.assertIsNone(out["ref_oids"]["no-existe"])

    def test_base_inexistente(self):
        code, out = self.run_check("feat-a", "feat-b", base="tronco")
        self.assertEqual(code, 2, out)
        self.assertIn("tronco", out["missing_refs"])
        self.assertFalse(out["gate"]["ok"])
        # El par entre ramas si se comprueba.
        self.assertEqual([(c["a"], c["b"]) for c in out["checks"]],
                         [("feat-a", "feat-b")])

    def test_repo_inexistente_o_no_git(self):
        for repo in (os.path.join(self.repo, "nada"), tempfile.mkdtemp()):
            code, out = self.run_check("feat-a", repo=repo)
            self.assertEqual(code, 2, out)
            self.assertIn("error", out)
            self.assertFalse(out["all_clean"])
            self.assertFalse(out["gate"]["ok"])
            self.assertEqual(out["gate"]["tree_oids"], {})

    def test_una_rama_sin_pares_y_duplicadas(self):
        code, out = self.run_check("feat-b", "feat-b")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["branches"], ["feat-b"])
        self.assertEqual(len(out["checks"]), 1)
        self.assertEqual(out["checks"][0]["kind"], "base")

    def test_no_pairs_y_no_base(self):
        code, out = self.run_check("--no-pairs", "feat-a", "feat-c")
        self.assertEqual(code, 0, out)  # contra base ambas limpian
        self.assertEqual(out["gate"]["checked"], 2)
        code, out = self.run_check("--no-base", "feat-a", "feat-c")
        self.assertEqual(code, 1, out)
        self.assertEqual(out["gate"]["checked"], 1)
        code, out = self.run_check("--no-base", "--no-pairs", "feat-a")
        self.assertEqual(code, 2, out)
        self.assertFalse(out["gate"]["ok"])

    def test_ref_por_sha_y_flag_json(self):
        sha = self.git("rev-parse", "feat-b")
        code, out = self.run_check("--json", sha)
        self.assertEqual(code, 0, out)
        self.assertTrue(out["gate"]["ok"])
        self.assertEqual(out["checks"][0]["b"], sha)
        self.assertEqual(out["checks"][0]["b_oid"], sha)


if __name__ == "__main__":
    unittest.main()

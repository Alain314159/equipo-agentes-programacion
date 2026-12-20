#!/usr/bin/env python3
"""Regresiones c11: repo_map, memory_search, check_branches (r1 z30-z32)."""
import os
import pathlib
import sqlite3
import stat
import subprocess
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)
import harness  # noqa: E402
import check_branches  # noqa: E402
import memory_search  # noqa: E402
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


class MemoryC11Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.corpus = os.path.join(self.dir, "corpus")
        write(os.path.join(self.corpus, "x.md"),
              "# T\n\nprimera\nla búsqueda avanzada\ntercera secretoxyz\n")
        self.cache = os.path.join(self.dir, "sub", "cache.db")

    def run_cli(self, query="busqueda", corpus=None, cache=None):
        return subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "memory_search.py"),
             query, corpus or self.corpus,
             "--cache", cache or self.cache, "--json"],
            capture_output=True, text=True, timeout=30)

    def test_cache_corrupta_se_reconstruye_y_permisos(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "wb") as fh:
            fh.write(b"basura no sqlite")
        out = self.run_cli()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('"line": 4', out.stdout)  # línea sin diacríticos
        self.assertEqual(stat.S_IMODE(os.stat(self.cache).st_mode), 0o600)
        # directorio creado por nosotros: 0700 (sub ya existía aquí,
        # se comprueba en uno nuevo)
        cache2 = os.path.join(self.dir, "nuevo", "c.db")
        self.assertEqual(self.run_cli(cache=cache2).returncode, 0)
        self.assertEqual(
            # & 0o777: un TMPDIR setgid hereda el bit sgid (0o2700)
            stat.S_IMODE(os.stat(os.path.dirname(cache2)).st_mode)
            & 0o777, 0o700)
        # esquema ajeno válido tampoco tumba
        db = sqlite3.connect(cache2)
        db.executescript("DROP TABLE chunks; DROP TABLE files;"
                         "CREATE TABLE files(x); CREATE TABLE chunks(y);")
        db.commit(); db.close()
        out = self.run_cli(cache=cache2)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("búsqueda", out.stdout)
        # --cache directorio / vacío: memoria, sin traceback
        for bad in (self.dir, ""):
            out = subprocess.run(
                [sys.executable, os.path.join(SCRIPTS, "memory_search.py"),
                 "busqueda", self.corpus, "--cache", bad, "--json"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertNotIn("Traceback", out.stderr)

    def test_corpus_vacio_poda(self):
        self.assertEqual(self.run_cli("secretoxyz").returncode, 0)
        os.remove(os.path.join(self.corpus, "x.md"))
        out = self.run_cli("secretoxyz")
        self.assertEqual(out.returncode, 2)
        db = sqlite3.connect(self.cache)
        rows = db.execute("SELECT content FROM chunks").fetchall()
        db.close()
        self.assertEqual(rows, [])

    def test_wal_y_busy_timeout(self):
        db = memory_search._connect_cache(self.cache)
        try:
            self.assertEqual(db.execute(
                "PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(db.execute(
                "PRAGMA busy_timeout").fetchone()[0], 30000)
        finally:
            db.close()

    def test_lock_ajeno_no_aparta_cache(self):
        db = memory_search._connect_cache(self.cache)
        db.close()
        holder = sqlite3.connect(self.cache)
        holder.execute("BEGIN EXCLUSIVE")
        try:
            with mock.patch.object(memory_search, "BUSY_TIMEOUT_MS", 200):
                db = memory_search._connect_cache(self.cache)
            # WAL permite leer pese al lock, o cae a memoria: en
            # ningun caso aparta la cache ajena ni lanza.
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            db.close()
        finally:
            holder.rollback(); holder.close()
        self.assertTrue(os.path.exists(self.cache))
        self.assertEqual([f for f in os.listdir(os.path.dirname(self.cache))
                          if ".bad-" in f], [])

    def test_toctou_fd(self):
        outside = os.path.join(self.dir, "outside.md")
        write(outside, "fueraxyz secreto externo\n")
        inside = os.path.join(self.corpus, "in.md")
        write(inside, "dentroxyz\n")
        orig = memory_search._read_bounded

        def swapping(path, **kw):
            if os.path.basename(path) == "in.md":
                os.remove(path)
                os.symlink(outside, path)
            return orig(path, **kw)

        db = sqlite3.connect(":memory:")
        with mock.patch.object(memory_search, "_read_bounded", swapping):
            memory_search.index_files(
                db, [inside, os.path.join(self.corpus, "x.md")],
                roots=[self.corpus])
        results = memory_search.search(db, "fueraxyz", [inside], 10)
        self.assertEqual(results, [])
        db.close()

    def test_blocks_fence_y_linea_enorme(self):
        blocks = memory_search.blocks(
            "# Real\n\n```\n# no-es-titulo\n```\n\nparrafo\n")
        self.assertTrue(all(h == "Real" for _, h, _ in blocks))
        big = memory_search.blocks("palabra " * 2000)
        self.assertTrue(all(len(c) <= memory_search.MAX_BLOCK_CHARS
                            for _, _, c in big))


def git(repo, *argv):
    harness.run(["git", "-C", repo, *argv], check=True,
                capture_output=True, timeout=30,
                env={**os.environ, "GIT_AUTHOR_NAME": "t",
                        "GIT_AUTHOR_EMAIL": "t@t",
                        "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t"})


def make_repo(path, branch):
    os.makedirs(path)
    git(path, "init", "-q", "-b", "main")
    write(os.path.join(path, "f.txt"), "base\n")
    git(path, "add", "."); git(path, "commit", "-qm", "base")
    git(path, "checkout", "-qb", branch)
    write(os.path.join(path, "g.txt"), branch + "\n")
    git(path, "add", "."); git(path, "commit", "-qm", branch)
    git(path, "checkout", "-q", "main")


class BranchesC11Test(unittest.TestCase):
    def test_git_dir_heredado_no_redirige(self):
        d = harness.tempdir(self)
        a, b = os.path.join(d, "A"), os.path.join(d, "B")
        make_repo(a, "onlya")
        make_repo(b, "onlyb")
        env = {**os.environ, "GIT_DIR": os.path.join(b, ".git"),
               "GIT_WORK_TREE": b}
        out = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "check_branches.py"),
             "--repo", a, "--base", "main", "onlyb"],
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(out.returncode, 2, out.stdout)
        self.assertIn('"onlyb"', out.stdout)
        self.assertIn("missing_refs", out.stdout)

    def test_timeout_y_stdin_devnull(self):
        d = harness.tempdir(self)
        shim = os.path.join(d, "git")
        write(shim, "#!/bin/sh\ncat > " + os.path.join(d, "stdin.txt")
              + "\nsleep 10\n")
        os.chmod(shim, 0o755)
        with mock.patch.object(check_branches, "GIT_TIMEOUT", 0.3), \
                mock.patch.dict(os.environ,
                                {"PATH": d + os.pathsep + os.environ["PATH"]}):
            t0 = time.monotonic()
            r = check_branches._git(d, "rev-parse", "--git-dir")
            self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(r.returncode, 124)
        stdin_file = os.path.join(d, "stdin.txt")
        got = pathlib.Path(stdin_file).read_text() if os.path.exists(stdin_file) else ""
        self.assertEqual(got, "")

    def test_cota_ramas_pares(self):
        branches = [f"b{i}" for i in range(
            check_branches.MAX_BRANCHES_PAIRS + 1)]
        report, code = check_branches.check_branches(
            "/tmp", "main", branches, pairs=True)
        self.assertEqual(code, 2)
        self.assertIn("demasiadas ramas", report["error"])
        self.assertEqual(report["checks"], [])


if __name__ == "__main__":
    unittest.main()

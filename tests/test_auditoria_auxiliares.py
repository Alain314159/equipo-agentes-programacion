#!/usr/bin/env python3
"""Regresion auditoria Enjambre 2026-12-20, cluster auxiliares.

seq 86-87 repo_map, 88-89 memory_search (primeros tests del script),
90-91 check_branches; ronda 2: seq 215/217 memory_search.
"""
import atexit
import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
import check_branches  # noqa: E402
import memory_search  # noqa: E402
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


class MemorySearchTest(unittest.TestCase):
    def setUp(self):
        self.dir = _tmp(self)
        self.cache = os.path.join(_tmp(self), "cache.db")
        write(os.path.join(self.dir, "a.md"),
              "# Motores\n\nEl motor alpha arranca en frio.\n")
        write(os.path.join(self.dir, "b.md"),
              "# Cocina\n\nLa receta lleva alpha tambien.\n")

    def run_cli(self, query, *paths, limit=None):
        # En proceso (main): 25 spawns de memory_search.py por suite.
        # La frontera CLI real queda en test_nombre_no_utf8 (2 runs).
        argv = [query, *(paths or [self.dir]),
                "--cache", self.cache, "--json"]
        if limit is not None:
            argv += ["--limit", str(limit)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                code = memory_search.main(argv)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 1
        self.assertEqual(code, 0, err.getvalue())
        return json.loads(out.getvalue())

    def cache_paths(self):
        db = sqlite3.connect(self.cache)
        try:
            return sorted(r[0] for r in db.execute("SELECT path FROM files"))
        finally:
            db.close()

    def test_busqueda_basica_y_ranking(self):
        out = self.run_cli("motor alpha")
        self.assertTrue(out["resultados"])
        self.assertTrue(out["resultados"][0]["path"].endswith("a.md"))
        self.assertEqual(out["resultados"][0]["heading"], "Motores")
        self.assertEqual(out["stats"]["archivos"], 2)

    def test_edicion_mismo_tamano_mtime_restaurado(self):  # seq 88
        self.run_cli("alpha")
        path = os.path.join(self.dir, "a.md")
        st = os.stat(path)
        write(path, "# Motores\n\nEl motor omega arranca en frio.\n")
        self.assertEqual(os.path.getsize(path), st.st_size)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        out = self.run_cli("omega")
        self.assertTrue(any(r["path"].endswith("a.md")
                            for r in out["resultados"]), out)
        out = self.run_cli("alpha")
        self.assertFalse(any(r["path"].endswith("a.md")
                             for r in out["resultados"]), out)

    def test_poda_de_borrados_sin_tocar_otro_corpus(self):  # seq 88
        otro = _tmp(self)
        write(os.path.join(otro, "c.md"), "# Otro\n\nContenido gamma.\n")
        self.run_cli("alpha")
        self.run_cli("gamma", otro)
        self.assertEqual(len(self.cache_paths()), 3)
        # Buscar un subconjunto no poda el otro corpus si sigue vivo.
        self.run_cli("alpha")
        self.assertEqual(len(self.cache_paths()), 3)
        # Borrado dentro de la raiz pedida: podado.
        os.remove(os.path.join(self.dir, "b.md"))
        out = self.run_cli("alpha")
        self.assertGreaterEqual(out["stats"]["podados"], 1)
        self.assertFalse(any(p.endswith("b.md")
                             for p in self.cache_paths()))
        # Borrado de otro corpus: tambien podado (ya no existe).
        os.remove(os.path.join(otro, "c.md"))
        self.run_cli("alpha")
        self.assertFalse(any(p.endswith("c.md")
                             for p in self.cache_paths()))

    def test_skip_git_vendor_y_symlink_contenido(self):  # seq 89
        write(os.path.join(self.dir, ".git", "secreto.md"),
              "# Git\n\nsecretogit unico.\n")
        write(os.path.join(self.dir, "vendor", "lib.md"),
              "# Vendor\n\nsecretovendor unico.\n")
        outside = _tmp(self)
        write(os.path.join(outside, "fuera.md"),
              "# Fuera\n\nsecretofuera unico.\n")
        try:
            os.symlink(os.path.join(outside, "fuera.md"),
                       os.path.join(self.dir, "escape.md"))
            os.symlink(os.path.join(self.dir, "a.md"),
                       os.path.join(self.dir, "alias.md"))
            os.symlink(outside, os.path.join(self.dir, "dirlink"))
        except OSError:
            self.skipTest("sin symlinks")
        for term in ("secretogit", "secretovendor", "secretofuera"):
            self.assertEqual(self.run_cli(term)["resultados"], [], term)
        # El alias contenido no duplica el archivo (mismo inode).
        files = memory_search.collect_files([self.dir])
        self.assertEqual(
            len([f for f in files if f.endswith(("a.md", "alias.md"))]), 1)

    def test_alias_symlink_a_skip_dirs_no_indexa(self):  # seq 215
        write(os.path.join(self.dir, ".git", "secreto.md"),
              "# Git\n\ngitsecreto unico.\n")
        write(os.path.join(self.dir, "vendor", "lib.md"),
              "# Vendor\n\nvendorsecreto unico.\n")
        try:
            os.symlink(os.path.join(self.dir, ".git"),
                       os.path.join(self.dir, "aliasgit"))
            os.symlink(os.path.join(self.dir, "vendor"),
                       os.path.join(self.dir, "aliasvendor"))
            # Tambien un symlink de archivo directo al contenido saltado.
            os.symlink(os.path.join(self.dir, ".git", "secreto.md"),
                       os.path.join(self.dir, "enlace.md"))
        except OSError:
            self.skipTest("sin symlinks")
        files = memory_search.collect_files([self.dir])
        self.assertEqual(sorted(os.path.basename(f) for f in files),
                         ["a.md", "b.md"])
        for term in ("gitsecreto", "vendorsecreto"):
            out = self.run_cli(term)
            self.assertEqual(out["resultados"], [], term)
            self.assertEqual(out["stats"]["archivos"], 2, term)
        # Defensa en index_files aunque collect se salte: con la raiz
        # padre no entra; con .git como raiz pedida si.
        alias_file = os.path.join(self.dir, "aliasgit", "secreto.md")
        db = sqlite3.connect(":memory:")
        try:
            reindexed, _ = memory_search.index_files(
                db, [alias_file], roots=[self.dir])
            self.assertEqual(reindexed, 0)
            reindexed, _ = memory_search.index_files(
                db, [alias_file],
                roots=[os.path.join(self.dir, ".git")])
            self.assertEqual(reindexed, 1)
        finally:
            db.close()
        # .git pedido explicitamente como raiz sigue funcionando, y al
        # volver a la raiz padre lo indexado se poda y no sale.
        git_dir = os.path.join(self.dir, ".git")
        self.assertEqual(len(self.run_cli("gitsecreto", git_dir)
                             ["resultados"]), 1)
        self.assertEqual(self.run_cli("gitsecreto")["resultados"], [])
        alias_dir = os.path.join(self.dir, "aliasvendor")
        self.assertEqual(len(self.run_cli("vendorsecreto", alias_dir)
                             ["resultados"]), 1)

    def test_nombre_no_utf8_no_tumba_busqueda(self):  # seq 217
        write(os.path.join(self.dir, "uni.md"),
              "# Uni\n\nEl camión pasa.\n")
        bad = os.fsencode(self.dir) + b"/mal\xff.md"
        with open(bad, "wb") as fh:
            fh.write("# Mal\n\nnoqutf8 unico.\n".encode("utf-8"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            files = memory_search.collect_files([self.dir])
        self.assertIn("UTF-8", err.getvalue())
        self.assertEqual(sorted(os.path.basename(f) for f in files),
                         ["a.md", "b.md", "uni.md"])
        for extra in (["--cache", self.cache], ["--no-cache"]):
            out = subprocess.run(
                [sys.executable, os.path.join(SCRIPTS, "memory_search.py"),
                 "camion", self.dir, *extra, "--json"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertNotIn("Traceback", out.stderr)
            self.assertIn("UTF-8", out.stderr)  # aviso del saltado
            data = json.loads(out.stdout)  # JSON parseable
            self.assertTrue(any(r["path"].endswith("uni.md")
                                for r in data["resultados"]), data)
            self.assertEqual(data["stats"]["archivos"], 3)
        self.assertEqual(self.run_cli("noqutf8")["resultados"], [])
        # Defensa en index_files/search directos con el path surrogate.
        db = sqlite3.connect(":memory:")
        try:
            bad_str = os.fsdecode(bad)
            uni = os.path.join(self.dir, "uni.md")
            with contextlib.redirect_stderr(io.StringIO()):
                reindexed, _ = memory_search.index_files(
                    db, [bad_str, uni], roots=[self.dir])
            self.assertEqual(reindexed, 1)
            results = memory_search.search(
                db, "camion", [bad_str, uni], 10)
            self.assertEqual([r["path"] for r in results], [uni])
        finally:
            db.close()

    def test_fifo_md_no_cuelga(self):  # seq 89
        if not hasattr(os, "mkfifo"):
            self.skipTest("sin mkfifo")
        os.mkfifo(os.path.join(self.dir, "fifo.md"))
        out = self.run_cli("alpha")
        self.assertTrue(out["resultados"])

    def test_cache_vieja_migra_y_touch_no_reindexa(self):  # seq 88
        # Cache con el esquema anterior (sin ctime/ino/dev).
        db = sqlite3.connect(self.cache)
        db.executescript(
            "CREATE TABLE files(path TEXT PRIMARY KEY, "
            "mtime_ns INTEGER NOT NULL, size INTEGER NOT NULL, "
            "sha TEXT NOT NULL);"
            "CREATE VIRTUAL TABLE chunks USING fts5(content, heading, "
            "path UNINDEXED, line UNINDEXED, "
            "tokenize='unicode61 remove_diacritics 2');")
        db.commit(); db.close()
        out = self.run_cli("alpha")
        self.assertTrue(out["resultados"])
        self.assertEqual(out["stats"]["reindexados"], 2)
        # Solo cambia mtime/ctime, contenido igual: sha verifica y no
        # se reindexa.
        path = os.path.join(self.dir, "a.md")
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        out = self.run_cli("alpha")
        self.assertEqual(out["stats"]["reindexados"], 0)
        self.assertTrue(out["resultados"])

    def test_limit_acotado(self):  # seq 89
        for i in range(20):
            write(os.path.join(self.dir, f"d{i:02d}.md"),
                  f"# Doc {i}\n\ntermino comun numero {i}.\n")
        self.assertEqual(len(self.run_cli("comun", limit=-1)["resultados"]), 1)
        self.assertEqual(len(self.run_cli("comun", limit=0)["resultados"]), 1)
        out = self.run_cli("comun", limit=100000)
        self.assertLessEqual(len(out["resultados"]), memory_search.MAX_LIMIT)
        self.assertEqual(out["stats"]["limite"], memory_search.MAX_LIMIT)
        self.assertEqual(memory_search.clamp_limit(-1), 1)
        self.assertEqual(memory_search.clamp_limit(10 ** 9),
                         memory_search.MAX_LIMIT)


class CheckBranchesAuxTest(unittest.TestCase):
    # Plantilla una vez por proceso y copytree por test (antes:
    # init+config+2 commits+rama en cada setUp).
    _template = None

    def setUp(self):
        self.repo = _tmp(self)
        if CheckBranchesAuxTest._template is None:
            tpl = tempfile.mkdtemp()
            atexit.register(shutil.rmtree, tpl, ignore_errors=True)
            self.git("init", "-q", "-b", "main", repo=tpl)
            self.git("config", "user.email", "t@t", repo=tpl)
            self.git("config", "user.name", "T", repo=tpl)
            self.commit("base", {"f.txt": "uno\n"}, repo=tpl)
            self.branch("feat-b", {"b.txt": "b\n"}, repo=tpl)
            self.git("checkout", "-q", "main", repo=tpl)
            CheckBranchesAuxTest._template = tpl
        shutil.copytree(CheckBranchesAuxTest._template, self.repo,
                        dirs_exist_ok=True)

    def git(self, *argv, repo=None):
        r = subprocess.run(["git", "-C", repo or self.repo, *argv],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.strip()

    def commit(self, msg, files, repo=None):
        repo = repo or self.repo
        for name, text in files.items():
            mode = "wb" if isinstance(text, bytes) else "w"
            with open(os.path.join(repo, name), mode) as fh:
                fh.write(text)
        self.git("add", ".", repo=repo)
        self.git("commit", "-qm", msg, repo=repo)

    def branch(self, name, files, repo=None):
        repo = repo or self.repo
        self.git("checkout", "-q", "-b", name, "main", repo=repo)
        self.commit(name, files, repo=repo)
        self.git("checkout", "-q", "main", repo=repo)

    def run_cli(self, *argv):
        r = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "check_branches.py"),
             *argv], capture_output=True, timeout=60)
        self.assertNotIn(b"Traceback", r.stderr)
        return r.returncode, json.loads(r.stdout.decode("utf-8"))

    def check(self, *branches, base="main"):
        return self.run_cli("--repo", self.repo, "--base", base, *branches)

    def test_conflicto_no_utf8_y_unicode_en_json(self):  # seq 90
        bad = os.fsdecode(b"\xff.py")
        self.branch("u1", {bad: "1\n", "áé.txt": "1\n"})
        self.git("checkout", "-q", "-b", "u2", "main")
        self.commit("u2", {bad: "2\n", "áé.txt": "2\n"})
        self.git("checkout", "-q", "main")
        code, out = self.check("u1", "u2")
        self.assertEqual(code, 1, out)
        pair = [c for c in out["checks"] if c["kind"] == "pair"][0]
        self.assertIn(bad, pair["conflicted_files"])
        self.assertIn("áé.txt", pair["conflicted_files"])  # sin octales
        # El surrogate recupera el byte original.
        self.assertEqual(os.fsencode(bad), b"\xff.py")

    def test_gate_etiquetado_textual(self):  # seq 91
        code, out = self.check("feat-b")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["gate"]["scope"], "textual")
        self.assertFalse(out["gate"]["semantic"])
        self.assertIn("textual", out["gate"]["note"])

    def test_dedup_base_y_trivial_no_es_limpio(self):  # seq 91
        code, out = self.check("main", "feat-b")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["branches"], ["feat-b"])
        self.assertEqual(out["gate"]["checked"], 1)
        self.assertEqual(len(out["gate"]["tree_oids"]), 1)
        code, out = self.check("main")
        self.assertEqual(code, 2, out)
        self.assertFalse(out["gate"]["ok"])
        self.assertEqual(out["gate"]["checked"], 0)
        # Otra ref al mismo commit que la base: trivial, no limpio.
        self.git("branch", "misma", "main")
        code, out = self.check("misma")
        self.assertEqual(code, 2, out)
        self.assertFalse(out["gate"]["ok"])
        self.assertEqual(len(out["skipped_trivial"]), 1)
        code, out = self.check("main", "feat-b", "misma")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["gate"]["checked"],
                         len(out["gate"]["tree_oids"]))

    def test_errores_de_uso_en_json(self):  # seq 91
        for argv in ([], ["--repo", self.repo],
                     ["--repo", self.repo, "--inventado", "feat-b"],
                     ["--base", "main", "feat-b"]):
            code, out = self.run_cli(*argv)
            self.assertEqual(code, 2, (argv, out))
            self.assertIn("error", out)
            self.assertFalse(out["gate"]["ok"])
            self.assertEqual(out["gate"]["scope"], "textual")

    def test_unquote_git_path(self):  # seq 90
        self.assertEqual(check_branches._unquote_git_path('"a\\nb"'), "a\nb")
        self.assertEqual(
            check_branches._unquote_git_path('"\\303\\251.txt"'), "é.txt")
        self.assertEqual(
            os.fsencode(check_branches._unquote_git_path('"\\377.py"')),
            b"\xff.py")
        self.assertEqual(check_branches._unquote_git_path("áé.txt"), "áé.txt")


if __name__ == "__main__":
    unittest.main()

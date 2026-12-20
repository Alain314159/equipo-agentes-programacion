#!/usr/bin/env python3
"""Regresiones d07 (R2): MCP 442-444, CLI backup 445, auxiliares
426/428/429/430, rojo CI cache-directorio, fuga mkdtemp 506 y
timeouts 492 (guardas AST para que la clase no vuelva)."""
import ast
import glob
import importlib.util
import io
import json
import os
import re
import sqlite3
import stat
import sys
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)
import check_branches  # noqa: E402
import harness  # noqa: E402
import memory_search  # noqa: E402
import repo_map  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


board_mcp = _load("board_mcp_d07", os.path.join(SCRIPTS, "board_mcp.py"))
board = _load("board_d07", os.path.join(SCRIPTS, "board.py"))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class McpD07Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        r = board_mcp.call_tool(self.db, "board_init",
                                {"objective": "x", "mode": "arreglar"})
        self.assertFalse(r["isError"], r)
        board_mcp.call_tool(self.db, "board_agent",
                            {"name": "ana", "role": "impl"})

    def invalido(self, name, args):
        with self.assertRaises(board_mcp.InvalidParams):
            board_mcp.call_tool(self.db, name, args)

    def test_442_paridad_valores(self):
        # status=done alias CLI en board_agent (schema y llamada)
        schema = next(t for t in board_mcp.TOOLS
                      if t["name"] == "board_agent")
        self.assertIn("done", schema["inputSchema"]["properties"]
                      ["status"]["enum"])
        r = board_mcp.call_tool(self.db, "board_agent",
                                {"name": "ana", "role": "impl",
                                 "status": "done"})
        self.assertFalse(r["isError"], r)
        # mode/level normalizados como el CLI (_norm_word)
        db2 = os.path.join(self.dir, "b2.db")
        r = board_mcp.call_tool(db2, "board_init",
                                {"objective": "x", "mode": "Auditar",
                                 "level": "Estándar"})
        self.assertFalse(r["isError"], r)
        db3 = os.path.join(self.dir, "b3.db")
        r = board_mcp.call_tool(db3, "board_init",
                                {"objective": "x", "mode": "campaña"})
        self.assertFalse(r["isError"], r)
        # el resto de enums sigue exacto, como el CLI
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "severity": "Info"})

    def test_443_vacio_null_no_silencioso(self):
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "severity": ""})
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "severity": None})
        self.invalido("board_cost", {"task": "-", "provider": ""})
        self.invalido("board_cost", {"task": "-", "provider": None})
        self.invalido("board_backup", {"path": ""})
        self.invalido("board_agent",
                      {"name": "ana", "role": "impl", "status": ""})
        self.invalido("board_agent",
                      {"name": "ana", "role": "impl", "status": None})
        self.invalido("board_snapshot", {"json": None})
        # omitido sigue valiendo, y detail="" es paridad CLI
        r = board_mcp.call_tool(self.db, "board_publish",
                                {"author": "ana", "type": "note",
                                 "summary": "s", "detail": ""})
        self.assertFalse(r["isError"], r)

    def test_444_wait_sin_id_y_cancel(self):
        # wait como notificacion: no se ejecuta ni responde
        msg = {"jsonrpc": "2.0", "method": "tools/call",
               "params": {"name": "board_wait",
                          "arguments": {"agent": "ana",
                                        "seconds": 30}}}
        t0 = time.monotonic()
        self.assertIsNone(board_mcp.handle(self.db, msg, registry={}))
        self.assertLess(time.monotonic() - t0, 5)
        # cancelled sin requestId no mata el wait con id null;
        # con requestId null explicito si; duplicados: todos
        a, b = board_mcp._Inflight(), board_mcp._Inflight()
        registry = {board_mcp._id_key(None): [a, b]}
        base = {"jsonrpc": "2.0", "method": "notifications/cancelled"}
        board_mcp.handle(self.db, {**base, "params": {}},
                         registry=registry)
        self.assertFalse(a.cancelled.is_set())
        board_mcp.handle(self.db, {**base, "params": {"requestId": None}},
                         registry=registry)
        self.assertTrue(a.cancelled.is_set())
        self.assertTrue(b.cancelled.is_set())


class CliBackupD07Test(unittest.TestCase):
    def test_445_backup_journal_protegido(self):
        d = harness.tempdir(self)
        db = os.path.join(d, "board.db")
        text, code = board.run_argv(
            ["--db", db, "init", "--objective", "x",
             "--mode", "arreglar"])
        self.assertEqual(code, 0, text)
        # Symlink: un -journal regular lo borra sqlite al abrir la
        # db (recovery) antes de llegar al guard; el centinela
        # enlazado prueba que el guard rechaza sin pisarlo.
        centinela = os.path.join(d, "centinela")
        with open(centinela, "wb") as fh:
            fh.write(b"centinela")
        journal = db + "-journal"
        os.symlink(centinela, journal)
        text, code = board.run_argv(
            ["--db", db, "backup", "--force", journal])
        self.assertNotEqual(code, 0, text)
        with open(centinela, "rb") as fh:
            self.assertEqual(fh.read(), b"centinela")


class AuxD07Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)

    def test_426_fence_largo(self):
        blocks = memory_search.blocks(
            "# T\n\n````\n```\n# falso\n````\n\n# Real\n\ntexto\n")
        self.assertNotIn("falso", [h for _, h, _ in blocks])
        self.assertIn("Real", [h for _, h, _ in blocks])
        blocks = memory_search.blocks(
            "~~~~\n~~~\n# falso\n~~~~\n# Real\n\nx\n")
        self.assertEqual({h for _, h, _ in blocks if h}, {"Real"})
        blocks = memory_search.blocks("  ## Indentado\n\nx\n")
        self.assertEqual(blocks[0][1], "Indentado")

    def test_428_deadline_global(self):
        report, code = check_branches.check_branches(
            self.dir, "main", ["rama"], deadline=0)
        self.assertEqual(code, 2)
        self.assertTrue(report["deadline_exceeded"])
        self.assertFalse(report["all_clean"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = check_branches.main(
                ["--repo", self.dir, "--deadline", "-1", "rama"])
        self.assertEqual(code, 2)
        self.assertIn("deadline", json.loads(out.getvalue())["error"])

    def test_429_topes_memory_search(self):
        corpus = os.path.join(self.dir, "corpus")
        for i in range(10):
            write(os.path.join(corpus, f"f{i}.md"), "palabra " * 50)
        stats = {}
        with mock.patch.object(memory_search, "MAX_FILES", 3):
            files = memory_search.collect_files([corpus], stats=stats)
        self.assertEqual(len(files), 3)
        self.assertTrue(stats["truncated"])
        self.assertIn("max_files", stats["truncation_reasons"])
        stats = {}
        with mock.patch.object(memory_search, "MAX_ENTRIES", 4):
            memory_search.collect_files([corpus], stats=stats)
        self.assertIn("max_entries", stats["truncation_reasons"])
        stats = {}
        with mock.patch.object(memory_search, "MAX_TOTAL_BYTES", 10):
            memory_search.collect_files([corpus], stats=stats)
        self.assertIn("max_total_bytes", stats["truncation_reasons"])
        # deadline de indexado declarado, sin poda si prune=False
        db = sqlite3.connect(":memory:")
        files = memory_search.collect_files([corpus])
        istats = {}
        memory_search.index_files(db, files, roots=[corpus],
                                  stats=istats, prune=False,
                                  deadline=time.monotonic() - 1)
        self.assertTrue(istats["deadline_exceeded"])
        db.close()

    def test_430_strip_strings(self):
        out = repo_map.strip_comments(
            'const u="https://x"; class Perdida {}\n'
            "// c\nclass Visible {}", ".js")
        self.assertIn("Perdida", out)
        self.assertIn("Visible", out)
        out = repo_map.strip_comments(
            'x="#";\ndef f():\n    pass  # comentario\n', ".py")
        self.assertIn("def f", out)
        self.assertNotIn("comentario", out)
        out = repo_map.strip_comments(
            "char c='#'; int f(){return 1;} // x\n", ".c")
        self.assertIn("int f", out)
        out = repo_map.strip_comments(
            "let a: &'a str = \"//\"; fn f() {}\n", ".rs")
        self.assertIn("fn f", out)
        out = repo_map.strip_comments(
            's="""# no\n"""\ndef g():\n    pass\n', ".py")
        self.assertIn("def g", out)

    def test_ci_cache_directorio_no_pierde_x(self):
        # Raiz del rojo CI: --cache <directorio> caia a memoria pero
        # _harden chmod 0600 el directorio y el corpus de dentro
        # dejaba de existir para no-root.
        corpus = os.path.join(self.dir, "corpus")
        write(os.path.join(corpus, "x.md"), "# T\n\nbusqueda aqui\n")
        modo = stat.S_IMODE(os.stat(self.dir).st_mode)
        out = io.StringIO()
        with redirect_stdout(out):
            code = memory_search.main(
                ["busqueda", corpus, "--cache", self.dir, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), modo)
        self.assertTrue(os.path.isdir(corpus))


class GuardasTestsD07(unittest.TestCase):
    """506/492 + 637: la clase no vuelve. La guarda anterior era
    ciega a mkdtemp a nivel modulo, mkdtemp con addCleanup ajeno en
    la misma funcion, subprocess.run(timeout=None), run(**{}) y
    TemporaryDirectory sin with/cleanup (sonda v16 verde).
    Ahora cada creacion exige limpieza QUE REFERENCIA su variable
    (addCleanup/addClassCleanup/atexit.register con ella,
    <var>.cleanup() o rmtree(<var>)) o ser contexto de un with;
    y cada subprocess.run/check_* exige timeout explicito no-None
    (**kwargs no prueba nada)."""

    def _archivos(self):
        return sorted(glob.glob(os.path.join(HERE, "test_*.py"))) + \
            [os.path.join(HERE, "harness.py")]

    def _padres(self, tree):
        padres = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                padres[child] = node
        return padres

    def _ambito(self, node, padres):
        cur = node
        while cur in padres:
            cur = padres[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef,
                                ast.Module)):
                return cur
        return None

    def _limpieza_ok(self, call, padres, tree):
        # with tempfile.TemporaryDirectory() as d: ...
        padre = padres.get(call)
        if isinstance(padre, ast.withitem) and \
                padre.context_expr is call:
            return True
        # Asignacion a variable/atributo: limpieza que la referencia
        # en el mismo ambito (funcion o modulo).
        if not isinstance(padre, ast.Assign) or len(padre.targets) != 1:
            return False
        def _norm(node):
            return re.sub(r"ctx=\w+\(\)", "ctx=X", ast.dump(node))
        objetivo = _norm(padre.targets[0])
        ambito = self._ambito(call, padres) or tree
        for node in ast.walk(ambito):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else None
            if attr in ("addCleanup", "addClassCleanup", "register",
                        "rmtree"):
                if any(_norm(sub) == objetivo
                       for a in node.args for sub in ast.walk(a)):
                    return True
            if attr == "cleanup" and \
                    _norm(func.value) == objetivo:
                return True
        return False

    def test_mkdtemp_siempre_con_limpieza(self):
        malos = []
        for path in self._archivos():
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            padres = self._padres(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and \
                        isinstance(node.func, ast.Attribute) and \
                        node.func.attr in ("mkdtemp",
                                           "TemporaryDirectory"):
                    if not self._limpieza_ok(node, padres, tree):
                        malos.append(
                            f"{os.path.basename(path)}:{node.lineno}"
                            f" {node.func.attr} sin limpieza propia")
        self.assertEqual(malos, [])

    def test_subprocess_run_siempre_con_timeout(self):
        malos = []
        for path in self._archivos():
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in (
                            "run", "check_output", "check_call", "call")
                        and getattr(node.func.value, "id", None)
                        == "subprocess"):
                    continue
                timeout = [k for k in node.keywords
                           if k.arg == "timeout"]
                if not timeout or (isinstance(timeout[0].value,
                                              ast.Constant)
                                   and timeout[0].value.value is None):
                    malos.append(
                        f"{os.path.basename(path)}:{node.lineno}"
                        " subprocess sin timeout real")
        self.assertEqual(malos, [])

    def test_sonda_bypass_637(self):
        # La sonda de v16 (antes verde) ahora cae en la guarda.
        sonda = (
            "import subprocess, tempfile\n"
            "d = tempfile.mkdtemp()\n"
            "class T:\n"
            "    def test_x(self):\n"
            "        e = tempfile.mkdtemp()\n"
            "        self.addCleanup(print, 'ajeno')\n"
            "        subprocess.run(['x'], timeout=None)\n"
            "        subprocess.run(['x'], **{})\n"
            "        t = tempfile.TemporaryDirectory()\n")
        tree = ast.parse(sonda)
        padres = self._padres(tree)
        creaciones = [n for n in ast.walk(tree)
                      if isinstance(n, ast.Call)
                      and isinstance(n.func, ast.Attribute)
                      and n.func.attr in ("mkdtemp",
                                          "TemporaryDirectory")]
        self.assertEqual(len(creaciones), 3)
        self.assertFalse(any(self._limpieza_ok(n, padres, tree)
                             for n in creaciones))




if __name__ == "__main__":
    unittest.main()

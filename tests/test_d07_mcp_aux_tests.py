#!/usr/bin/env python3
"""Regresiones d07 (R2): MCP 442-444, CLI backup 445, repo_map 430,
fuga mkdtemp 506 y timeouts 492 (guardas AST para que la clase no
vuelva). Los tests 426/428/429 y el de cache CI eran de
auxiliares retirados en fix3-e07 por no tener llamador."""
import ast
import glob
import importlib.util
import os
import sys
import time
import unittest

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)
import harness  # noqa: E402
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

class GuardasTestsD07(unittest.TestCase):
    """506/492: la clase no vuelve (mkdtemp sin limpieza y
    subprocess.run sin timeout en cualquier archivo de tests)."""

    def _funciones(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node

    def test_mkdtemp_siempre_con_limpieza(self):
        malos = []
        for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for fn in self._funciones(tree):
                nombres = {n.attr for n in ast.walk(fn)
                           if isinstance(n, ast.Attribute)}
                if "mkdtemp" in nombres and not (
                        nombres & {"addCleanup", "addClassCleanup",
                                   "register"}):
                    malos.append(f"{os.path.basename(path)}:{fn.lineno}")
        self.assertEqual(malos, [])

    def test_subprocess_run_siempre_con_timeout(self):
        malos = []
        for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) \
                        and isinstance(node.func, ast.Attribute) \
                        and node.func.attr == "run" \
                        and getattr(node.func.value, "id", None) \
                        == "subprocess" \
                        and not any(k.arg in ("timeout", None)
                                    for k in node.keywords):
                    malos.append(f"{os.path.basename(path)}:{node.lineno}")
        self.assertEqual(malos, [])


if __name__ == "__main__":
    unittest.main()

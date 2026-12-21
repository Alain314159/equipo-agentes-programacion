#!/usr/bin/env python3
"""Regresiones fix4-f07 (R4 v07): MCP 727-729 + nuevos 807-808.

727 board_agent_status no acepta token_hash/mint_token/rotate_token
(son solo de board_agent); 728 cap en bytes UTF-8 por valor de
argv, no solo caracteres (multibyte dentro de maxLength ya no
revienta E2BIG); 729 cursor de tools/list firmado por proceso
(forjado/de otra sesion = -32602, nextCursor real pagina);
807 claves JSON duplicadas rechazadas; 808 repo_map no lee
hardlinks (pueden apuntar fuera de la raiz).
"""
import base64
import importlib.util
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
import harness  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


board_mcp = _load("board_mcp_fix4_f07",
                  os.path.join(SCRIPTS, "board_mcp.py"))
repo_map = _load("repo_map_fix4_f07",
                 os.path.join(SCRIPTS, "repo_map.py"))
EMOJI = "\U0001F600"


class Fix4F07Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        r = board_mcp.call_tool(self.db, "board_init",
                                {"objective": "x", "mode": "auditar"})
        self.assertFalse(r["isError"], r)
        r = board_mcp.call_tool(self.db, "board_agent",
                                {"name": "ana", "role": "impl"})
        self.assertFalse(r["isError"], r)

    def invalido(self, name, args):
        with self.assertRaises(board_mcp.InvalidParams):
            board_mcp.call_tool(self.db, name, args)

    def test_727_agent_status_rechaza_args_de_agent(self):
        for extra in ({"token_hash": "-"}, {"mint_token": True},
                      {"mint_token": False},
                      {"rotate_token": True},
                      {"rotate_token": False}):
            self.invalido("board_agent_status",
                          {"name": "ana", "status": "active", **extra})
        # Sin extras sigue funcionando, y en board_agent siguen
        # siendo argumentos legitimos del schema.
        r = board_mcp.call_tool(self.db, "board_agent_status",
                                {"name": "ana", "status": "active"})
        self.assertFalse(r["isError"], r)
        props = next(t for t in board_mcp.TOOLS
                     if t["name"] == "board_agent_status"
                     )["inputSchema"]["properties"]
        for k in ("token_hash", "mint_token", "rotate_token"):
            self.assertNotIn(k, props)

    def test_728_cap_bytes_multibyte(self):
        # 40000 emoji = 160000 bytes > MAX_ARG_STRLEN, dentro del
        # maxLength 65536: -32602 limpio, nunca E2BIG isError.
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "detail": EMOJI * 40000})
        self.invalido("board_init",
                      {"objective": EMOJI * 40000, "mode": "auditar"})
        self.invalido("board_backup",
                      {"path": "/tmp/" + EMOJI * 40000})
        # Multibyte que si cabe en bytes llega a board y se acepta
        # (frase variada x1400; el multibyte que cabe se prueba
        # en _check_text: 30000 emoji = 120000 bytes = cap exacto;
        # emoji repetido lo frena el escaner de board, no el cap).
        r = board_mcp.call_tool(
            self.db, "board_publish",
            {"author": "ana", "type": "note", "summary": "s",
             "detail": "hola, esto es una prueba larga y variada. " * 1400})
        self.assertFalse(r["isError"], r["content"][0]["text"][:200])
        self.assertEqual(
            board_mcp._check_text("t", "detail", EMOJI * 30000),
            EMOJI * 30000)
        with self.assertRaises(board_mcp.InvalidParams):
            board_mcp._check_text("t", "detail", EMOJI * 30001)

    def test_729_cursor_forjado_rechazado_y_real_pagina(self):
        for off in (0, 10, 28):
            forjado = base64.urlsafe_b64encode(
                f"tools:{off}".encode()).decode()
            with self.assertRaises(board_mcp.InvalidParams):
                board_mcp._tools_list({"cursor": forjado})
        # Firmado pero manipulado (offset cambiado, firma vieja).
        bueno = board_mcp._cursor_for(10)
        raw = base64.urlsafe_b64decode(bueno).decode()
        manipulado = base64.urlsafe_b64encode(
            raw.replace("tools:10:", "tools:11:").encode()).decode()
        with self.assertRaises(board_mcp.InvalidParams):
            board_mcp._tools_list({"cursor": manipulado})
        # El nextCursor real sigue paginando hasta reunir las 28.
        with mock.patch.object(board_mcp, "TOOLS_PAGE_SIZE", 10):
            nombres, cursor = [], None
            for _ in range(10):
                params = {} if cursor is None else {"cursor": cursor}
                resp = board_mcp.handle(
                    self.db, {"jsonrpc": "2.0", "id": 1,
                              "method": "tools/list",
                              "params": params})
                nombres += [t["name"]
                            for t in resp["result"]["tools"]]
                cursor = resp["result"].get("nextCursor")
                if cursor is None:
                    break
            self.assertIsNone(cursor)
            self.assertEqual(len(nombres), len(board_mcp.TOOLS))
            self.assertEqual(len(set(nombres)), len(nombres))

    def test_807_claves_duplicadas_rechazadas(self):
        for linea in (
                '{"jsonrpc":"2.0","id":1,"method":"ping",'
                '"method":"tools/list"}',
                '{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}',
                '{"a":{"x":1,"x":2}}'):
            with self.assertRaises(ValueError):
                board_mcp._loads_strict(linea)
        self.assertEqual(board_mcp._loads_strict('{"a":1,"b":2}'),
                         {"a": 1, "b": 2})

    def test_808_repo_map_no_lee_hardlink_a_fuera(self):
        raiz = os.path.join(self.dir, "repo")
        os.makedirs(raiz)
        with open(os.path.join(raiz, "a.py"), "w") as f:
            f.write("def foo():\n    pass\n")
        fuera = os.path.join(self.dir, "outside.py")
        with open(fuera, "w") as f:
            f.write("def secreto():\n    pass\n")
        try:
            os.link(fuera, os.path.join(raiz, "hard.py"))
        except OSError:
            self.skipTest("filesystem sin hardlinks")
        files = repo_map.collect(raiz)
        self.assertIn("a.py", files)
        self.assertNotIn("hard.py", files)


if __name__ == "__main__":
    unittest.main()

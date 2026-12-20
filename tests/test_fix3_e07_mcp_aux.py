#!/usr/bin/env python3
"""Regresiones fix3-e07 (R3): MCP 640-643, 446 y auxiliares 644.

640 extra_argv --flag=valor; 641 rangos ttl/wait de board.py;
642 vacio presente no se omite en silencio; 643 schema = call
(minLength, enums normalizados, maxLength con cap limpio);
446 title/outputSchema/annotations y cursor de tools/list;
644 auxiliares sin llamador retirados (repo_map se queda).
"""
import importlib.util
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
SCRIPTS = os.path.join(HERE, "..", "scripts")
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, HERE)
import harness  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


board_mcp = _load("board_mcp_fix3_e07",
                  os.path.join(SCRIPTS, "board_mcp.py"))


def tool(name):
    return next(t for t in board_mcp.TOOLS if t["name"] == name)


def props(name):
    return tool(name)["inputSchema"]["properties"]


class Fix3E07Test(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")
        r = board_mcp.call_tool(self.db, "board_init",
                                {"objective": "x", "mode": "arreglar"})
        self.assertFalse(r["isError"], r)
        for name, role in (("ana", "impl"), ("lider", "lider")):
            r = board_mcp.call_tool(self.db, "board_agent",
                                    {"name": name, "role": role})
            self.assertFalse(r["isError"], r)
        r = board_mcp.call_tool(self.db, "board_task",
                                {"id": "t1", "title": "uno"})
        self.assertFalse(r["isError"], r)

    def invalido(self, name, args):
        with self.assertRaises(board_mcp.InvalidParams):
            board_mcp.call_tool(self.db, name, args)

    def test_640_extra_argv_valor_con_guion_es_literal(self):
        # cost_unknown_reason que empieza por '-': antes argparse
        # lo tomaba por opcion y devolvia usage.
        r = board_mcp.call_tool(self.db, "board_claim",
                                {"task": "t1", "agent": "ana"})
        self.assertFalse(r["isError"], r)
        lease = r["structuredContent"]["lease_token"]
        r = board_mcp.call_tool(
            self.db, "board_task_status",
            {"task": "t1", "status": "blocked", "by": "ana",
             "lease_token": lease,
             "cost_unknown_reason": "-sin proveedor conocido"})
        self.assertFalse(r["isError"], r)
        # token_hash '-x': error limpio de board (formato), no usage.
        r = board_mcp.call_tool(self.db, "board_agent",
                                {"name": "bob", "role": "impl",
                                 "token_hash": "-x"})
        self.assertTrue(r["isError"], r)
        self.assertIn("token-hash", r["content"][0]["text"])
        self.assertNotIn("usage:", r["content"][0]["text"])
        # by_token '-x' con lider sin hash: viaja literal y vale.
        r = board_mcp.call_tool(self.db, "board_agent_status",
                                {"name": "ana", "status": "active",
                                 "by": "lider", "by_token": "-x"})
        self.assertFalse(r["isError"], r)
        # by/lease_token '-x' en cost: error de board, no usage.
        for extra in ({"by": "-x"}, {"lease_token": "-x"},
                      {"by": "lider", "by_token": "-x"}):
            r = board_mcp.call_tool(
                self.db, "board_cost",
                {"task": "t1", "input_tokens": 1, **extra})
            self.assertNotIn("usage:", r["content"][0]["text"], extra)

    def test_641_rangos_ttl_y_wait_como_board(self):
        ttl = props("board_reserve")["ttl_min"]
        self.assertEqual((ttl["minimum"], ttl["maximum"]), (1, 1440))
        self.assertNotIn("exclusiveMinimum", ttl)
        seconds = props("board_wait")["seconds"]
        self.assertEqual((seconds["minimum"], seconds["maximum"]),
                         (0, 86400))
        for malo in (0, 0.5, 1441, 525600):
            self.invalido("board_reserve",
                          {"agent": "ana", "files": "a.py",
                           "ttl_min": malo})
        for bueno, fichero in ((1, "a.py"), (1440, "b.py")):
            r = board_mcp.call_tool(
                self.db, "board_reserve",
                {"agent": "ana", "files": fichero, "ttl_min": bueno})
            self.assertFalse(r["isError"], r)
        self.invalido("board_wait", {"agent": "ana", "seconds": 86401})
        self.invalido("board_wait", {"agent": "ana", "seconds": -1})
        # 86400 valida (agente inexistente: board corta al instante,
        # no se espera de verdad).
        r = board_mcp.call_tool(self.db, "board_wait",
                                {"agent": "fantasma", "seconds": 86400})
        self.assertTrue(r["isError"], r)

    def test_642_vacio_presente_no_se_omite(self):
        casos = [
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "s", "task": ""}),
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "s", "namespace": "  "}),
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "s", "topics": ""}),
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "s", "topics": []}),
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "s", "agent_token": ""}),
            ("board_task", {"id": "t2", "title": "dos", "by": ""}),
            ("board_task", {"id": "t2", "title": "dos", "parent": ""}),
            ("board_task", {"id": "t2", "title": "dos",
                            "lease_token": ""}),
            ("board_claim", {"task": "t1", "agent": "ana",
                             "lease_token": ""}),
            ("board_reserve", {"agent": "ana", "files": "c.py",
                               "task": ""}),
            ("board_release", {"agent": "ana", "by_token": ""}),
            ("board_heartbeat", {"agent": "ana", "token": ""}),
            ("board_reclaim", {"by": ""}),
            ("board_context", {"agent": "ana", "task": ""}),
            ("board_remember", {"text": "hola mundo", "path": ""}),
            ("board_cost", {"task": "t1", "input_tokens": 1,
                            "agent": "ana", "model": ""}),
            ("board_cost", {"task": "t1", "input_tokens": 1,
                            "agent": "ana", "phase": ""}),
            ("board_cost", {"task": "t1", "input_tokens": 1,
                            "by": ""}),
            ("board_agent", {"name": "bob", "role": "impl",
                             "token_hash": ""}),
            ("board_task_status", {"task": "t1", "status": "running",
                                   "by": "ana",
                                   "cost_unknown_reason": ""}),
            ("board_close", {"outcome": "abandoned", "reason": ""}),
            ("board_close", {"outcome": "abandoned",
                             "reason": "fin real",
                             "report_resultado": ""}),
            ("board_init", {"objective": "y", "mode": "arreglar",
                            "repo": ""}),
        ]
        for name, args in casos:
            with self.subTest(tool=name, args=args):
                self.invalido(name, args)
        # detail/evidence vacios siguen siendo valor del CLI (443).
        r = board_mcp.call_tool(self.db, "board_publish",
                                {"author": "ana", "type": "note",
                                 "summary": "s", "detail": "",
                                 "evidence": ""})
        self.assertFalse(r["isError"], r)

    def test_643_schema_refleja_call_y_board(self):
        # provider/path con minLength donde call rechaza vacio.
        for name, key in (("board_cost", "provider"),
                          ("board_close", "provider"),
                          ("board_remember", "path"),
                          ("board_backup", "path"),
                          ("board_publish", "task"),
                          ("board_publish", "agent_token")):
            schema = props(name)[key]
            self.assertEqual(schema["minLength"], 1, (name, key))
            self.assertIn(r"\S", schema["pattern"], (name, key))
        # mode/level: sin enum exacto, valores en descripcion y
        # variante normalizada aceptada por call.
        for key, canon in (("mode", "campana"), ("level", "estandar")):
            schema = props("board_init")[key]
            self.assertNotIn("enum", schema)
            self.assertIn(canon, schema["description"])
        db2 = os.path.join(self.dir, "b2.db")
        r = board_mcp.call_tool(db2, "board_init",
                                {"objective": "x", "mode": "CAMPAÑA",
                                 "level": " Estándar "})
        self.assertFalse(r["isError"], r)
        # maxLength anunciado y aplicado con cap limpio (-32602,
        # nunca E2BIG de argv).
        self.assertEqual(props("board_publish")["detail"]["maxLength"],
                         65536)
        self.assertEqual(props("board_publish")["summary"]["maxLength"],
                         4096)
        self.assertEqual(props("board_cost")["provider"]["maxLength"],
                         128)
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "detail": "x" * 65537})
        self.invalido("board_publish",
                      {"author": "ana", "type": "note",
                       "summary": "x" * 4097})
        self.invalido("board_cost",
                      {"task": "t1", "input_tokens": 1, "agent": "ana",
                       "provider": "p" * 129})
        self.invalido("board_publish",
                      {"author": "ana", "type": "note", "summary": "s",
                       "meta": {"x": "y" * 70000}})
        # Todo string del schema anuncia maxLength.
        for t in board_mcp.TOOLS:
            for key, schema in t["inputSchema"]["properties"].items():
                if schema.get("type") == "string":
                    self.assertIn("maxLength", schema,
                                  (t["name"], key))

    def test_446_output_schema_annotations_y_cursor(self):
        for t in board_mcp.TOOLS:
            self.assertTrue(t["title"], t["name"])
            self.assertEqual(t["outputSchema"]["type"], "object")
            ann = t["annotations"]
            self.assertEqual(ann["title"], t["title"])
            for hint in ("readOnlyHint", "destructiveHint",
                         "idempotentHint", "openWorldHint"):
                self.assertIsInstance(ann[hint], bool, (t["name"], hint))
            self.assertFalse(ann["openWorldHint"])
        self.assertTrue(tool("board_snapshot")
                        ["annotations"]["readOnlyHint"])
        self.assertFalse(tool("board_publish")
                         ["annotations"]["readOnlyHint"])
        self.assertTrue(tool("board_restore")
                        ["annotations"]["destructiveHint"])
        # structuredContent conforme tambien en markdown.
        r = board_mcp.call_tool(self.db, "board_snapshot", {})
        self.assertFalse(r["isError"], r)
        self.assertIn("text", r["structuredContent"])
        # tools/list: sin cursor, todo en una pagina y sin nextCursor.
        resp = board_mcp.handle(self.db, {"jsonrpc": "2.0", "id": 1,
                                          "method": "tools/list",
                                          "params": {}})
        self.assertEqual(len(resp["result"]["tools"]),
                         len(board_mcp.TOOLS))
        self.assertNotIn("nextCursor", resp["result"])
        # Cursor invalido (texto, numero, null, vacio): -32602.
        for cursor in ("no-existe", 123, None, "", "dG9vbHM6OTk5"):
            resp = board_mcp.handle(
                self.db, {"jsonrpc": "2.0", "id": 2,
                          "method": "tools/list",
                          "params": {"cursor": cursor}})
            self.assertEqual(resp["error"]["code"], -32602, cursor)
        # Paginacion real siguiendo nextCursor (pagina forzada).
        with mock.patch.object(board_mcp, "TOOLS_PAGE_SIZE", 10):
            nombres, cursor = [], None
            for _ in range(10):
                params = {} if cursor is None else {"cursor": cursor}
                resp = board_mcp.handle(
                    self.db, {"jsonrpc": "2.0", "id": 3,
                              "method": "tools/list",
                              "params": params})
                nombres += [t["name"]
                            for t in resp["result"]["tools"]]
                cursor = resp["result"].get("nextCursor")
                if cursor is None:
                    break
            self.assertIsNone(cursor)
        self.assertEqual(nombres,
                         [t["name"] for t in board_mcp.TOOLS])

    def test_644_auxiliares_sin_llamador_retirados(self):
        for nombre in ("memory_search.py", "check_branches.py"):
            self.assertFalse(
                os.path.exists(os.path.join(SCRIPTS, nombre)), nombre)
        self.assertTrue(os.path.exists(
            os.path.join(SCRIPTS, "repo_map.py")))
        # Sin menciones en docs/detail/perfiles/manifiesto.
        for base in ("README.md", "SKILL.md", "manifiesto.json",
                     "detail", "perfiles"):
            ruta = os.path.join(ROOT, base)
            ficheros = [ruta] if os.path.isfile(ruta) else [
                os.path.join(ruta, f) for f in sorted(os.listdir(ruta))]
            for fichero in ficheros:
                with open(fichero, encoding="utf-8") as fh:
                    texto = fh.read()
                self.assertNotIn("memory_search", texto, fichero)
                self.assertNotIn("check_branches", texto, fichero)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""MCP de la pizarra por subprocess stdin/stdout, sin red.

Cada sesion manda todas las lineas de una vez y recoge las respuestas:
asi se comprueba tambien que una notificacion no genera respuesta (si
generara, sobraria una linea y los ids no cuadrarian).
"""
import importlib.util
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
MCP = os.path.join(HERE, "..", "scripts", "board_mcp.py")
BOARD = os.path.join(HERE, "..", "scripts", "board.py")

REQUIRED_TOOLS = {
    "board_publish", "board_inbox", "board_ack", "board_claim",
    "board_task", "board_reserve", "board_release", "board_verdict",
    "board_heartbeat", "board_context", "board_snapshot",
    "board_next_actions", "board_report", "board_backup",
}


def req(mid, method, params=None):
    msg = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def call(mid, name, arguments=None):
    return req(mid, "tools/call",
               {"name": name, "arguments": arguments or {}})


class McpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Pizarra plantilla una sola vez; cada test copia el archivo
        # (arrancar board.py por test triplicaba el tiempo de la suite).
        cls.template_dir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.template_dir,
                            ignore_errors=True)
        cls.template = os.path.join(cls.template_dir, "board.db")
        for argv in (("init", "--objective", "probar MCP",
                      "--mode", "arreglar"),
                     ("agent", "ana", "--role", "exploradora",
                      "--topics", "auth", "--files", "src/auth.py"),
                     ("agent", "bob", "--role", "revisor",
                      "--topics", "auth")):
            r = subprocess.run(
                [sys.executable, BOARD, "--db", cls.template, *argv],
                capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stdout + r.stderr
        con = sqlite3.connect(cls.template)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.close()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")
        shutil.copyfile(self.template, self.db)
        marker = self.template + ".board-marker.json"
        if os.path.exists(marker):
            shutil.copyfile(marker, self.db + ".board-marker.json")

    def session(self, messages):
        """messages: dicts (se serializan) o str crudos. Devuelve las
        respuestas parseadas, en orden."""
        lines = [m if isinstance(m, str) else json.dumps(m)
                 for m in messages]
        r = subprocess.run([sys.executable, MCP, "--db", self.db],
                           input="\n".join(lines) + "\n",
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        return [json.loads(ln) for ln in r.stdout.splitlines() if ln.strip()]

    def one_call(self, name, arguments=None):
        (resp,) = self.session([call(1, name, arguments)])
        self.assertEqual(resp["id"], 1)
        return resp

    def structured(self, name, arguments=None):
        resp = self.one_call(name, arguments)
        self.assertNotIn("error", resp, resp)
        result = resp["result"]
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    # --- protocolo -------------------------------------------------------

    def test_initialize_negocia_version(self):
        resps = self.session([
            req(1, "initialize", {"protocolVersion": "2024-11-05",
                                  "capabilities": {},
                                  "clientInfo": {"name": "t",
                                                 "version": "0"}}),
            req(2, "initialize", {"protocolVersion": "1999-01-01"}),
            req(3, "initialize", {}),
            req(4, "initialize"),
        ])
        self.assertEqual(resps[0]["result"]["protocolVersion"],
                         "2024-11-05")  # soportada: se devuelve esa
        for resp in resps[1:]:  # desconocida/ausente: la nuestra reciente
            self.assertEqual(resp["result"]["protocolVersion"],
                             "2025-06-18")
            self.assertIn("tools", resp["result"]["capabilities"])
            self.assertEqual(resp["result"]["serverInfo"]["name"],
                             "equipo-programacion-board")

    def test_notificacion_sin_id_no_responde(self):
        resps = self.session([
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "ping"},
            {"jsonrpc": "2.0", "method": "metodo/que/no/existe"},
            {"jsonrpc": "2.0", "method": "tools/call",
             "params": {"name": "board_no_existe", "arguments": {}}},
            req("despues", "ping"),
        ])
        self.assertEqual(len(resps), 1, resps)
        self.assertEqual(resps[0]["id"], "despues")
        self.assertEqual(resps[0]["result"], {})

    def test_id_null_presente_si_responde(self):
        (resp,) = self.session([req(None, "ping")])
        self.assertIn("id", resp)
        self.assertIsNone(resp["id"])
        self.assertEqual(resp["result"], {})

    def test_mensaje_no_objeto_no_tumba(self):
        resps = self.session(
            ["123", '"hola"', "[1, 2]", "null", "true", req(9, "ping")])
        self.assertEqual(len(resps), 6)
        for resp in resps[:5]:
            self.assertEqual(resp["error"]["code"], -32600, resp)
            self.assertIsNone(resp["id"])
            self.assertIn("received_type", resp["error"]["data"])
        self.assertEqual(resps[5]["result"], {})  # sigue vivo

    def test_json_roto_y_campos_invalidos(self):
        resps = self.session([
            "{esto no es json",
            {"id": 1, "method": "ping"},                    # sin jsonrpc
            {"jsonrpc": "1.0", "id": 2, "method": "ping"},  # version mala
            {"jsonrpc": "2.0", "id": 3},                    # sin method
            {"jsonrpc": "2.0", "id": 4, "method": 42},      # method no str
            {"jsonrpc": "2.0", "id": [5], "method": "ping"},  # id invalido
            req(6, "ping", params=[1, 2]),                  # params no obj
            req(7, "resources/list"),                       # no soportado
            req(8, "ping"),
        ])
        codes = [r["error"]["code"] for r in resps[:8]]
        self.assertEqual(codes, [-32700, -32600, -32600, -32600, -32600,
                                 -32600, -32602, -32601])
        self.assertEqual(resps[7]["error"]["data"]["method"],
                         "resources/list")
        self.assertEqual(resps[8]["result"], {})

    def test_tools_list_completo_y_schemas(self):
        (resp,) = self.session([req(1, "tools/list")])
        tools = {t["name"]: t for t in resp["result"]["tools"]}
        self.assertTrue(REQUIRED_TOOLS <= set(tools),
                        REQUIRED_TOOLS - set(tools))
        for tool in tools.values():
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertFalse(schema["additionalProperties"])
            self.assertTrue(tool["description"])
        pub = tools["board_publish"]["inputSchema"]["properties"]
        self.assertEqual(pub["meta"]["type"], "object")
        self.assertEqual(pub["reply_to"]["type"], "integer")
        self.assertIn("namespace", pub)
        self.assertIn("finding", pub["type"]["enum"])

    def test_errores_de_argumentos_estructurados(self):
        casos = [
            ({"arguments": {}}, "name"),                       # sin name
            ({"name": "board_publish", "arguments": [1]}, None),
            ({"name": "board_inventada", "arguments": {}}, None),
            ({"name": "board_inbox", "arguments": {}}, "agent"),
            ({"name": "board_inbox",
              "arguments": {"agent": "ana", "sorpresa": 1}}, None),
            ({"name": "board_publish",
              "arguments": {"author": "ana", "type": "note",
                            "summary": "x", "meta": "no-objeto"}}, "meta"),
            ({"name": "board_publish",
              "arguments": {"author": "ana", "type": "note",
                            "summary": "x", "reply_to": True}},
             "reply_to"),
            ({"name": "board_publish",
              "arguments": {"author": "ana", "type": "inventado",
                            "summary": "x"}}, "type"),
            ({"name": "board_ack",
              "arguments": {"agent": "ana", "seq": 1,
                            "impact": "me-da-igual"}}, "impact"),
            ({"name": "board_reserve",
              "arguments": {"agent": "ana", "files": "a.py",
                            "ttl_min": -5}}, "ttl_min"),
        ]
        resps = self.session([req(i, "tools/call", params)
                              for i, (params, _) in enumerate(casos)])
        for resp, (_, argument) in zip(resps, casos):
            self.assertEqual(resp["error"]["code"], -32602, resp)
            self.assertTrue(resp["error"]["message"])
            if argument:
                self.assertEqual(resp["error"]["data"]["argument"],
                                 argument, resp)
        # nada de lo rechazado llego a la pizarra
        snap = self.structured("board_snapshot", {"json": True})
        self.assertEqual(snap["recent_events"], [])

    def test_error_de_ejecucion_iserror_estructurado(self):
        resp = self.one_call("board_claim",
                             {"task": "no-existe", "agent": "ana"})
        self.assertNotIn("error", resp)  # no es error JSON-RPC
        result = resp["result"]
        self.assertTrue(result["isError"])
        self.assertFalse(result["structuredContent"]["ok"])
        self.assertIn("no existe",
                      result["structuredContent"]["error"]["message"])
        self.assertEqual(result["structuredContent"]["error"]["tool"],
                         "board_claim")

    # --- herramientas de verdad ------------------------------------------

    def test_publish_meta_reply_to_namespace_e_inbox_ack(self):
        q = self.structured("board_publish", {
            "author": "ana", "type": "question", "summary": "¿token?",
            "topics": ["auth"], "namespace": "frente-a",
            "severity": "important"})
        self.assertEqual(q["delivered_to"], ["bob"])
        nota = self.structured("board_publish", {
            "author": "bob", "type": "note", "summary": "respuesta",
            "reply_to": q["seq"], "namespace": "frente-a",
            "meta": {"confianza": "alta", "n": 2}, "to": ["ana"]})
        snap = self.structured("board_snapshot", {"json": True})
        eventos = {e["seq"]: e for e in snap["recent_events"]}
        self.assertEqual(eventos[nota["seq"]]["reply_to"], q["seq"])
        # c06: snapshot no filtra namespace (sin fugas); el publish
        # con namespace se acepto y entrego igual
        self.assertNotIn("namespace", eventos[nota["seq"]])
        meta = eventos[nota["seq"]]["meta"]  # c06: ya parseada
        self.assertEqual(meta["confianza"], "alta")
        self.assertEqual(meta["n"], 2)
        inbox = self.structured("board_inbox", {"agent": "bob"})
        self.assertEqual([i["event_seq"] for i in inbox["items"]],
                         [q["seq"]])
        ack = self.structured("board_ack", {"agent": "bob",
                                            "seq": q["seq"],
                                            "impact": "ajusto"})
        self.assertTrue(ack["ok"])
        digest = self.structured("board_inbox", {"agent": "bob",
                                                 "digest": True})
        self.assertEqual(digest["counts"], {})

    def test_task_claim_heartbeat_reserve_release(self):
        self.structured("board_task", {"id": "t1", "title": "hacer auth",
                                       "files": ["src/auth.py"],
                                       "namespace": "frente-a",
                                       "meta": {"area": "auth"}})
        claim = self.structured("board_claim", {"task": "t1",
                                                "agent": "ana"})
        self.assertEqual(claim["owner"], "ana")
        hb = self.structured("board_heartbeat",
                             {"agent": "ana",
                              "token": claim["lease_token"],
                              "task": "t1"})
        self.assertEqual(hb["leases_renewed"], 1)
        self.structured("board_reserve", {"agent": "ana",
                                          "files": ["src/auth.py"],
                                          "task": "t1", "ttl_min": 30})
        choque = self.one_call("board_reserve",
                               {"agent": "bob", "files": "src/*.py"})
        self.assertTrue(choque["result"]["isError"])
        # Release de tarea viva exige lease (d03 fencing).
        rel = self.structured("board_release",
                              {"agent": "ana", "task": "t1",
                               "lease_token": claim["lease_token"]})
        self.assertEqual(rel["released"], 1)
        self.structured("board_reserve", {"agent": "bob",
                                          "files": "src/*.py"})
        self.structured("board_publish", {
            "author": "ana", "type": "test-result",
            "summary": "suite auth verde", "task": "t1",
            "meta": {"command": "python3 -m unittest",
                     "exit_code": 0, "sha": "abc1234"}})
        self.structured("board_task_status",
                        {"task": "t1", "status": "done", "by": "ana",
                         "lease_token": claim["lease_token"],
                         "evidence": "suite auth verde, exit 0"})
        snap = self.structured("board_snapshot", {"json": True})
        self.assertEqual(snap["tasks"][0]["status"], "done")

    def test_verdict_independiente(self):
        f = self.structured("board_publish", {
            "author": "ana", "type": "finding", "summary": "fuga",
            "meta": {"location": "src/auth.py:10", "scenario": "escenario real del fallo",
                     "evidence": "evidencia real del fallo", "fix": "arreglo real del fallo", "check": "comprobacion real del arreglo"}})
        propio = self.one_call("board_verdict", {
            "seq": f["seq"], "by": "ana", "status": "confirmed",
            "final_severity": "alta", "reason": "yo mismo"})
        self.assertTrue(propio["result"]["isError"])
        ok = self.structured("board_verdict", {
            "seq": f["seq"], "by": "bob", "status": "confirmed",
            "final_severity": "alta", "reason": "reproducido",
            "evidence": "salida del test"})
        self.assertEqual(ok["status"], "verified")
        vista = self.structured("board_snapshot",
                                {"json": True, "findings": True})
        self.assertEqual([d["seq"] for d in vista["findings"]["confirmed"]],
                         [f["seq"]])

    def test_context_next_actions_report(self):
        self.structured("board_task", {"id": "t1", "title": "revisar"})
        claim = self.structured("board_claim", {"task": "t1",
                                                "agent": "ana"})
        self.structured("board_task_status",
                        {"task": "t1", "status": "review", "by": "ana",
                         "lease_token": claim["lease_token"],
                         "evidence": "diff listo para revisar"})
        ctx = self.one_call("board_context", {"agent": "bob",
                                              "task": "t1"})
        self.assertFalse(ctx["result"]["isError"])
        self.assertIn("probar MCP",
                      ctx["result"]["content"][0]["text"])
        acciones = self.structured("board_next_actions")
        self.assertIn({"action": "review", "task": "t1", "owner": "ana",
                       "namespace": None}, acciones["actions"])
        informe = self.structured("board_report")
        self.assertIn("tokens_by_provider", informe)
        self.assertEqual(informe["tasks"]["review"], 1)

    def test_backup(self):
        self.structured("board_publish", {"author": "ana", "type": "note",
                                          "summary": "antes del backup"})
        # 439: el directorio destino debe existir (no se crea)
        os.makedirs(os.path.join(self.dir, "copia"))
        dest = os.path.join(self.dir, "copia", "board.bak")
        info = self.structured("board_backup", {"path": dest})
        self.assertTrue(info["ok"])
        self.assertGreater(info["bytes"], 0)
        con = sqlite3.connect(dest)
        try:
            n = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(n, 1)
        otra = self.one_call("board_backup", {"path": dest})
        self.assertTrue(otra["result"]["isError"])  # no sobrescribe
        self.structured("board_backup", {"path": dest, "overwrite": True})
        misma = self.one_call("board_backup", {"path": self.db})
        self.assertTrue(misma["result"]["isError"])  # ni sobre si misma
        auto = self.structured("board_backup")
        self.assertTrue(auto["path"].startswith(self.db + ".bak-"))
        self.assertTrue(os.path.isfile(auto["path"]))

    def test_sesion_completa_como_cliente_mcp(self):
        resps = self.session([
            req(1, "initialize", {"protocolVersion": "2025-03-26",
                                  "capabilities": {},
                                  "clientInfo": {"name": "cliente",
                                                 "version": "1"}}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            req(2, "tools/list"),
            call(3, "board_publish", {"author": "ana", "type": "note",
                                      "summary": "hola equipo",
                                      "to": "bob"}),
            call(4, "board_inbox", {"agent": "bob"}),
        ])
        self.assertEqual([r["id"] for r in resps], [1, 2, 3, 4])
        self.assertEqual(resps[0]["result"]["protocolVersion"],
                         "2025-03-26")
        self.assertEqual(resps[3]["result"]["structuredContent"]
                         ["items"][0]["summary"], "hola equipo")


    # --- regresion c10-mcp (z27 F1-F6 + z40 linea MCP) ------------------

    def test_wait_no_bloquea_ping(self):
        inicio = time.monotonic()
        resps = self.session([
            call(1, "board_wait", {"agent": "ana", "seconds": 3}),
            req(2, "ping"),
        ])
        # ping responde antes de que acabe la espera de 3 s
        self.assertEqual([r["id"] for r in resps], [2, 1], resps)
        self.assertEqual(resps[0]["result"], {})
        self.assertFalse(resps[1]["result"]["isError"], resps[1])
        self.assertLess(time.monotonic() - inicio, 30)

    def test_wait_cancelado_no_bloquea_ni_responde(self):
        inicio = time.monotonic()
        resps = self.session([
            call(1, "board_wait", {"agent": "ana", "seconds": 60}),
            req(2, "ping"),
            {"jsonrpc": "2.0", "method": "notifications/cancelled",
             "params": {"requestId": 1}},
        ])
        self.assertEqual([r["id"] for r in resps], [2], resps)
        # sin cancelacion la sesion tardaria 60 s de espera
        self.assertLess(time.monotonic() - inicio, 30)

    def test_csv_lista_con_coma_rechazado(self):
        resps = self.session([
            call(1, "board_reserve",
                 {"agent": "ana", "files": ["src/*.{py,js}"]}),
            call(2, "board_publish",
                 {"author": "ana", "type": "note", "summary": "x",
                  "topics": ["uno,dos"]}),
            call(3, "board_reserve",
                 {"agent": "ana", "files": ["src/a.py", "src/b.py"]}),
        ])
        for resp, arg in ((resps[0], "files"), (resps[1], "topics")):
            self.assertEqual(resp["error"]["code"], -32602, resp)
            self.assertEqual(resp["error"]["data"]["argument"], arg)
        self.assertFalse(resps[2]["result"]["isError"], resps[2])
        self.assertEqual(
            sorted(resps[2]["result"]["structuredContent"]["reserved"]),
            ["src/a.py", "src/b.py"])

    def test_backup_no_sobrescribe_sidecars(self):
        centinelas = {}
        for sufijo in ("-wal", "-shm", "-journal",
                       ".board-marker.json"):
            ruta = self.db + sufijo
            with open(ruta, "w", encoding="utf-8") as f:
                f.write("centinela" + sufijo)
            centinelas[ruta] = "centinela" + sufijo
        enlace = os.path.join(self.dir, "enlace-wal")
        os.symlink(self.db + "-wal", enlace)
        destinos = list(centinelas) + [enlace]
        resps = self.session([
            call(i, "board_backup", {"path": d, "overwrite": True})
            for i, d in enumerate(destinos)])
        for resp in resps:
            self.assertTrue(resp["result"]["isError"], resp)
        for ruta, contenido in centinelas.items():
            with open(ruta, encoding="utf-8") as f:
                self.assertEqual(f.read(), contenido)

    def test_notifications_con_id_responden_32601(self):
        resps = self.session([
            req(6, "notifications/cancelled", {"requestId": 99}),
            req(7, "notifications/initialized"),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            req(8, "ping"),
        ])
        self.assertEqual([r["id"] for r in resps], [6, 7, 8])
        self.assertEqual([r["error"]["code"] for r in resps[:2]],
                         [-32601, -32601])
        self.assertEqual(resps[2]["result"], {})

    def test_linea_enorme_rechazada_y_servidor_vivo(self):
        enorme = json.dumps(req(1, "ping", {"x": "A" * 1_100_000}))
        resps = self.session([enorme, req(2, "ping")])
        self.assertEqual(resps[0]["error"]["code"], -32600, resps[0])
        self.assertIsNone(resps[0]["id"])
        self.assertEqual(resps[1]["result"], {})

    def test_salida_enorme_truncado_declarado(self):
        spec = importlib.util.spec_from_file_location("board_mcp_c10",
                                                      MCP)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.MAX_OUTPUT_BYTES = 64  # snapshot real supera 64 bytes
        result = mod.run_board(self.db, "board_snapshot",
                               ["snapshot", "--json", "--full"])
        self.assertTrue(result["isError"], result)
        error = result["structuredContent"]["error"]
        self.assertTrue(error["truncated"])
        self.assertGreater(error["output_bytes"], 64)
        self.assertEqual(error["output_limit"], 64)
        self.assertIn("supera el limite",
                      result["content"][0]["text"])

    def test_schema_refleja_requisitos(self):
        (resp,) = self.session([req(1, "tools/list")])
        tools = {t["name"]: t["inputSchema"]
                 for t in resp["result"]["tools"]}
        self.assertIn("mode", tools["board_init"]["required"])
        files = tools["board_reserve"]["properties"]["files"]
        self.assertEqual(files["minItems"], 1)
        self.assertEqual(files["minLength"], 1)
        self.assertIn("[^,]", files["items"]["pattern"])
        self.assertEqual(
            tools["board_restore"]["properties"]["yes"]["const"], True)
        self.assertEqual(
            tools["board_inbox"]["properties"]["agent"]["minLength"], 1)
        # y la validacion coincide con el schema anunciado
        resps = self.session([
            call(1, "board_init", {"objective": "x"}),
            call(2, "board_reserve", {"agent": "ana", "files": []}),
            call(3, "board_restore",
                 {"path": self.db, "yes": False}),
        ])
        self.assertEqual([r["error"]["code"] for r in resps],
                         [-32602, -32602, -32602], resps)
        self.assertEqual(
            [r["error"]["data"]["argument"] for r in resps],
            ["mode", "files", "yes"])



if __name__ == "__main__":
    unittest.main()

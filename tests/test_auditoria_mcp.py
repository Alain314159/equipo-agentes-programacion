#!/usr/bin/env python3
"""Regresion auditoria Enjambre 2026-12-20, cluster MCP (seq 131-135).

131 EVENT_TYPES sin phase0/contract/integration (crear imposible por
    MCP) -> enums derivados de board.py + test de paridad de enums.
132 Paridad incompleta: faltaban cost/agent-status/reject/remember/
    wait y params de close/init/snapshot/ack-all -> herramientas y
    parametros nuevos + test de paridad CLI-MCP (subcomandos y
    opciones de argparse contra tools/list, con exclusiones
    deliberadas serve/batch/watch).
133 Inyeccion de argumentos posicionales (--help falso exito) y tokens
    de close sin validar tipo -> '--' + '--flag=valor' y validacion
    de tipos/rangos con -32602.
134 JSON-RPC aceptaba NaN/Infinity y surrogates -> -32700/-32602,
    salida siempre JSON valido, servidor vivo.
135 board_backup MCP sin puerta de integridad ni sha, symlink a la
    propia db -> delega en el CLI backup y rechaza destino = db.

Todo por stdio real (subprocess), sin red, pizarras temporales.
"""
import ast
import atexit
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MCP = os.path.join(HERE, "..", "scripts", "board_mcp.py")
BOARD = os.path.join(HERE, "..", "scripts", "board.py")


def _load_mcp_module():
    spec = importlib.util.spec_from_file_location("board_mcp_audit", MCP)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def req(mid, method, params=None):
    msg = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def call(mid, name, arguments=None):
    return req(mid, "tools/call",
               {"name": name, "arguments": arguments or {}})


def _strict_loads(line):
    def reject(name):
        raise ValueError(f"constante no JSON en la salida: {name}")
    return json.loads(line, parse_constant=reject)


class AuditoriaMcpTest(unittest.TestCase):
    # Plantilla una vez por proceso y copia por test, como
    # test_board_mcp (antes: 3 spawns de board.py en cada setUp).
    _template = None

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")
        if AuditoriaMcpTest._template is None:
            tpl_dir = tempfile.mkdtemp()
            atexit.register(shutil.rmtree, tpl_dir, ignore_errors=True)
            tpl = os.path.join(tpl_dir, "board.db")
            for argv in (("init", "--objective", "auditoria MCP",
                          "--mode", "arreglar"),
                         ("agent", "ana", "--role", "exploradora",
                          "--topics", "auth"),
                         ("agent", "bob", "--role", "revisor",
                          "--topics", "auth")):
                r = subprocess.run([sys.executable, BOARD, "--db", tpl,
                                    *argv], capture_output=True, text=True,
                                   timeout=60)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            con = sqlite3.connect(tpl)
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.close()
            AuditoriaMcpTest._template = tpl
        tpl = AuditoriaMcpTest._template
        shutil.copyfile(tpl, self.db)
        marker = tpl + ".board-marker.json"
        if os.path.exists(marker):
            shutil.copyfile(marker, self.db + ".board-marker.json")

    def session(self, messages, db=None):
        """messages: dicts, str crudos o bytes crudos. Devuelve las
        respuestas parseadas en estricto (NaN/Infinity en la salida
        harian fallar el test) y exige servidor sin traceback."""
        lines = []
        for m in messages:
            if isinstance(m, bytes):
                lines.append(m)
            elif isinstance(m, str):
                lines.append(m.encode("utf-8"))
            else:
                lines.append(json.dumps(m).encode("utf-8"))
        r = subprocess.run([sys.executable, MCP, "--db", db or self.db],
                           input=b"\n".join(lines) + b"\n",
                           capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8",
                                                          "replace"))
        self.assertNotIn(b"Traceback", r.stderr)
        return [_strict_loads(ln) for ln in
                r.stdout.decode("utf-8").splitlines() if ln.strip()]

    def one_call(self, name, arguments=None, db=None):
        (resp,) = self.session([call(1, name, arguments)], db=db)
        self.assertEqual(resp["id"], 1)
        return resp

    def structured(self, name, arguments=None, db=None):
        resp = self.one_call(name, arguments, db=db)
        self.assertNotIn("error", resp, resp)
        self.assertFalse(resp["result"]["isError"], resp)
        return resp["result"]["structuredContent"]

    def invalid(self, name, arguments, argument=None):
        resp = self.one_call(name, arguments)
        self.assertEqual(resp["error"]["code"], -32602, resp)
        if argument:
            self.assertEqual(resp["error"]["data"]["argument"], argument,
                             resp)
        return resp

    # --- 131/132: paridad enums y CLI-MCP ------------------------------

    def _board_ast(self):
        with open(BOARD, encoding="utf-8") as f:
            return ast.parse(f.read())

    def test_paridad_enums_con_board_py(self):
        enums = {}
        for node in self._board_ast().body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name) \
                    and isinstance(node.value, (ast.Set, ast.List,
                                                ast.Tuple)):
                items = [e.value for e in node.value.elts
                         if isinstance(e, ast.Constant)
                         and isinstance(e.value, str)]
                if items and len(items) == len(node.value.elts):
                    enums[node.targets[0].id] = set(items)
        (resp,) = self.session([req(1, "tools/list")])
        tools = {t["name"]: t["inputSchema"]["properties"]
                 for t in resp["result"]["tools"]}
        pares = [
            ("EVENT_TYPES", "board_publish", "type"),
            ("SEVERITIES", "board_publish", "severity"),
            ("CONFIDENCES", "board_publish", "confidence"),
            ("MODES", "board_init", "mode"),
            ("LEVELS", "board_init", "level"),
            ("TASK_STATUSES", "board_task_status", "status"),
            ("OUTCOMES", "board_close", "outcome"),
            ("VERDICT_STATUSES", "board_verdict", "status"),
            ("FINAL_SEVERITIES", "board_verdict", "final_severity"),
        ]
        for const, tool, prop in pares:
            self.assertIn(const, enums, f"board.py ya no define {const}")
            if const in ("MODES", "LEVELS"):
                # 643: el CLI normaliza caso/acentos/espacios, asi
                # que el schema no anuncia enum exacto; declara los
                # valores canonicos en la descripcion.
                schema = tools[tool][prop]
                self.assertNotIn("enum", schema)
                for valor in enums[const]:
                    self.assertIn(valor, schema["description"])
                continue
            self.assertEqual(set(tools[tool][prop]["enum"]), enums[const],
                             f"{tool}.{prop} != {const} de board.py")
        for tipo in ("phase0", "contract", "integration"):
            self.assertIn(tipo, tools["board_publish"]["type"]["enum"])

    def test_paridad_subcomandos_y_opciones_cli(self):
        # Subcomandos y argumentos de argparse, leidos del AST de
        # build_parser(): s = sub.add_parser("x"); s.add_argument(...)
        comandos = {}
        actual = None

        def en_orden(node):  # ast.walk es BFS: mezclaria subparsers
            yield node
            for hijo in ast.iter_child_nodes(node):
                yield from en_orden(hijo)

        for node in en_orden(self._board_ast()):
            if not isinstance(node, ast.Call) \
                    or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr == "add_parser" and node.args \
                    and isinstance(node.args[0], ast.Constant):
                actual = node.args[0].value
                comandos.setdefault(actual, set())
            elif node.func.attr == "add_argument" and actual \
                    and node.args \
                    and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                comandos[actual].add(node.args[0].value)
        self.assertGreater(len(comandos), 20, comandos)

        mod = _load_mcp_module()
        (resp,) = self.session([req(1, "tools/list")])
        tools = {t["name"]: set(t["inputSchema"]["properties"])
                 for t in resp["result"]["tools"]}
        # Nombre MCP del parametro cuando difiere del CLI:
        alias = {("heartbeat", "name"): "agent",
                 ("backup", "force"): "overwrite"}
        for cmd, args_cli in comandos.items():
            if cmd in mod.EXCLUDED_CLI_COMMANDS:
                self.assertNotIn("board_" + cmd.replace("-", "_"), tools,
                                 f"{cmd} excluido pero tiene herramienta")
                continue
            tool = "board_" + cmd.replace("-", "_")
            self.assertIn(tool, tools,
                          f"subcomando CLI sin herramienta MCP: {cmd}")
            for arg in args_cli:
                param = alias.get((cmd, arg.lstrip("-")),
                                  arg.lstrip("-").replace("-", "_"))
                self.assertIn(
                    param, tools[tool],
                    f"{tool}: falta parametro para '{arg}' de {cmd}")
        self.assertEqual(set(mod.EXCLUDED_CLI_COMMANDS),
                         {"serve", "batch", "watch"})

    # --- 131: modo crear cerrable por MCP ------------------------------

    def test_crear_phase0_contract_integration_y_close_success(self):
        db = os.path.join(self.dir, "crear.db")
        self.structured("board_init",
                        {"objective": "crear cosa", "mode": "crear"},
                        db=db)
        self.structured("board_agent",
                        {"name": "ana", "role": "constructora"}, db=db)
        self.structured("board_agent",
                        {"name": "lider", "role": "lider"}, db=db)
        self.structured("board_publish", {
            "author": "ana", "type": "phase0", "summary": "fase 0",
            "meta": {"scope": "cosa", "decision": "desde cero",
                     "options": ["reusar X", "desde cero"],
                     "kind": "desde-cero"}}, db=db)
        self.structured("board_publish", {
            "author": "ana", "type": "contract", "summary": "contrato",
            "meta": {"interface": "api", "version": "1",
                     "parties": ["ana"], "breaking": False}}, db=db)
        self.structured("board_publish", {
            "author": "ana", "type": "integration",
            "summary": "integracion",
            "meta": {"branch": "main", "sha": "abc1234",
                     "state": "merged", "merged_sha": "abc1234"}},
            db=db)
        coste = self.structured("board_cost", {
            "task": "-", "input_tokens": 100, "output_tokens": 50,
            "usd": 0.25, "provider": "gemini", "agent": "ana",
            "model": "gemini-x", "phase": "crear"}, db=db)
        self.assertEqual(coste["provider"], "gemini")
        cierre = self.structured("board_close", {
            "outcome": "success", "agent": "lider",
            "provider": "gemini", "input_tokens": 100,
            "output_tokens": 50, "cost_usd": 0.25,
            "report_resultado": "cosa creada",
            "report_evidencia": "phase0+contract+integration",
            "report_pendiente": "nada"}, db=db)
        self.assertEqual(cierre["outcome"], "success")
        self.assertTrue(cierre["success_criteria"]["phase0"])

    # --- 132: herramientas y parametros nuevos -------------------------

    def test_herramientas_nuevas(self):
        self.structured("board_task", {"id": "t1", "title": "tarea"})
        coste = self.structured("board_cost", {
            "task": "t1", "input_tokens": 10, "output_tokens": 5,
            "usd": 0.1, "provider": "gemini", "model": "m",
            "phase": "arreglar"})
        self.assertEqual(coste["gen_ai.usage.total_tokens"], 15)
        self.assertEqual(coste["provider"], "gemini")

        estado = self.structured("board_agent_status",
                                 {"name": "bob", "status": "done"})
        self.assertEqual(estado["status"], "done")
        self.invalid("board_agent_status",
                     {"name": "bob", "status": "zombie"}, "status")
        self.structured("board_agent_status",
                        {"name": "bob", "status": "active"})

        f = self.structured("board_publish", {
            "author": "ana", "type": "finding", "summary": "fuga?",
            "meta": {"location": "x.py:1",
                     "scenario": "escenario real del fallo",
                     "evidence": "evidencia real del fallo",
                     "fix": "arreglo real del fallo",
                     "check": "comprobacion real del arreglo"}})
        rechazo = self.structured("board_reject", {
            "seq": f["seq"], "by": "bob", "reason": "no reproduce",
            "evidence": "corrido sin fallo"})
        self.assertEqual(rechazo["status"], "rejected")

        memoria = os.path.join(self.dir, "memoria.md")
        rec = self.structured("board_remember",
                              {"text": "dato importante",
                               "path": memoria})
        self.assertTrue(rec["ok"])
        with open(memoria, encoding="utf-8") as fh:
            self.assertIn("dato importante", fh.read())

        espera = self.structured("board_wait",
                                 {"agent": "ana", "seconds": 0})
        self.assertTrue(espera.get("timeout") or espera.get("avisos"))

        vista = self.one_call("board_snapshot", {"audit": True})
        self.assertFalse(vista["result"]["isError"], vista)

    def test_ack_all_include_important_e_init_force_new(self):
        aviso = self.structured("board_publish", {
            "author": "ana", "type": "note", "summary": "importante",
            "severity": "important", "to": ["bob"]})
        sin = self.structured("board_ack_all",
                              {"agent": "bob", "impact": "ajusto"})
        self.assertEqual(sin["pending_by_severity"].get("important"), 1)
        con = self.structured("board_ack_all", {
            "agent": "bob", "impact": "ajusto",
            "include_important": True})
        self.assertEqual(con["acked_by_severity"].get("important"), 1)
        inbox = self.structured("board_inbox", {"agent": "bob"})
        self.assertNotIn(aviso["seq"],
                         [i["event_seq"] for i in inbox["items"]])

        self.structured("board_agent",
                        {"name": "lider", "role": "lider"})
        nuevo = self.structured("board_init", {
            "objective": "otro run", "mode": "arreglar",
            "force_new": True, "agent": "lider",
            "reason": "siguiente run de prueba"})
        self.assertTrue(nuevo["ok"])

    def test_close_provider_usd_errors_force(self):
        self.structured("board_publish", {
            "author": "ana", "type": "test-result",
            "summary": "suite verde",
            "meta": {"command": "unittest", "exit_code": 0,
                     "sha": "abc1234"}})
        self.structured("board_agent",
                        {"name": "lider", "role": "lider"})
        cierre = self.structured("board_close", {
            "outcome": "success", "agent": "lider",
            "provider": "gemini",
            "cost_usd": 0.5, "input_tokens": 10, "output_tokens": 5,
            "errors_before": 3, "errors_after": 0,
            "report_resultado": "arreglado",
            "report_evidencia": "suite verde",
            "report_pendiente": "nada"})
        self.assertEqual(cierre["errors_before"], 3)
        self.assertEqual(cierre["errors_after"], 0)
        informe = self.structured("board_report")
        self.assertIn("gemini", informe["tokens_by_provider"])
        # Re-cerrar exige force; con force y reason funciona.
        otra = self.one_call("board_close",
                             {"outcome": "failed", "reason": "x"})
        self.assertTrue(otra["result"]["isError"])
        recierre = self.structured("board_close", {
            "outcome": "failed", "reason": "correccion del cierre",
            "force": True, "agent": "lider"})
        self.assertEqual(recierre["outcome"], "failed")

    # --- 133: inyeccion de argumentos y tipos --------------------------

    def test_posicionales_con_guiones_son_literales(self):
        agente = self.structured("board_agent", {
            "name": "--help", "role": "--status", "topics": "auth"})
        self.assertEqual(agente["agent"], "--help")
        self.assertEqual(agente["status"], "active")
        evento = self.structured("board_publish", {
            "author": "--help", "type": "note", "summary": "--help",
            "detail": "--severity"})
        snap = self.structured("board_snapshot", {"json": True})
        guardado = [e for e in snap["recent_events"]
                    if e["seq"] == evento["seq"]][0]
        self.assertEqual(guardado["summary"], "--help")
        self.assertEqual(guardado["detail"], "--severity")
        self.assertIn("--help",
                      [a["name"] for a in snap["agents"]])
        tarea = self.structured("board_task",
                                {"id": "--help", "title": "--title"})
        self.assertEqual(tarea["task"], "--help")
        claim = self.structured("board_claim",
                                {"task": "--help", "agent": "ana"})
        self.assertEqual(claim["owner"], "ana")
        # Y un --help como nombre no crea falsos exitos en otras tools:
        inbox = self.structured("board_inbox", {"agent": "--help"})
        self.assertIn("items", inbox)

    def test_tipos_y_rangos_invalidos_32602(self):
        casos = [
            ("board_close", {"outcome": "success",
                             "input_tokens": "999"}, "input_tokens"),
            ("board_close", {"outcome": "success",
                             "input_tokens": True}, "input_tokens"),
            ("board_close", {"outcome": "success",
                             "output_tokens": 1.5}, "output_tokens"),
            ("board_close", {"outcome": "success",
                             "input_tokens": -1}, "input_tokens"),
            ("board_close", {"outcome": "success",
                             "input_tokens": 10 ** 20}, "input_tokens"),
            ("board_close", {"outcome": "success",
                             "cost_usd": "0.5"}, "cost_usd"),
            ("board_close", {"outcome": "success",
                             "cost_usd": -1}, "cost_usd"),
            ("board_close", {"outcome": "success",
                             "errors_after": "0"}, "errors_after"),
            ("board_close", {"outcome": "success",
                             "force": "si"}, "force"),
            ("board_cost", {"task": "-", "usd": -0.1}, "usd"),
            ("board_cost", {"task": "-", "input_tokens": False},
             "input_tokens"),
            ("board_reserve", {"agent": "ana", "files": "a.py",
                               "ttl_min": "30"}, "ttl_min"),
            ("board_reserve", {"agent": "ana", "files": "a.py",
                               "ttl_min": 1e308}, "ttl_min"),
            ("board_wait", {"agent": "ana", "seconds": -1}, "seconds"),
            ("board_wait", {"agent": "ana", "seconds": "5"}, "seconds"),
            ("board_wait", {"agent": "ana", "since": 1.5}, "since"),
            ("board_snapshot", {"audit": "si"}, "audit"),
            ("board_ack_all", {"agent": "bob", "impact": "ajusto",
                               "include_important": 1},
             "include_important"),
            ("board_init", {"objective": "x", "force_new": 1},
             "force_new"),
            ("board_publish", {"author": "ana", "type": "note",
                               "summary": "x", "supersedes": 10 ** 30},
             "supersedes"),
        ]
        for tool, args, argument in casos:
            with self.subTest(tool=tool, argument=argument):
                self.invalid(tool, args, argument)
        # Nada de lo rechazado cerro ni registro coste:
        snap = self.structured("board_snapshot", {"json": True})
        self.assertIsNone(snap["run"]["outcome"])

    # --- 134: NaN/Infinity/surrogates/NUL ------------------------------

    def test_json_rpc_estricto_y_servidor_vivo(self):
        resps = self.session([
            '{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
            '{"jsonrpc":"2.0","id":Infinity,"method":"ping"}',
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
            '{"name":"board_reserve","arguments":{"agent":"ana",'
            '"files":"a.py","ttl_min":Infinity}}}',
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":'
            '{"name":"board_reserve","arguments":{"agent":"ana",'
            '"files":"a.py","ttl_min":1e999}}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":'
            '{"name":"board_publish","arguments":{"author":"ana",'
            '"type":"note","summary":"\\ud800"}}}',
            '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":'
            '{"name":"board_publish","arguments":{"author":"ana",'
            '"type":"note","summary":"con\\u0000nul"}}}',
            '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":'
            '{"name":"board_publish","arguments":{"author":"ana",'
            '"type":"note","summary":"x","meta":{"k":"\\udcff"}}}}',
            '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
            b'{"jsonrpc":"2.0","id":6,"method":"ping","params":'
            b'{"x":"\xff"}}',
            req(7, "ping"),
        ])
        codigos = [r["error"]["code"] for r in resps[:-1]]
        self.assertEqual(codigos, [-32700, -32700, -32700, -32700,
                                   -32602, -32602, -32602, -32600,
                                   -32700], resps)
        self.assertEqual([r["id"] for r in resps[4:7]], [3, 4, 5])
        self.assertIsNone(resps[7]["id"])  # id surrogate: no se ecoa
        self.assertEqual(resps[-1]["result"], {})  # sigue vivo
        snap = self.structured("board_snapshot", {"json": True})
        self.assertEqual(snap["recent_events"], [])

    # --- 135: backup delegando en el CLI -------------------------------

    def test_backup_sha_symlink_hardlink_y_corrupta(self):
        self.structured("board_publish", {"author": "ana", "type": "note",
                                          "summary": "antes"})
        dest = os.path.join(self.dir, "copia.db")
        info = self.structured("board_backup", {"path": dest})
        self.assertEqual(info["path"], dest)
        self.assertEqual(info["backup"], dest)
        with open(dest, "rb") as f:
            self.assertEqual(info["sha256"],
                             hashlib.sha256(f.read()).hexdigest())
        self.assertGreater(info["bytes"], 0)
        self.assertIn("counts", info)

        with open(self.db, "rb") as f:
            antes = hashlib.sha256(f.read()).hexdigest()
        enlace = os.path.join(self.dir, "enlace.db")
        os.symlink(self.db, enlace)
        resp = self.one_call("board_backup",
                             {"path": enlace, "overwrite": True})
        self.assertTrue(resp["result"]["isError"], resp)
        duro = os.path.join(self.dir, "duro.db")
        os.link(self.db, duro)
        resp = self.one_call("board_backup",
                             {"path": duro, "force": True})
        self.assertTrue(resp["result"]["isError"], resp)
        with open(self.db, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), antes)
        self.assertTrue(os.path.islink(enlace))

        guiones = os.path.join(self.dir, "--help")
        info = self.structured("board_backup", {"path": guiones})
        self.assertTrue(os.path.isfile(guiones))
        self.assertIn("sha256", info)

        corrupta = os.path.join(self.dir, "corrupta.db")
        with open(corrupta, "wb") as f:
            f.write(b"esto no es sqlite" * 64)
        destino = os.path.join(self.dir, "de-corrupta.db")
        resp = self.one_call("board_backup", {"path": destino},
                             db=corrupta)
        self.assertTrue(resp["result"]["isError"], resp)
        self.assertFalse(os.path.exists(destino))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""fix4-f03 identidad/token: 738/739/743/744/747/748.

Las puertas de e02 cerraban el camino principal; quedaban
transportes/estados sin la misma puerta (restore/backup/
remember sin credencial, entorno heredado en serve/batch,
force-new tras cierre) y dos coberturas parciales (alias
multiletra/combining, escaner solo en publish).
"""
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board_f03", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
import board_mcp  # noqa: E402
import enjambre  # noqa: E402

ENVS = ("ENJAMBRE_AGENT_TOKEN", "ENJAMBRE_BY_TOKEN",
        "ENJAMBRE_LEASE_TOKEN")


class Base(unittest.TestCase):
    def setUp(self):
        for k in ENVS:
            os.environ.pop(k, None)
            self.addCleanup(os.environ.pop, k, None)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "x", "--mode", "auditar")

    def run_cmd(self, *a, db=None):
        return board.run_argv(["--db", db or self.db, *a])

    def ok(self, *a, db=None):
        text, code = self.run_cmd(*a, db=db)
        self.assertEqual(code, 0, f"{a}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *a, db=None):
        text, code = self.run_cmd(*a, db=db)
        self.assertNotEqual(code, 0, f"{a} debio fallar: {text}")
        return text

    def token_board(self):
        lider = self.ok("agent", "lider", "--role", "lider",
                        "--mint-token")["agent_token"]
        ana = self.ok("agent", "ana", "--role", "impl",
                      "--mint-token")["agent_token"]
        return lider, ana

    def finding(self, author, *extra):
        return self.ok(
            "publish", author, "finding", "fallo real aqui",
            "--meta", json.dumps(
                {"location": "a.py:1", "scenario": "s real",
                 "evidence": "e real", "fix": "f real",
                 "check": "c real"}), *extra)


class Alias738(Base):
    def test_multiletra_y_combining(self):
        pares = [("ѥna", "yena"), ("ѯenia", "ksenia"),
                 ("ѱi", "psi"), ("ҥa", "nga"), ("ꝡa", "vya"),
                 ("ʥa", "dʑa"), ("ʪa", "lsa"), ("ʫa", "lza"),
                 ("ȸa", "dba"), ("ȹa", "qpa"), ("ӕa", "æa"),
                 ("ꭡa", "yea"), ("ꭦa", "dza"), ("ꭧa", "tsa"),
                 ("ꙗa", "yaa"), ("ϗa", "kaia"),
                 ("ͣna", "ana"), ("nͣa", "naa"),
                 ("Ꚁna", "dvna"), ("🆏na", "wcna"),
                 ("lossless", "🆩")]
        for alias, target in pares:
            self.assertTrue(board._alias_same(alias, target),
                            (alias, target))
        for a, b in (("lina", "lena"), ("beto", "bito"),
                     ("niño", "nino"), ("ana", "ane")):
            self.assertFalse(board._alias_same(a, b), (a, b))

    def test_verdict_alias_multiletra_bloqueado(self):
        self.ok("agent", "lider", "--role", "lider")
        self.ok("agent", "ksenia", "--role", "impl")
        self.ok("agent", "ѯenia", "--role", "impl")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("agent", "ͣna", "--role", "impl")
        ev = self.finding("ksenia")
        self.bad("verdict", str(ev["seq"]), "--by", "ѯenia",
                 "--status", "confirmed",
                 "--final-severity", "alta",
                 "--reason", "reproducido",
                 "--evidence", "repro real")
        ev2 = self.finding("ana")
        self.bad("verdict", str(ev2["seq"]), "--by", "ͣna",
                 "--status", "confirmed",
                 "--final-severity", "alta",
                 "--reason", "reproducido",
                 "--evidence", "repro real")


class RestoreBackupRemember747(Base):
    def test_backup_restore_sin_credencial_cli_y_mcp(self):
        lider, ana = self.token_board()
        bak = os.path.join(self.dir, "bak.db")
        self.bad("backup", bak)
        self.bad("backup", bak, "--by", "lider")
        self.bad("backup", bak, "--by", "ana", "--by-token", ana)
        self.ok("backup", bak, "--by", "lider",
                "--by-token", lider)
        # --force sobre fichero arbitrario sin firma: intacto
        victima = os.path.join(self.dir, "victima.txt")
        with open(victima, "w") as fh:
            fh.write("no pisar")
        self.bad("backup", victima, "--force")
        with open(victima) as fh:
            self.assertEqual(fh.read(), "no pisar")
        # MCP sin auth no, con by+by_token si
        r = board_mcp.call_tool(self.db, "board_backup",
                                {"path": os.path.join(
                                    self.dir, "m.db")})
        self.assertTrue(r["isError"], r)
        r = board_mcp.call_tool(self.db, "board_backup", {
            "path": os.path.join(self.dir, "m.db"),
            "by": "lider", "by_token": lider})
        self.assertFalse(r["isError"], r)
        # rotar ana: restore sin firma no revive el token viejo
        self.ok("agent", "ana", "--role", "impl",
                "--rotate-token", "--by", "lider",
                "--by-token", lider)
        self.bad("restore", bak, "--yes")
        r = board_mcp.call_tool(self.db, "board_restore",
                                {"path": bak, "yes": True})
        self.assertTrue(r["isError"], r)
        self.bad("publish", "ana", "note", "token viejo",
                 "--agent-token", ana)

    def test_restore_artesanal_no_pisa_pizarra_con_tokens(self):
        lider, _ana = self.token_board()
        otra = os.path.join(self.dir, "evil.db")
        self.ok("init", "--objective", "evil", "--mode",
                "auditar", db=otra)
        evil = self.ok("agent", "evil", "--role", "lider",
                       "--mint-token", db=otra)["agent_token"]
        bak = os.path.join(self.dir, "evil-bak.db")
        self.ok("backup", bak, "--by", "evil",
                "--by-token", evil, db=otra)
        self.bad("restore", bak, "--yes")
        # la credencial del origen no firma sobre el destino
        self.bad("restore", bak, "--yes", "--by", "evil",
                 "--by-token", evil)
        self.ok("publish", "lider", "note", "sigo yo",
                "--agent-token", lider)

    def test_remember_exige_autor_y_ruta_de_lider(self):
        lider, ana = self.token_board()
        mem = os.path.join(self.dir, "mem.md")
        self.bad("remember", "nota real", "--path", mem)
        # agente autenticado no appende a ruta arbitraria
        self.bad("remember", "nota real", "--path", mem,
                 "--by", "ana", "--agent-token", ana)
        r = board_mcp.call_tool(self.db, "board_remember", {
            "text": "nota real", "path": mem})
        self.assertTrue(r["isError"], r)
        self.ok("remember", "nota real", "--path", mem,
                "--by", "lider", "--agent-token", lider)
        self.assertEqual(
            stat.S_IMODE(os.stat(mem).st_mode), 0o600)
        # en la memoria del run anota cualquier autenticado
        db2 = os.path.join(self.dir, "b2.db")
        mem2 = os.path.join(self.dir, "mem2.md")
        self.ok("init", "--objective", "x", "--mode", "auditar",
                "--memory", mem2, db=db2)
        self.ok("agent", "lider", "--role", "lider",
                "--mint-token", db=db2)
        ana2 = self.ok("agent", "ana", "--role", "impl",
                       "--mint-token", db=db2)["agent_token"]
        self.ok("remember", "leccion real", "--by", "ana",
                "--agent-token", ana2, db=db2)
        self.assertEqual(
            stat.S_IMODE(os.stat(mem2).st_mode), 0o600)

    def test_legado_sin_tokens_compat(self):
        self.ok("agent", "lider", "--role", "lider")
        self.ok("agent", "ana", "--role", "impl")
        bak = os.path.join(self.dir, "legado.db")
        self.ok("backup", bak)
        self.ok("restore", bak, "--yes")
        mem = os.path.join(self.dir, "mem.md")
        self.ok("remember", "nota legada", "--path", mem)
        self.assertEqual(
            stat.S_IMODE(os.stat(mem).st_mode), 0o600)


class Escaner748(Base):
    def test_token_en_todos_los_campos(self):
        lider, ana = self.token_board()
        ev = self.finding("ana", "--agent-token", ana)
        self.ok("agent", "beto", "--role", "impl")
        # verdict evidence con salida pegada
        self.bad("verdict", str(ev["seq"]), "--by", "beto",
                 "--status", "confirmed",
                 "--final-severity", "alta",
                 "--reason", "reproducido",
                 "--evidence", f"salida: {ana}")
        # publish topics / meta clave / pegado / partido
        self.bad("publish", "ana", "note", "hola real",
                 "--agent-token", ana, "--topics", ana)
        self.bad("publish", "ana", "note", "hola real",
                 "--agent-token", ana,
                 "--meta", json.dumps({ana: "v"}))
        self.bad("publish", "ana", "note", "hola real",
                 "--agent-token", ana, "--detail", f"x{ana}y")
        self.bad("publish", "ana", "note", "hola real",
                 "--agent-token", ana,
                 "--meta", json.dumps({"a": ana[:32],
                                       "b": ana[32:]}))
        # task detail, nombre de agente = token, remember
        self.bad("task", "t1", "--title", "tarea real",
                 "--detail", ana)
        self.bad("agent", ana, "--role", "impl")
        self.bad("remember", f"nota {ana}", "--path",
                 os.path.join(self.dir, "mem.md"),
                 "--by", "lider", "--agent-token", lider)
        # secreto generico tambien fuera de publish
        self.bad("task", "t2", "--title", "tarea real",
                 "--detail", "ghp_" + "a" * 36)
        # nada de eso llego al snapshot
        snap = self.ok("snapshot", "--json", "--full")
        self.assertNotIn(ana, json.dumps(snap))


class Entorno739(Base):
    def _env_lider(self, lider):
        env = dict(os.environ)
        env["ENJAMBRE_AGENT_TOKEN"] = lider
        env["ENJAMBRE_BY_TOKEN"] = lider
        return env

    def test_batch_no_hereda_entorno_del_proceso(self):
        lider, _ana = self.token_board()
        lines = [
            {"argv": ["publish", "lider", "note",
                      "sin credencial presentada"]},
            {"argv": ["agent", "evil", "--role", "lider",
                      "--mint-token", "--by", "lider"]},
            {"argv": ["publish", "lider", "note", "con cred"],
             "env": {"ENJAMBRE_AGENT_TOKEN": lider}},
        ]
        r = harness.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "board.py"),
             "--db", self.db, "batch"],
            input="\n".join(json.dumps(x) for x in lines) + "\n",
            capture_output=True, text=True,
            env=self._env_lider(lider), timeout=60)
        salidas = [json.loads(x) for x in r.stdout.splitlines()]
        self.assertEqual([x["ok"] for x in salidas],
                         [False, False, True], r.stdout)

    def test_serve_no_hereda_entorno_del_proceso(self):
        lider, _ana = self.token_board()
        sock = os.path.join(self.dir, "s.sock")
        proc = subprocess.Popen(
            [sys.executable,
             os.path.join(ROOT, "scripts", "board.py"),
             "--db", self.db, "serve", "--socket", sock],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=self._env_lider(lider))
        self.addCleanup(proc.terminate)
        self.assertIn('"ok": true', proc.stdout.readline())

        def raw(req):
            with socket.socket(socket.AF_UNIX) as sk:
                sk.settimeout(10)
                sk.connect(sock)
                sk.sendall((json.dumps(req) + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    data += sk.recv(65536)
            return json.loads(data)

        self.assertFalse(raw({"argv": [
            "publish", "lider", "note", "secuestro"]})["ok"])
        self.assertFalse(raw({"argv": [
            "agent", "evil", "--role", "lider", "--mint-token",
            "--by", "lider"]})["ok"])
        self.assertTrue(raw({
            "argv": ["publish", "lider", "note", "con cred"],
            "env": {"ENJAMBRE_AGENT_TOKEN": lider}})["ok"])
        # el cliente socket presenta su entorno exportado
        r = harness.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "board.py"),
             "--socket", sock, "publish", "lider", "note",
             "cliente con env"],
            capture_output=True, text=True,
            env=self._env_lider(lider), timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        env_sin = dict(os.environ)
        for k in ENVS:
            env_sin.pop(k, None)
        r = harness.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "board.py"),
             "--socket", sock, "publish", "lider", "note",
             "cliente sin env"],
            capture_output=True, text=True, env=env_sin,
            timeout=60)
        self.assertNotEqual(r.returncode, 0, r.stdout)


class ForceNew743(Base):
    def test_force_new_tras_cierre_exige_firma(self):
        lider, _ana = self.token_board()
        self.ok("close", "--outcome", "failed",
                "--reason", "cierre de prueba",
                "--agent", "lider", "--agent-token", lider)
        args = ("init", "--objective", "secuestrado",
                "--mode", "auditar", "--force-new")
        self.bad(*args)
        self.bad(*args, "--agent", "lider",
                 "--reason", "run nuevo real")
        self.ok("init", "--objective", "nuevo", "--mode",
                "auditar", "--force-new", "--agent", "lider",
                "--reason", "run nuevo real",
                "--agent-token", lider)

    def test_force_new_legado_tras_cierre_firmado_por_nombre(self):
        self.ok("agent", "lider", "--role", "lider")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("close", "--outcome", "failed",
                "--reason", "cierre de prueba",
                "--agent", "lider")
        self.bad("init", "--objective", "otro", "--mode",
                 "auditar", "--force-new")
        self.ok("init", "--objective", "otro", "--mode",
                "auditar", "--force-new", "--agent", "lider",
                "--reason", "run nuevo real")


class Bwrap744(Base):
    def test_env_extra_y_heredar_sin_secretos_en_argv(self):
        for kw in ({"env_extra": {"ENJAMBRE_AGENT_TOKEN": "x"}},
                   {"env_extra": {"api_token": "x"}},
                   {"env_extra": {"MY_SECRET": "x"}},
                   {"heredar_env": ("MY_SECRET",)},
                   {"heredar_env": ("api_key",)}):
            with self.assertRaises(SystemExit, msg=str(kw)):
                enjambre.comando_solo_lectura(
                    ["true"], lectura=(), red=True, **kw)
        cmd = enjambre.comando_solo_lectura(
            ["true"], lectura=(), red=True,
            env_extra={"MODO": "lab"})
        self.assertIn("MODO", cmd)
        self.assertIn("lab", cmd)


if __name__ == "__main__":
    unittest.main()

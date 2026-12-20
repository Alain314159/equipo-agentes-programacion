#!/usr/bin/env python3
"""fix3-e02 identidad-token: 606/607/608/610/612/603/615/500.

La puerta exige credencial del actor tambien al crear/promover/
acuñar: auto-promocion a lider, mint sobre legado e init
--force-new ya no aceptan el nombre sin token en pizarra con
tokens; legado sin tokens sigue funcionando (bootstrap y flujo
manual), salvo promocion a lider habiendo lider.
"""
import importlib.util
import io
import json
import os
import stat
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board_e02", os.path.join(ROOT, "scripts", "board.py"))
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

    def run_cmd(self, *a):
        return board.run_argv(["--db", self.db, *a])

    def ok(self, *a):
        text, code = self.run_cmd(*a)
        self.assertEqual(code, 0, f"{a}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *a):
        text, code = self.run_cmd(*a)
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

    def verdict(self, seq, by, *extra):
        return ("verdict", str(seq), "--by", by, "--status",
                "confirmed", "--final-severity", "alta",
                "--reason", "reproducido", "--evidence",
                "repro real", *extra)


class Promocion606(Base):
    def test_auto_promocion_en_pizarra_con_tokens(self):
        lider, ana = self.token_board()
        beto = self.ok("agent", "beto", "--role", "impl",
                       "--mint-token")["agent_token"]
        # nuevo role=lider sin credencial de lider
        self.bad("agent", "evil", "--role", "lider", "--mint-token")
        self.bad("agent", "evil", "--role", "lider",
                 "--by", "lider")  # nombrar al lider no basta
        self.bad("agent", "evil", "--role", "lider",
                 "--by", "ana", "--by-token", ana)
        # re-registro a lider con el token propio
        self.bad("agent", "beto", "--role", "lider",
                 "--agent-token", beto)
        self.bad("agent", "beto", "--role", "lider",
                 "--by", "beto", "--agent-token", beto)
        # con lider autenticado si
        self.ok("agent", "evil", "--role", "lider",
                "--by", "lider", "--by-token", lider)
        # y por entorno (615)
        os.environ["ENJAMBRE_BY_TOKEN"] = lider
        self.ok("agent", "beto", "--role", "lider", "--by", "lider")

    def test_nombre_lider_libre_con_coordinador(self):
        coord = self.ok("agent", "coord", "--role", "lider",
                        "--mint-token")["agent_token"]
        self.bad("agent", "lider", "--role", "agente",
                 "--mint-token")
        self.bad("agent", "coordinador", "--role", "agente")
        self.ok("agent", "lider", "--role", "agente",
                "--by", "coord", "--by-token", coord)

    def test_bootstrap_solo_sin_tokens(self):
        # tokens sin lider: nadie se auto-promueve
        self.ok("agent", "ana", "--role", "impl", "--mint-token")
        self.bad("agent", "evil", "--role", "lider", "--mint-token")

    def test_legado_sin_tokens_compat(self):
        # primer lider libre en legado; despues promocion exige
        # --by lider (nombre, sin token que presentar)
        self.ok("agent", "ana", "--role", "impl")
        self.ok("agent", "lider", "--role", "lider")
        self.bad("agent", "evil", "--role", "lider")
        self.bad("agent", "evil", "--role", "lider", "--by", "ana")
        self.ok("agent", "evil", "--role", "lider", "--by", "lider")
        # flujo manual legado intacto
        self.ok("publish", "ana", "note", "hola real")
        self.ok("inbox", "ana")
        self.ok("wait", "ana", "--seconds", "0")


class Mint607(Base):
    def test_mint_sobre_legado_exige_by_token(self):
        lider, _ana = self.token_board()
        self.ok("agent", "clara", "--role", "impl")  # legada
        self.ok("agent", "dora", "--role", "impl")
        self.bad("agent", "clara", "--role", "impl",
                 "--mint-token", "--by", "lider")
        import hashlib
        h = hashlib.sha256(b"token-conocido").hexdigest()
        self.bad("agent", "dora", "--role", "impl",
                 "--token-hash", h, "--by", "lider")
        self.bad("agent", "clara", "--role", "impl",
                 "--mint-token", "--by", "clara")
        r = self.ok("agent", "clara", "--role", "impl",
                    "--mint-token", "--by", "lider",
                    "--by-token", lider)
        self.ok("publish", "clara", "note", "ya con token",
                "--agent-token", r["agent_token"])


class Init608(Base):
    def test_force_new_exige_credencial_lider(self):
        lider, _ana = self.token_board()
        args = ("init", "--objective", "secuestrado", "--mode",
                "auditar", "--force-new", "--agent", "lider",
                "--reason", "motivo real de cambio")
        self.bad(*args)
        self.bad(*args, "--agent-token", "malo")
        self.ok(*args, "--agent-token", lider)

    def test_force_new_legado_y_mcp(self):
        self.ok("agent", "lider", "--role", "lider")
        self.ok("init", "--objective", "otro", "--mode", "auditar",
                "--force-new", "--agent", "lider",
                "--reason", "motivo real de cambio")
        # MCP: board_init expone agent_token y lo exige
        lider = self.ok("agent", "ana", "--role", "impl",
                        "--mint-token")
        # lider legado sin hash en pizarra con tokens: no basta
        r = board_mcp.call_tool(self.db, "board_init", {
            "objective": "secuestro mcp", "mode": "auditar",
            "force_new": True, "agent": "lider",
            "reason": "motivo real de cambio"})
        self.assertTrue(r["isError"], r)
        # el lider acuña su token (migracion) y ya puede
        tok = self.ok("agent", "lider", "--role", "lider",
                      "--mint-token", "--by", "lider")["agent_token"]
        r = board_mcp.call_tool(self.db, "board_init", {
            "objective": "secuestro mcp", "mode": "auditar",
            "force_new": True, "agent": "lider",
            "reason": "motivo real de cambio"})
        self.assertTrue(r["isError"], r)
        r = board_mcp.call_tool(self.db, "board_init", {
            "objective": "nuevo run", "mode": "auditar",
            "force_new": True, "agent": "lider",
            "reason": "motivo real de cambio",
            "agent_token": tok})
        self.assertFalse(r["isError"], r)


class Alias610(Base):
    def test_esqueleto_fail_closed(self):
        pares = [("¡ider", "lider"), ("an¡", "ana"),
                 ("¿na", "ana"), ("«na", "ana"),
                 ("Ꜳna", "aana"), ("Ꜵna", "aona"),
                 ("Ꜷna", "auna"), ("Ꜹna", "avna"),
                 ("Ꜽna", "ayna"), ("🆎na", "abna"),
                 ("ʣana", "dzana"), ("ʦana", "tsana"),
                 ("ʧana", "tʃana"), ("ʨana", "tɕana"),
                 ("ʤana", "dʒana"), ("ŉana", "nana"),
                 ("uuanda", "wanda"), ("a🏽na", "ana"),
                 ("ѓana", "gana"), ("юana", "yuana"),
                 ("яana", "yaana")]
        for alias, target in pares:
            self.assertTrue(board._independence_same(alias, target),
                            (alias, target))
        self.assertFalse(board.is_lead(
            {"name": "¡ider", "role": "lead"}))
        # sin colisiones nuevas entre nombres legitimos
        for a, b in (("lina", "lena"), ("beto", "bito"),
                     ("niño", "nino"), ("ana", "ane")):
            self.assertFalse(board._alias_same(a, b), (a, b))

    def test_verdict_alias_expansion_bloqueado(self):
        self.ok("agent", "lider", "--role", "lider")
        self.ok("agent", "Ꜳna", "--role", "impl")
        self.ok("agent", "aana", "--role", "impl")
        self.ok("agent", "wanda", "--role", "impl")
        self.ok("agent", "uuanda", "--role", "impl")
        ev = self.finding("Ꜳna")
        self.bad(*self.verdict(ev["seq"], "aana"))
        ev2 = self.finding("wanda")
        self.bad(*self.verdict(ev2["seq"], "uuanda"))


class Wait612(Base):
    def test_wait_exige_token_cli_y_mcp(self):
        lider, ana = self.token_board()
        self.ok("publish", "lider", "note", "aviso importante",
                "--severity", "important", "--to", "ana",
                "--agent-token", lider)
        self.bad("wait", "ana", "--seconds", "0")
        r = self.ok("wait", "ana", "--seconds", "0",
                    "--agent-token", ana)
        self.assertTrue(r["avisos"])
        r = board_mcp.call_tool(self.db, "board_wait",
                                {"agent": "ana", "seconds": 0})
        self.assertTrue(r["isError"], r)
        r = board_mcp.call_tool(self.db, "board_wait", {
            "agent": "ana", "seconds": 0, "agent_token": ana})
        self.assertFalse(r["isError"], r)


class Permisos603(Base):
    def test_db_y_backup_0600(self):
        self.assertEqual(
            stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(self.db + suffix):
                self.assertEqual(stat.S_IMODE(
                    os.stat(self.db + suffix).st_mode), 0o600)
        os.chmod(self.db, 0o644)
        self.ok("snapshot", "--json")  # apertura RW repara a 0600
        self.assertEqual(
            stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
        dest = os.path.join(self.dir, "backup.db")
        self.ok("backup", dest)
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o600)


class Argv615(Base):
    def test_mcp_token_fuera_de_argv(self):
        lider, ana = self.token_board()
        capturado = {}

        class FakeProc:
            returncode = 0

            def __init__(self, argv, **kw):
                capturado["argv"] = argv
                capturado["env"] = kw.get("env") or {}
                self.stdout = io.BytesIO(b'{"ok": true}')
                self.stderr = io.BytesIO(b"")

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

        real = board_mcp.subprocess.Popen
        board_mcp.subprocess.Popen = FakeProc
        try:
            board_mcp.call_tool(self.db, "board_agent", {
                "name": "clara", "role": "impl", "by": "lider",
                "mint_token": True, "by_token": lider,
                "agent_token": ana})
        finally:
            board_mcp.subprocess.Popen = real
        argv = " ".join(capturado["argv"])
        self.assertNotIn(lider, argv)
        self.assertNotIn(ana, argv)
        self.assertEqual(capturado["env"]["ENJAMBRE_BY_TOKEN"],
                         lider)
        self.assertEqual(capturado["env"]["ENJAMBRE_AGENT_TOKEN"],
                         ana)

    def test_launch_coordinador_no_primero_y_brief(self):
        plan = {"objective": "x", "mode": "auditar",
                "level": "estandar", "coordinator": "lider",
                "agents": [{"name": "ana"},
                           {"name": "jefa", "role": "lider"},
                           {"name": "lider"}],
                # e05/600: todo agente lanzado reclama una tarea
                "tasks": [{"id": "t1", "agent": "ana",
                           "kind": "audit", "files": ["x.py"],
                           "dentro": "d", "fuera": "f",
                           "contrato": "c", "evidencia": "e",
                           "parada": "p"},
                          {"id": "t2", "agent": "jefa",
                           "kind": "audit", "files": ["y.py"],
                           "dentro": "d", "fuera": "f",
                           "contrato": "c", "evidencia": "e",
                           "parada": "p"},
                          {"id": "t3", "agent": "lider",
                           "kind": "audit", "files": ["z.py"],
                           "dentro": "d", "fuera": "f",
                           "contrato": "c", "evidencia": "e",
                           "parada": "p"}]}
        m = enjambre.launch(plan, os.path.join(self.dir, "l.db"),
                            os.path.join(self.dir, "briefs"))
        with open(m["briefs"]["ana"], encoding="utf-8") as fh:
            brief = fh.read()
        self.assertNotIn("--by-token", brief)
        self.assertNotIn("--lease-token", brief)
        self.assertIn("ENJAMBRE_LEASE_TOKEN", brief)


class Excepcion500(Base):
    def approval(self, author, scope, *extra, dias=30):
        exp = (datetime.now(timezone.utc)
               + timedelta(days=dias)).date().isoformat()
        return ("publish", author, "approval",
                "excepcion anti-alias revisada",
                "--meta", json.dumps(
                    {"scope": scope, "hash": "a1b2c3d4e5f6",
                     "expires": exp}), *extra)

    def test_dara_clara_y_ana1_ana_con_aprobacion_lider(self):
        lider, _ana = self.token_board()
        for name in ("clara", "dara", "ana1"):
            self.ok("agent", name, "--role", "impl")
        ev = self.finding("clara")
        self.bad(*self.verdict(ev["seq"], "dara"))
        # un no-lider no declara la excepcion
        self.bad(*self.approval("dara", "independence:clara:dara"))
        # lider autenticado si (ana tiene token, clara/dara no)
        self.ok(*self.approval("lider", "independence:clara:dara",
                               "--agent-token", lider))
        self.ok(*self.verdict(ev["seq"], "dara"))
        ev2 = self.finding("ana", "--agent-token", _ana)
        self.bad(*self.verdict(ev2["seq"], "ana1"))
        self.ok(*self.approval("lider", "independence:ana:ana1",
                               "--agent-token", lider))
        self.ok(*self.verdict(ev2["seq"], "ana1"))

    def test_excepcion_caducada_o_de_la_pareja_no_vale(self):
        self.ok("agent", "clara", "--role", "lider")
        self.ok("agent", "dara", "--role", "impl")
        # e04/571: alta por lider acuna token; publicar como
        # lider exige presentarlo
        lider_tok = self.ok("agent", "lider", "--role", "lider",
                            "--by", "clara")["agent_token"]
        ev = self.finding("clara")
        # clara es de la pareja: no se aprueba a si misma
        self.bad(*self.approval("clara", "independence:clara:dara"))
        # caducada no exime
        self.ok(*self.approval("lider", "independence:clara:dara",
                               "--agent-token", lider_tok, dias=-1))
        self.bad(*self.verdict(ev["seq"], "dara"))
        # pareja que no colisiona no necesita excepcion
        self.bad(*self.approval("lider", "independence:dara:lider",
                                "--agent-token", lider_tok))


if __name__ == "__main__":
    unittest.main()

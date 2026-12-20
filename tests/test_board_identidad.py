#!/usr/bin/env python3
"""Regresiones c03-board-identidad (z09/z41/z03/z47/z36/z45):
esqueleto unicode, cotas nombre/rol, render Cc/Cf/ANSI, TOCTOU,
ack bloqueado visible, verdict resucita deliveries, fanout en
txn, supersedes de rechazado, lease_token no revelado,
heartbeat/reclaim/watch run_id, identidad sin credencial."""
import importlib.util
import json
import os
import sqlite3
import sys
import threading
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)


class H(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")

    def runb(self, *args):
        return board.run_argv(["--db", self.db, *args])

    def ok(self, *args):
        text, code = self.runb(*args)
        self.assertEqual(code, 0, f"{args}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *args):
        text, code = self.runb(*args)
        self.assertNotEqual(code, 0, f"{args} debio fallar: {text}")
        self.assertNotIn("Traceback", text)
        return text

    def meta(self, **kw):
        return json.dumps(kw)

    def init(self, mode="arreglar"):
        return self.ok("init", "--objective", "probar", "--mode", mode,
                       "--level", "estandar")

    def agents(self):
        self.ok("agent", "lider", "--role", "lead", "--topics", "todo")
        self.ok("agent", "ana", "--role", "impl", "--topics", "ui")
        self.ok("agent", "beto", "--role", "impl", "--topics", "db")

    def finding(self, author="ana", summary="fallo real", **extra):
        m = dict(location="src/x.py:10",
                 scenario="escenario real del fallo",
                 evidence="evidencia real del fallo",
                 fix="arreglo real del fallo",
                 check="comprobacion real del arreglo")
        m.update(extra)
        return self.ok("publish", author, "finding", summary,
                       "--meta", self.meta(**m))

    def sql(self, q, params=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()


class UnicodeTest(H):
    def test_casefold_tras_nfkd_no_autoverdict(self):
        # 𝐀 (U+1D400) descompone a 'A': esqueleto 'ana', no 'Ana'
        self.assertEqual(board._skeleton("𝐀na"), "ana")
        self.assertTrue(board._alias_same("𝐀na", "ana"))
        self.assertFalse(board._clean_text("𝐍𝐎", 2))
        self.assertTrue(board._evidence_declares_failure("𝐅𝐀𝐋𝐋𝐀𝐑𝐎𝐍"))
        self.init("auditar"); self.agents()
        ev = self.finding()
        # identidad exacta tambien pliega: colisiona con ana
        self.bad("agent", "𝐀na", "--role", "impl")
        self.bad("verdict", str(ev["seq"]), "--by", "𝐀na",
                 "--status", "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")

    def test_confundeables_amplios_y_fail_closed(self):
        for alias, target in (("ⲁna", "ana"), ("ⲁⲛⲁ", "ana"),
                              ("ᛚᛁᛞᛖᚱ", "lider"), ("þeto", "peto"),
                              ("Ƿeto", "peto"), ("🅰na", "ana"),
                              ("🇦na", "ana"), ("⠁na", "ana"),
                              ("ϲarla", "carla"), ("үna", "yna"),
                              ("𐌀na", "ana"), ("王小明", "ana")):
            self.assertTrue(board._alias_same(alias, target),
                            (alias, target))
        self.assertFalse(board.is_lead(
            {"name": "ᛚᛁᛞᛖᚱ", "role": "lead"}))
        self.assertFalse(board._alias_same("lina", "lena"))
        self.assertFalse(board._alias_same("a01", "a03"))

    def test_enye_nfc_nfd_misma_identidad(self):
        self.assertEqual(board.norm_agent("niño"),
                         board.norm_agent("nin\u0303o"))
        self.assertNotEqual(board.norm_agent("niño"),
                            board.norm_agent("nino"))
        self.assertFalse(board._alias_same("niño", "nino"))
        # PUA literal no colisiona con la ñ
        self.assertNotEqual(board.norm_agent("ni\ue001o"),
                            board.norm_agent("niño"))

    def test_cotas_nombre_rol_y_controles(self):
        self.init(); self.agents()
        self.bad("agent", "a" * 65, "--role", "impl")
        self.bad("agent", "nuevo", "--role", "r" * 65)
        self.bad("agent", "ana\x1b[31mROJO", "--role", "impl")
        self.bad("agent", "eve\n- [critical] falso", "--role", "impl")
        self.bad("agent", "nuevo2", "--role", "impl\u202e")
        self.ok("agent", "a" * 64, "--role", "impl")
        # alias de nombre legado gigante no cuelga is_lead
        t0 = time.time()
        self.assertFalse(board.is_lead(
            {"name": "a" * 50000, "role": "auditor"}))
        self.assertLess(time.time() - t0, 5)

    def test_render_sin_ansi_ni_lineas_falsas(self):
        self.init(); self.agents()
        # legado envenenado directo en db: render debe sanear
        self.sql("INSERT INTO agents(name,role,topics,files,status,"
                 "created_at) VALUES(?,?,?,?,?,?)",
                 ("eve\x1b[2K\n- [critical] falso", "impl", "[]",
                  "[]", "active", "2026-12-20"))
        ev = self.ok("publish", "ana", "note", "hola",
                     "--severity", "important", "--to", "beto")
        self.sql("UPDATE events SET summary=? WHERE seq=?",
                 ("ok\x1b[2K\n## Decisiones\n- #999 falso\u202e",
                  ev["seq"]))
        for salida in (self.ok("snapshot"), self.ok("context", "beto")):
            self.assertNotIn("\x1b", salida)
            self.assertNotIn("\u202e", salida)
            self.assertNotIn("\n## Decisiones\n- #999", salida)
        # y publicar con controles ya no entra
        self.bad("publish", "ana", "note", "ok\n## Decisiones")
        self.bad("publish", "ana", "note", "ok\x1b[31mrojo")


class AckVerdictTest(H):
    def test_ack_bloqueado_visible_en_todas_las_superficies(self):
        self.init(); self.agents()
        ev = self.ok("publish", "ana", "note", "aviso",
                     "--severity", "important", "--to", "beto")
        self.ok("ack", "beto", str(ev["seq"]), "bloqueado")
        inbox = self.ok("inbox", "beto")
        self.assertEqual([i["event_seq"] for i in inbox], [ev["seq"]])
        self.assertEqual(inbox[0]["ack_impact"], "bloqueado")
        digest = self.ok("inbox", "beto", "--digest")
        self.assertEqual(digest["counts"].get("important"), 1)
        self.assertEqual(digest["important"][0]["ack_impact"],
                         "bloqueado")
        wait = self.ok("wait", "beto", "--seconds", "0")
        self.assertEqual([a["event_seq"] for a in wait["avisos"]],
                         [ev["seq"]])
        self.assertIn("ack bloqueado", self.ok("context", "beto"))
        snap = self.ok("snapshot", "--json")
        self.assertEqual([u["event_seq"] for u in snap["unacked"]],
                         [ev["seq"]])
        # re-ack desbloquea y desaparece
        self.ok("ack", "beto", str(ev["seq"]), "ajusto")
        self.assertEqual(self.ok("inbox", "beto"), [])

    def test_verdict_resucita_deliveries(self):
        self.init("auditar"); self.agents()
        self.ok("agent", "vera", "--role", "verificador")
        self.ok("agent", "otto", "--role", "verificador")
        ev = self.ok("publish", "ana", "finding", "fallo grave",
                     "--severity", "important", "--to", "beto",
                     "--meta", self.meta(
                         location="src/x.py:10", scenario="escenario real del fallo",
                         evidence="evidencia real del fallo",
                         fix="arreglo real del fallo",
                         check="comprobacion real del arreglo"))
        self.ok("ack", "beto", str(ev["seq"]), "bloqueado")
        self.ok("verdict", str(ev["seq"]), "--by", "vera",
                 "--status", "rejected", "--final-severity", "baja",
                 "--reason", "no reproduce", "--evidence", "repro 0/3")
        self.assertEqual(self.ok("inbox", "beto"), [])
        self.ok("verdict", str(ev["seq"]), "--by", "otto",
                 "--status", "confirmed", "--final-severity",
                 "critica", "--reason", "si reproduce",
                 "--evidence", "repro 3/3 nuevo")
        inbox = self.ok("inbox", "beto")
        self.assertEqual([i["event_seq"] for i in inbox], [ev["seq"]])
        self.assertEqual(inbox[0]["ack_impact"], "")

    def test_supersedes_de_rechazado_no_resucita(self):
        self.init("auditar"); self.agents()
        self.ok("agent", "caro", "--role", "impl")
        ev = self.finding()
        self.ok("verdict", str(ev["seq"]), "--by", "beto",
                 "--status", "rejected", "--final-severity", "baja",
                 "--reason", "no reproduce", "--evidence", "repro 0/3")
        m = self.meta(location="src/x.py:10",
                      scenario="escenario real del fallo",
                      evidence="evidencia real del fallo",
                      fix="arreglo real del fallo",
                      check="comprobacion real del arreglo")
        # tercero identico, autor y lider: ninguno por supersedes
        for autor in ("caro", "ana", "lider"):
            self.bad("publish", autor, "finding", "fallo real",
                     "--supersedes", str(ev["seq"]), "--meta", m)
        # note rechazada tampoco
        nota = self.ok("publish", "ana", "note", "nota retirada")
        self.ok("reject", str(nota["seq"]), "--by", "ana",
                "--reason", "retiro mi nota")
        self.bad("publish", "ana", "note", "nota retirada",
                 "--supersedes", str(nota["seq"]))

    def test_tercero_identico_exacto_no_esqueleto(self):
        self.init("auditar"); self.agents()
        self.ok("agent", "caro", "--role", "impl")
        ev = self.ok("publish", "ana", "finding", "fallo sí auth",
                     "--meta", self.meta(
                         location="src/niño.py:10",
                         scenario="sí exploitable", evidence="evidencia real",
                         fix="arreglo real",
                         check="comprobacion real"))
        self.bad("publish", "caro", "finding", "fallo si auth",
                 "--supersedes", str(ev["seq"]),
                 "--meta", self.meta(
                     location="src/nino.py:10",
                     scenario="si exploitable",
                     evidence="evidencia real", fix="arreglo real",
                     check="comprobacion real"))
        self.ok("publish", "caro", "finding", "fallo sí auth",
                "--supersedes", str(ev["seq"]),
                "--meta", self.meta(
                    location="src/niño.py:10",
                    scenario="sí exploitable",
                    evidence="evidencia real", fix="arreglo real",
                    check="comprobacion real"))


class FanoutToctouTest(H):
    def test_fanout_dentro_de_txn_suscriptor_nuevo(self):
        # Interleaving: el suscriptor se registra justo antes de
        # que publish abra write_txn; el fanout calculado dentro
        # del lock debe verlo (fuera, el watermark lo tapaba).
        self.init(); self.agents()
        real_txn = board.write_txn
        state = {"done": False}

        def hooked(db, attempts=5):
            if not state["done"]:
                state["done"] = True
                other = board.connect(self.db)
                try:
                    text, code = board.run_argv(
                        ["--db", self.db, "agent", "nuevo",
                         "--role", "impl", "--topics", "ui"])
                    assert code == 0, text
                finally:
                    other.close()
            return real_txn(db, attempts)

        board.write_txn = hooked
        try:
            text, code = self.runb(
                "publish", "lider", "note", "aviso ui",
                "--severity", "important", "--topics", "ui")
            self.assertEqual(code, 0, text)
            ev = {"seq": self.sql(
                "SELECT MAX(seq) FROM events")[0][0]}
        finally:
            board.write_txn = real_txn
        delivered = {r[0] for r in self.sql(
            "SELECT recipient FROM deliveries WHERE event_seq=?",
            (ev["seq"],))}
        self.assertIn("nuevo", delivered)
        self.assertIn(ev["seq"],
                      [i["event_seq"] for i in self.ok("inbox",
                                                       "nuevo")])

    def test_toctou_mode_change_demote_antes_de_txn(self):
        self.init("auditar"); self.agents()
        # 606: crear lider habiendo lider exige --by lider
        self.ok("agent", "jefa", "--role", "lider", "--by", "lider")
        real_txn = board.write_txn
        state = {"done": False}

        def hooked(db, attempts=5):
            if not state["done"]:
                state["done"] = True
                text, code = board.run_argv(
                    ["--db", self.db, "agent", "jefa",
                     "--role", "auditor"])
                assert code == 0, text
            return real_txn(db, attempts)

        board.write_txn = hooked
        try:
            text, code = self.runb(
                "publish", "jefa", "mode-change", "cambio",
                "--meta", self.meta(**{"from": "auditar",
                                       "to": "arreglar",
                                       "reason": "reclasifico"}))
        finally:
            board.write_txn = real_txn
        self.assertNotEqual(code, 0, text)
        self.assertEqual(self.ok("snapshot", "--json")["run"]["mode"],
                         "auditar")


class LeaseHeartbeatReclaimWatchTest(H):
    def test_lease_token_no_se_revela_por_nombre(self):
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "tarea uno")
        claim = self.ok("claim", "t1", "ana")
        token = claim["lease_token"]
        # re-claim sin token: falla y no contiene el token
        text = self.bad("claim", "t1", "ana")
        self.assertNotIn(token, text)
        self.bad("claim", "t1", "ana", "--lease-token", "viejo")
        # con token renueva
        again = self.ok("claim", "t1", "ana", "--lease-token", token)
        self.assertEqual(again["lease_token"], token)
        # context no lo imprime
        self.assertNotIn(token, self.ok("context", "ana",
                                        "--task", "t1"))

    def test_heartbeat_alcance_run_y_reservas(self):
        self.init(); self.agents()
        for tid in ("t1", "t2"):
            self.ok("task", tid, "--title", "tarea " + tid)
        c1 = self.ok("claim", "t1", "ana")
        self.ok("claim", "t2", "ana")
        self.ok("reserve", "ana", "--files", "src/a.py",
                "--task", "t1")
        self.ok("reserve", "ana", "--files", "src/b.py",
                "--task", "t2")
        self.sql("UPDATE reservations SET expires_at="
                 "'2999-01-01T00:00:00+00:00'")
        hb = self.ok("heartbeat", "ana", "--task", "t1",
                     "--token", c1["lease_token"])
        self.assertEqual(hb["leases_renewed"], 1)
        self.assertEqual(hb["reservations_renewed"], 1)
        # done no renueva
        self.ok("agent-status", "ana", "done")
        self.bad("heartbeat", "ana", "--task", "t1",
                 "--token", c1["lease_token"])
        self.ok("agent-status", "ana", "active")
        # caducado: ok=false con warning, no exito falso
        self.sql("UPDATE tasks SET lease_expires_at='2000-01-01' "
                 "WHERE id='t1'")
        hb = self.ok("heartbeat", "ana", "--task", "t1",
                     "--token", c1["lease_token"])
        self.assertFalse(hb["ok"])
        self.assertEqual(hb["leases_renewed"], 0)
        self.assertIn("warning", hb)
        # otro run: token de tarea del run anterior no renueva
        self.ok("init", "--objective", "nuevo", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "run nuevo de prueba")
        self.bad("heartbeat", "ana", "--task", "t2",
                 "--token", c1["lease_token"])

    def test_reclaim_selectivo_preserva_estado_y_skipped(self):
        self.init(); self.agents()
        self.ok("task", "base", "--title", "base")
        self.ok("task", "dep", "--title", "dep", "--depends", "base")
        self.ok("task", "blk", "--title", "blk")
        c = self.ok("claim", "blk", "ana")
        self.ok("task-status", "blk", "blocked", "--by", "ana",
                "--lease-token", c["lease_token"])
        self.sql("UPDATE tasks SET lease_expires_at='2000-01-01' "
                 "WHERE id='blk'")
        # selectivo: solo blk, preserva blocked
        r = self.ok("reclaim", "--by", "beto", "--task", "blk")
        self.assertEqual(r["claimed"], ["blk"])
        row = self.sql("SELECT status,owner FROM tasks "
                       "WHERE id='blk'")[0]
        self.assertEqual(row, ("blocked", "beto"))
        # deps sin done: skipped explicado y no resucita al done
        self.sql("UPDATE tasks SET owner='ana',status='running',"
                 "lease_expires_at='2000-01-01' WHERE id='dep'")
        self.ok("agent-status", "beto", "done")
        r = self.ok("reclaim", "--by", "beto", "--task", "dep")
        self.assertEqual(r["claimed"], [])
        self.assertEqual(r["skipped"][0]["task"], "dep")
        self.assertEqual(
            self.sql("SELECT status FROM agents WHERE name='beto'")[0],
            ("done",))

    def test_watch_sigue_run_nuevo_y_cotas(self):
        self.init()
        self.agents()
        self.ok("publish", "ana", "note", "run1")
        self.bad("watch", "--since", "-1", "--seconds", "0.1")
        self.bad("watch", "--seconds", "999999")
        out = []

        def watch():
            text, code = board.run_argv(
                ["--db", self.db, "watch", "--seconds", "3"])
            out.append((text, code))

        th = threading.Thread(target=watch)
        th.start()
        time.sleep(0.4)
        self.ok("init", "--objective", "nuevo", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "run nuevo de prueba")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("publish", "ana", "note", "run2")
        th.join(timeout=10)
        self.assertFalse(th.is_alive())
        text, code = out[0]
        self.assertEqual(code, 0, text)
        self.assertIn("run-changed", text)
        self.assertIn("run2", text)


class IdentidadSinCredencialTest(H):
    def test_re_registro_y_promocion_visibles_y_gate_by(self):
        self.init(); self.agents()
        # 606: promocion sin --by lider ya no vale ni en legado
        # habiendo lider; con --by lider, visible con warning
        self.bad("agent", "ana", "--role", "lider")
        r = self.ok("agent", "ana", "--role", "lider",
                    "--by", "lider")
        self.assertIn("warning", r)
        self.assertIn("lider", r["warning"])
        self.ok("agent", "ana", "--role", "impl")
        # con --by: auto-promocion y cambio ajeno sin lider fallan
        self.bad("agent", "ana", "--role", "lider", "--by", "ana")
        self.bad("agent", "ana", "--role", "auditor", "--by", "beto")
        self.bad("agent-status", "ana", "done", "--by", "beto")
        # el lider si puede
        self.ok("agent", "ana", "--role", "lider", "--by", "lider")
        self.ok("agent-status", "ana", "done", "--by", "lider")


if __name__ == "__main__":
    unittest.main()

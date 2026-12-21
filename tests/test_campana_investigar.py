#!/usr/bin/env python3
"""Modo campana (placement/redemption, snapshot --campaign, puertas de
cierre, next-actions) e investigar reforzado (protocol pre-registrado,
puerta de cierre en profundo). Solo biblioteca estandar."""
import atexit
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
BOARD = os.path.join(ROOT, "scripts", "board.py")
# En proceso (run_argv, como test_auditoria_board): un spawn de
# board.py por llamada costaba ~15x la operacion. La frontera CLI
# real queda cubierta por test_cli_real_smoke (subprocess).
_spec = importlib.util.spec_from_file_location("board_campana", BOARD)
_board_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_board_mod)

DISCLOSURE = "Si usas mi codigo, ambos recibimos credito."


class Harness(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")

    def board(self, *args, expect_ok=True):
        if args[:1] == ("close",) and "success" in args \
                and "--report-resultado" not in args:
            args = args + ("--report-resultado", "hecho en test",
                           "--report-evidencia", "tests en verde",
                           "--report-pendiente", "ninguno",
                           "--agent", "lider")
        text, code = _board_mod.run_argv(["--db", self.db, *args])
        r = subprocess.CompletedProcess(args, code, text, "")
        if expect_ok and r.returncode != 0:
            self.fail(f"{args} fallo: {r.stderr}{r.stdout}")
        if not expect_ok:
            self.assertNotEqual(r.returncode, 0, f"{args} debio fallar")
            return r
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout

    def meta(self, **kw):
        return json.dumps(kw)

    _templates = {}

    def init(self, mode, level="estandar"):
        # Plantilla por (mode, level) construida una vez por proceso y
        # copiada por test, como en test_board. Si la pizarra ya
        # existe (segundo init en el mismo test) se re-inicializa de
        # verdad, con la semantica de siempre.
        if os.path.exists(self.db):
            self.board("init", "--objective", "probar", "--mode", mode,
                       "--level", level)
            self.board("agent", "lider", "--role", "lead")
            return
        tpl = self._templates.get((mode, level))
        if tpl is None:
            tpl_dir = tempfile.mkdtemp()
            atexit.register(shutil.rmtree, tpl_dir, ignore_errors=True)
            tpl = os.path.join(tpl_dir, "board.db")
            for argv in (("init", "--objective", "probar", "--mode", mode,
                          "--level", level),
                         ("agent", "lider", "--role", "lead")):
                text, code = _board_mod.run_argv(["--db", tpl, *argv])
                if code != 0:
                    self.fail(f"plantilla {argv} fallo: {text}")
            con = sqlite3.connect(tpl)
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.close()
            self._templates[(mode, level)] = tpl
        shutil.copyfile(tpl, self.db)
        marker = tpl + ".board-marker.json"
        if os.path.exists(marker):
            shutil.copyfile(marker, self.db + ".board-marker.json")

    def placement(self, url="https://x.example/p/1", status="published",
                  **extra):
        m = dict(url=url, channel="directorio-x", disclosure=DISCLOSURE,
                 status=status)
        m.update(extra)
        return self.board("publish", "lider", "placement", "placement",
                          "--meta", self.meta(**m))

    def actions(self, name=None):
        acts = self.board("next-actions")["actions"]
        return [a for a in acts if a["action"] == name] if name else acts


class CampanaTest(Harness):
    def test_init_campana_con_acento_y_mode_change(self):
        out = self.board("init", "--objective", "codigo", "--mode", "campaña")
        self.assertEqual(out["mode"], "campana")
        self.board("agent", "lider", "--role", "lead")
        # e04/571: lider sin token sale como advisory
        self.assertEqual([a["action"] for a in self.actions()],
                         ["campana-sin-placements",
                          "agente-sin-token"])
        self.board("init", "--objective", "otra", "--mode", "investigar",
                   "--force-new", "--agent", "lider",
                   "--reason", "nuevo frente de prueba")
        self.board("publish", "lider", "mode-change", "a campana", "--meta",
                   self.meta(**{"from": "investigar",
                                "to": "campana/estandar",
                                "reason": "a publicar"}))
        self.assertEqual(self.board("report")["mode"], "campana")

    def test_cli_real_smoke(self):
        # Frontera CLI real (argv/exit code), el resto va en proceso.
        cli_db = os.path.join(self.dir, "cli.db")
        r = subprocess.run([sys.executable, BOARD, "--db", cli_db,
                            "init", "--objective", "codigo",
                            "--mode", "campana"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["mode"], "campana")
        r = subprocess.run([sys.executable, BOARD, "--db", cli_db,
                            "snapshot", "--campaign", "--json"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("campaign", json.loads(r.stdout))
        r = subprocess.run([sys.executable, BOARD, "--db", cli_db,
                            "comando-que-no-existe"],
                           capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_placement_validacion_fail_closed(self):
        self.init("campana")
        base = dict(url="https://x.example/p/1", channel="directorio-x",
                    disclosure=DISCLOSURE, status="published")
        for bad in (
                {k: v for k, v in base.items() if k != "disclosure"},
                {**base, "disclosure": "  "},
                {**base, "disclosure": True},
                {**base, "channel": ""},
                {**base, "url": "x.example/p/1"},
                {**base, "url": "https://x.example/p 1"},
                {**base, "status": "live"},
                {**base, "status": "Published"},
                {k: v for k, v in base.items() if k != "status"},
                {**base, "expires": "manana"},
                {**base, "expires": "2026-13-40"},
                {**base, "wave": 0},
                {**base, "wave": True},
                {**base, "tier": 0},
        ):
            self.board("publish", "lider", "placement", "malo", "--meta",
                       self.meta(**bad), expect_ok=False)
        ev = self.placement(wave=1, tier=1, expires="2999-01-01",
                            asset="guia")
        self.assertEqual(ev["meta"]["status"], "published")
        self.assertEqual(ev["meta"]["disclosure"], DISCLOSURE)

    def test_redemption_validacion_count_o_delta(self):
        self.init("campana")
        for bad in ({}, {"count": 1, "delta": 1}, {"delta": -1},
                    {"count": -1}, {"delta": 1.5}, {"delta": True},
                    {"delta": "3"}, {"delta": 1, "wave": 0}):
            self.board("publish", "lider", "redemption", "malo", "--meta",
                       self.meta(**bad), expect_ok=False)
        self.board("publish", "lider", "redemption", "cero",
                   "--meta", self.meta(delta=0, wave=1))
        self.board("publish", "lider", "redemption", "total",
                   "--meta", self.meta(count=0))

    def test_snapshot_campaign_registro_y_canjes_por_ola(self):
        self.init("campana")
        self.placement(wave=1, tier=1, expires="2000-01-01")
        self.placement(url="https://y.example/post", channel="foro-y",
                       status="pending", wave=2, tier=2)
        # Actualizacion de la misma URL: manda el ultimo estado.
        self.placement(status="removed", wave=1)
        self.board("publish", "lider", "redemption", "ola1",
                   "--meta", self.meta(delta=3, wave=1))
        self.board("publish", "lider", "redemption", "ola2 checkpoint",
                   "--meta", self.meta(count=5, wave=2))
        self.board("publish", "lider", "redemption", "sin ola",
                   "--meta", self.meta(delta=1))
        snap = self.board("snapshot", "--campaign", "--json")["campaign"]
        self.assertEqual(snap["placements_total"], 2)
        self.assertEqual(snap["by_status"], {"removed": 1, "pending": 1})
        self.assertEqual(snap["by_channel"],
                         {"directorio-x": 1, "foro-y": 1})
        self.assertEqual(snap["placements_by_wave"], {"1": 1, "2": 1})
        self.assertEqual(snap["expired"], [])  # removed ya no caduca
        self.assertEqual(snap["redemptions_total"], 6)
        self.assertEqual(snap["redemptions_by_wave"],
                         {"1": 3, "2": 2, "sin-ola": 1})
        md = self.board("snapshot", "--campaign")
        self.assertIn("## Campana: 2 placements", md)
        self.assertIn(DISCLOSURE, md)
        self.assertIn("canjes 6", md)
        rep = self.board("report")
        self.assertEqual(rep["campaign"]["redemptions_total"], 6)
        self.assertEqual(rep["campaign"]["placements_total"], 2)

    def test_redemption_superseded_y_regresion_count(self):
        self.init("campana")
        mal = self.board("publish", "lider", "redemption", "mal contado",
                         "--meta", self.meta(delta=10, wave=1))
        self.board("publish", "lider", "redemption", "corregido",
                   "--supersedes", str(mal["seq"]),
                   "--meta", self.meta(delta=2, wave=1))
        self.board("publish", "lider", "redemption", "checkpoint menor",
                   "--meta", self.meta(count=1, wave=1))
        snap = self.board("snapshot", "--campaign", "--json")["campaign"]
        self.assertEqual(snap["redemptions_total"], 1)
        self.assertEqual(len(snap["count_regressions"]), 1)
        self.assertEqual(snap["redemptions_by_wave"], {"1": 1})

    def test_next_actions_caducado_y_warning(self):
        self.init("campana")
        cad = self.placement(expires="2000-01-01", wave=1)
        warn = self.placement(url="https://z.example/p", channel="foro-z",
                              status="warning", wave=1)
        self.placement(url="https://ok.example/p", channel="foro-ok",
                       expires="2999-01-01")
        cad_acts = self.actions("placement-caducado")
        self.assertEqual([a["seq"] for a in cad_acts], [cad["seq"]])
        warn_acts = self.actions("placement-warning")
        self.assertEqual([a["seq"] for a in warn_acts], [warn["seq"]])
        self.assertIn("parada dura", warn_acts[0]["detail"])
        # Resolver el warning: nuevo estado de la misma URL.
        self.placement(url="https://z.example/p", channel="foro-z",
                       status="removed")
        self.assertEqual(self.actions("placement-warning"), [])
        # Caducado actualizado a removed: deja de pedir accion.
        self.placement(status="expired")
        self.assertEqual(self.actions("placement-caducado"), [])

    def test_close_campana_puertas(self):
        self.init("campana")
        # Sin placements no cierra success.
        self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                   expect_ok=False)
        # Solo planificado tampoco: no se realizo nada.
        self.placement(status="planned")
        self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                   expect_ok=False)
        # Warning sin resolver bloquea aunque haya publicado.
        self.placement(status="published")
        self.placement(url="https://z.example/p", channel="foro-z",
                       status="warning")
        r = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                       expect_ok=False)
        self.assertIn("sin_warning_sin_resolver", r.stderr + r.stdout)
        # Resuelto retirando: cierra.
        self.placement(url="https://z.example/p", channel="foro-z",
                       status="removed")
        out = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste")
        self.assertTrue(all(out["success_criteria"].values()))

    def test_close_campana_disclosure_legado_sin_disclosure(self):
        # La validacion impide crearlos hoy, pero un registro legado o
        # manipulado sin disclosure tampoco cierra success.
        self.init("campana")
        ev = self.placement()
        db = sqlite3.connect(self.db)
        meta = json.loads(db.execute(
            "SELECT meta FROM events WHERE seq=?", (ev["seq"],)).fetchone()[0])
        meta.pop("disclosure")
        db.execute("UPDATE events SET meta=? WHERE seq=?",
                   (json.dumps(meta), ev["seq"]))
        db.commit()
        db.close()
        snap = self.board("snapshot", "--campaign", "--json")["campaign"]
        self.assertEqual(snap["without_disclosure"], [ev["seq"]])
        r = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                       expect_ok=False)
        self.assertIn("placements_con_disclosure", r.stderr + r.stdout)
        # Abandoned con motivo si puede cerrar: la puerta es de success.
        self.board("close", "--outcome", "abandoned",
                   "--reason", "sin disclosure, se retira")


class InvestigarProtocolTest(Harness):
    def claim_con_dos_raices(self):
        self.board("agent", "investigador", "--role", "investiga")
        q = self.board("publish", "lider", "question", "subpregunta?")
        ans = self.board("answer", str(q["seq"]), "investigador",
                         "respuesta con dos raices")
        self.board("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.board("publish", "investigador", "claim", "X es verdad",
                       "--reply-to", str(q["seq"]))
        for i, grupo in enumerate(("estudio-a", "estudio-b")):
            self.board("publish", "investigador", "source", f"fuente {i}",
                       "--reply-to", str(c["seq"]), "--meta", self.meta(
                           url=f"https://{grupo}.example", date="2026-12-01",
                           primary=True, independence_group=grupo))
        self.board("verdict", str(c["seq"]), "--by", "lider",
                   "--status", "confirmed", "--final-severity", "media",
                   "--reason", "dos raices independientes",
                   "--evidence", "reproducido")
        return c

    def protocol(self, supersedes=None, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="si se cumple adoptar; si no quedarse",
                 queries=["x beneficios", "x limites"],
                 inclusion=["primarias"], exclusion=["blogs"],
                 cutoff="2026-12-20",
                 stop_rule="parar al saturar o al llegar al corte")
        m.update(extra)
        args = ["publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(**m)]
        if supersedes is not None:
            args += ["--supersedes", str(supersedes)]
        return self.board(*args)

    def test_protocol_validacion_fail_closed(self):
        self.init("investigar", "profundo")
        base = dict(question="q?", threshold="t", decision="d",
                    queries=["x beneficios"], inclusion=["primarias"],
                    exclusion=["blogs"], cutoff="2026-12-20",
                    stop_rule="parar al saturar")
        for bad in ({k: v for k, v in base.items() if k != "question"},
                    {k: v for k, v in base.items() if k != "threshold"},
                    {k: v for k, v in base.items() if k != "decision"},
                    {**base, "threshold": "  "},
                    {**base, "decision": ""},
                    {**base, "queries": "x beneficios"},
                    {**base, "queries": []},
                    {**base, "inclusion": [1]}):
            self.board("publish", "lider", "protocol", "malo", "--meta",
                       self.meta(**bad), expect_ok=False)
        ev = self.protocol()
        self.assertEqual(ev["meta"]["threshold"], "mejora >=10%")
        # Umbral numerico tambien vale, como enmienda del vigente.
        self.protocol(supersedes=ev["seq"], threshold=0.1,
                      amendment_reason="umbral numerico equivalente",
                      amendment_date="2026-12-20")

    def test_close_profundo_exige_protocol(self):
        self.init("investigar", "profundo")
        self.assertEqual(len(self.actions("protocol-pendiente")), 1)
        r = self.board("publish", "lider", "question", "subpregunta?",
                       expect_ok=False)
        self.assertIn("protocol", r.stderr + r.stdout)
        r = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste",
                       expect_ok=False)
        self.assertIn("protocol", r.stderr + r.stdout)
        self.protocol()
        self.claim_con_dos_raices()
        self.assertEqual(self.actions("protocol-pendiente"), [])
        snap = self.board("snapshot", "--research", "--json")["research"]
        self.assertTrue(snap["protocol"])
        self.assertEqual(len(snap["protocols"]), 1)
        md = self.board("snapshot", "--research")
        self.assertIn("Protocolo pre-registrado #", md)
        out = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste")
        self.assertTrue(out["success_criteria"]["protocol"])
        self.assertTrue(self.board("report")["research_coverage"]["protocol"])

    def test_close_estandar_sin_protocol_sigue_valiendo(self):
        self.init("investigar", "estandar")
        self.assertEqual(self.actions("protocol-pendiente"), [])
        self.claim_con_dos_raices()
        out = self.board("close", "--outcome", "success", "--reason", "ok",
                         "--cost-unknown-reason", "test sin coste")
        self.assertNotIn("protocol", out["success_criteria"])


class McpCampanaTest(Harness):
    def load_mcp(self):
        spec = importlib.util.spec_from_file_location(
            "board_mcp", os.path.join(ROOT, "scripts", "board_mcp.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_mcp_enums_y_snapshot_campaign(self):
        mcp = self.load_mcp()
        for tipo in ("placement", "redemption", "protocol"):
            self.assertIn(tipo, mcp.EVENT_TYPES)
        init_tool = [t for t in mcp.TOOLS if t["name"] == "board_init"][0]
        # 643: mode sin enum exacto (variantes normalizadas del
        # CLI); los valores canonicos van en la descripcion.
        self.assertIn("campana", init_tool["inputSchema"]["properties"]
                      ["mode"]["description"])
        snap_tool = [t for t in mcp.TOOLS
                     if t["name"] == "board_snapshot"][0]
        self.assertIn("campaign", snap_tool["inputSchema"]["properties"])
        res = mcp.call_tool(self.db, "board_init",
                            {"objective": "codigo", "mode": "campana"})
        self.assertFalse(res.get("isError"), res)
        self.board("agent", "lider", "--role", "lead")
        self.placement()
        res = mcp.call_tool(self.db, "board_snapshot",
                            {"campaign": True, "json": True})
        self.assertFalse(res.get("isError"), res)
        camp = res["structuredContent"]["campaign"]
        self.assertEqual(camp["placements_total"], 1)


if __name__ == "__main__":
    unittest.main()

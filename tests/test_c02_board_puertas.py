#!/usr/bin/env python3
"""Regresiones c02-board-puertas (ronda perfecta 2026-12-20):
puertas por artefacto, approval estructurada/hash atado, norm_url,
placeholder, auditar no vacuo, mode-change limpio, escape anonimo,
trampa lider-done, IDs entre runs, close success con failed."""
import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402
spec = importlib.util.spec_from_file_location(
    "board", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
SHA = "0123456789abcdef0123456789abcdef01234567"
FUTURE = (datetime.now(timezone.utc)
          + timedelta(days=180)).date().isoformat()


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
        return text

    def meta(self, **kw):
        return json.dumps(kw)

    def init(self, mode="arreglar", level="estandar"):
        return self.ok("init", "--objective", "probar", "--mode", mode,
                       "--level", level)

    def agents(self):
        self.ok("agent", "lider", "--role", "lead", "--topics", "todo")
        self.ok("agent", "ana", "--role", "impl")
        self.ok("agent", "beto", "--role", "impl")

    def close_ok(self):
        return self.ok("close", "--outcome", "success",
                       "--cost-unknown-reason", "sin coste en test",
                       "--report-resultado", "hecho de verdad",
                       "--report-evidencia", "tests en verde",
                       "--report-pendiente", "ninguno",
                       "--agent", "lider")

    def close_bad(self):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "sin coste en test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider")

    def publish_test(self, author="ana"):
        return self.ok("publish", author, "test-result", "verde",
                       "--meta", self.meta(command="pytest -q",
                                           exit_code=0, sha=SHA))

    def finding(self, author="ana", summary="fallo real en parser"):
        return self.ok(
            "publish", author, "finding", summary, "--meta",
            self.meta(location="src/x.py:10",
                      scenario="entrada rara rompe el parser",
                      evidence="repro ejecutada en local",
                      fix="validar la entrada antes de parsear",
                      check="pytest del parser en verde"))


class PlaceholderTest(H):
    def test_finding_tarea_done_placeholder(self):
        self.init("auditar"); self.agents()
        self.bad("publish", "ana", "finding", "TODO", "--meta",
                 self.meta(location="x.py:1", scenario="todo",
                            evidence="x", fix="tbd", check="ok"))
        self.bad("publish", "ana", "hypothesis", "TODO", "--meta",
                 self.meta(prediction="x", experiment="y"))
        self.bad("task", "t1", "--title", "TODO")
        self.ok("task", "t1", "--title", "revisar parser")
        c = self.ok("claim", "t1", "ana")
        self.bad("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "ok")
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "informe entregado y revisado")

    def test_clean_variantes_y_negacion_legitima(self):
        for txt in ("TODO: completar", "a completar", "to be done",
                    "to be determined", "work in progress",
                    "sample text", "example text", "por definir",
                    "sin definir", "ninguno todavia", "nada por ahora",
                    "datos por venir", "your description goes here",
                    "descripcion aqui por favor",
                    "fill this field please", "alpha beta gamma",
                    "uno dos tres", "none", "null", "pending",
                    "unknown", "wip", "empty", "blank"):
            self.assertFalse(board._clean_text(txt, 10), txt)
        for txt in ("sin datos nuevos", "no hay nada pendiente",
                    "ejemplo de uso del canal",
                    "prueba de concepto en VM local"):
            self.assertTrue(board._clean_text(txt, 2), txt)


class UrlTest(H):
    def test_norm_url_identidad(self):
        same = [
            ("https://xn--mnchen-3ya.de/paper",
             "https://münchen.de/paper"),
            ("https://example.com/paper",
             "https://%65xample.com/paper"),
            ("https://93.184.216.34/paper",
             "https://0x5d.0xb8.0xd8.0x22/paper"),
            ("https://127.0.0.1/paper", "https://0177.1/paper"),
            ("https://example.com/café",
             "https://example.com/café"),
            ("https://example.com/paper",
             "https://example.com\\paper"),
            ("https://example.com./paper",
             "https://example.com/paper"),
            ("https://example.com/paper?key=secreto123",
             "https://example.com/paper"),
        ]
        for a, b in same:
            self.assertEqual(board.norm_url(a), board.norm_url(b),
                             (a, b))
        diff = [
            ("https://example.com/paper?articleId=1",
             "https://example.com/paper?articleId=2"),
            ("https://example.com/paper?id[]=1",
             "https://example.com/paper?id[]=2"),
            ("https://example.com/#/paper?id=1",
             "https://example.com/#/paper?id=2"),
            ("https://example.com/#!/paper-a",
             "https://example.com/#!/paper-b"),
            ("https://www.co.uk/paper", "https://co.uk/paper"),
            ("https://es.github.io/paper",
             "https://github.io/paper"),
        ]
        for a, b in diff:
            self.assertNotEqual(board.norm_url(a), board.norm_url(b),
                                (a, b))

    def test_valid_url_gramatica(self):
        self.assertTrue(board.valid_http_url(
            "https://[2606:2800:220:1:248:1893:25c8:1946]/paper"))
        self.assertTrue(board.valid_http_url(
            "https://example.com./paper"))
        for u in ("https://exa_mple.com/paper",
                  "https://example..com/paper",
                  "https://a.-b.com/paper",
                  "https://example.com:0/paper",
                  "https://999.1.1.1/paper"):
            self.assertFalse(board.valid_http_url(u), u)
        self.assertEqual(board.norm_url(
            "https://user:clave@example.com:99999/paper"), "")


class ApprovalTest(H):
    def deploy_board(self):
        self.init("desplegar", "profundo"); self.agents()
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))

    def test_deploy_solo_estructurado_y_hash_atado(self):
        self.deploy_board()
        for scope in ("prod", "deploy-prod", "release-notes"):
            self.ok("publish", "lider", "approval", "registro",
                    "--meta", self.meta(scope=scope, hash=SHA,
                                        expires=FUTURE))
            self.close_bad()
        # prosa con espacios (negada o no) ni publica
        for scope in ("deploy tomorrow", "release notes",
                      "deploy disapproved", "deploy not allowed",
                      "despliegue desaprobado",
                      "deploy approval annulled",
                      "sin staging ni despliegue aprobado"):
            self.bad("publish", "lider", "approval", "negada",
                     "--meta", self.meta(scope=scope, hash=SHA,
                                         expires=FUTURE))
        # hash que no casa la delivery no publica
        self.bad("publish", "lider", "approval", "hash ajeno",
                 "--meta", self.meta(scope="deploy:web",
                                     hash="abc1234def",
                                     expires=FUTURE))
        # artefacto futuro sin delivery no publica
        self.bad("publish", "lider", "approval", "futuro", "--meta",
                 self.meta(scope="deploy:api", hash=SHA,
                            expires=FUTURE))
        self.ok("publish", "lider", "approval", "aprobado web",
                "--meta", self.meta(scope="deploy:web", hash=SHA[:12],
                                    expires=FUTURE))
        self.close_ok()

    def test_request_solo_la_salda_approval_valida(self):
        self.deploy_board()
        self.ok("publish", "ana", "approval-request", "desplegar web",
                "--meta", self.meta(scope="deploy:web"))
        # approval caducada de la propia solicitante no lava
        self.ok("publish", "ana", "approval", "yo misma", "--meta",
                self.meta(scope="deploy:web", hash=SHA,
                           expires="2000-01-01"))
        acts = [x["action"] for x in
                self.ok("next-actions")["actions"]]
        self.assertIn("approval-pendiente", acts)
        self.close_bad()
        self.ok("publish", "lider", "approval", "aprobado",
                "--meta", self.meta(scope="deploy:web", hash=SHA,
                                    expires=FUTURE))
        acts = [x["action"] for x in
                self.ok("next-actions")["actions"]]
        self.assertNotIn("approval-pendiente", acts)
        self.close_ok()

    def test_hash_objeto_atado_por_la_pizarra(self):
        self.init("refactorizar"); self.agents()
        self.ok("task", "t1", "--title", "migrar zona",
                "--meta", self.meta(zone="vieja"))
        # 74: hash trivial rechazado tambien en objeto; el
        # declarado no trivial se conserva, la huella va en sello
        self.bad("publish", "lider", "approval", "exenta",
                 "--meta", self.meta(scope="parity_exempt:t1",
                                     hash="aaaaaaa", expires=FUTURE))
        ev = self.ok("publish", "lider", "approval", "exenta",
                     "--meta", self.meta(scope="parity_exempt:t1",
                                         hash=SHA, expires=FUTURE))
        self.assertEqual(ev["meta"]["hash"], SHA)
        self.bad("publish", "lider", "approval", "generica",
                 "--meta", self.meta(scope="prod", hash="0000000",
                                     expires=FUTURE))

    def test_zone_change_destino_real(self):
        self.init("refactorizar"); self.agents()
        self.ok("task", "t1", "--title", "migrar zona",
                "--meta", self.meta(zone="vieja"))
        self.bad("publish", "lider", "approval", "sin cambio",
                 "--meta", self.meta(
                     scope="zone_change:t1:vieja->vieja", hash=SHA,
                     expires=FUTURE))
        self.ok("publish", "lider", "approval", "retirada falsa",
                "--meta", self.meta(
                    scope="zone_change:t1:vieja->-", hash=SHA,
                    expires=FUTURE))
        c = self.ok("claim", "t1", "ana")
        # sigue en vieja: ->- no lava, done bloqueado sin paridad
        self.bad("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "migracion terminada")


class ArtefactoPendienteTest(H):
    def test_artefactos_de_otro_modo_bloquean(self):
        casos = []
        # placement warning en arreglar
        self.init(); self.agents()
        self.ok("publish", "ana", "placement", "post", "--meta",
                self.meta(url="https://example.com/post1",
                           channel="foro", status="warning",
                           disclosure="aviso de afiliado visible"))
        self.publish_test(); casos.append("placement")
        self.close_bad()
        # incident open
        self.db = os.path.join(self.dir, "b2.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "incident", "caida", "--meta",
                self.meta(state="open", incident_id="inc1"))
        self.publish_test(); self.close_bad()
        # question abierta + finding sin verdict
        self.db = os.path.join(self.dir, "b3.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "question", "que pasa con esto?")
        self.finding(); self.publish_test(); self.close_bad()
        # parity no migrada
        self.db = os.path.join(self.dir, "b4.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "parity-result", "paridad",
                "--meta", self.meta(zone="vieja", green=True,
                                    old_remaining=3))
        self.publish_test(); self.close_bad()
        # disclosure draft
        self.db = os.path.join(self.dir, "b5.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "disclosure", "borrador", "--meta",
                self.meta(channel="interno", status="draft"))
        self.publish_test(); self.close_bad()
        # measurement sin after
        self.db = os.path.join(self.dir, "b6.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "measurement", "base", "--meta",
                self.meta(metric="arranque", value=100, unit="ms",
                           phase="baseline", direction="lower"))
        self.publish_test(); self.close_bad()
        # approval-request pendiente
        self.db = os.path.join(self.dir, "b7.db")
        self.init(); self.agents()
        self.ok("publish", "ana", "approval-request", "permiso",
                "--meta", self.meta(scope="deploy:web"))
        self.publish_test(); self.close_bad()

    def test_auditar_no_vacuo(self):
        self.init("auditar"); self.agents()
        self.close_bad()
        self.ok("publish", "lider", "final-report", "informe",
                "--meta", self.meta(
                    resultado="sin hallazgos tras revisar",
                    evidencia="busqueda en todo el repo",
                    pendiente="ninguno",
                    coverage="cobertura completa de scripts y tests "
                             "revisados a mano"))
        self.close_ok()

    def test_mode_change_limpio_no_bloquea(self):
        for origen in ("crear", "refactorizar"):
            self.db = os.path.join(self.dir, origen + ".db")
            self.init(origen); self.agents()
            self.ok("publish", "lider", "mode-change", "reclasifico",
                    "--meta", self.meta(**{
                        "from": origen, "to": "arreglar",
                        "reason": "el frente real es arreglar"}))
            self.ok("task", "t1", "--title", "arreglar parser")
            c = self.ok("claim", "t1", "ana")
            self.ok("publish", "ana", "test-result", "verde",
                    "--task", "t1", "--meta",
                    self.meta(command="pytest -q", exit_code=0,
                              sha=SHA))
            self.ok("task-status", "t1", "done", "--by", "ana",
                    "--lease-token", c["lease_token"],
                    "--evidence", "tests en verde tras el arreglo")
            self.close_ok()
        # arreglar -> auditar con finding rechazado cierra
        self.db = os.path.join(self.dir, "aa.db")
        self.init("arreglar"); self.agents()
        self.ok("publish", "lider", "mode-change", "reclasifico",
                "--meta", self.meta(**{
                    "from": "arreglar", "to": "auditar",
                    "reason": "el frente real es auditar"}))
        ev = self.finding()
        self.ok("verdict", str(ev["seq"]), "--by", "beto",
                "--status", "rejected", "--final-severity", "baja",
                "--reason", "no se reproduce en local",
                "--evidence", "repro ejecutada sin fallo")
        self.close_ok()


class CicloRunTest(H):
    def test_escape_anonimo_y_lider_done(self):
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "trabajo vivo")
        self.bad("close", "--outcome", "failed",
                 "--reason", "me voy sin firmar")
        self.bad("init", "--objective", "otro", "--mode", "crear",
                 "--force-new")
        self.ok("agent-status", "lider", "done")
        # lider done firma el cierre no-success (sin trampa)
        self.ok("close", "--outcome", "failed",
                "--reason", "frente abandonado con motivo",
                "--agent", "lider")
        # re-cierre anonimo que cambia outcome no vale
        self.bad("close", "--outcome", "abandoned", "--force",
                 "--reason", "mejor abandonado que failed")
        self.bad("close", "--outcome", "success", "--force",
                 "--reason", "x", "--agent", "lider")
        # lider done firma la correccion a success si cumple
        # 743: tras cierre tampoco hay force-new anonimo; el
        # lider done firma el run nuevo (legado: por nombre)
        self.bad("init", "--objective", "otro", "--mode",
                 "arreglar", "--force-new")
        self.ok("init", "--objective", "otro", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "run nuevo tras cierre")
        self.ok("task", "t1", "--title", "mismo id otro run")
        self.ok("claim", "t1", "ana")

    def test_reclose_success_lider_done(self):
        self.init(); self.agents()
        self.publish_test()
        self.ok("agent-status", "lider", "done")
        self.ok("close", "--outcome", "failed",
                "--reason", "cierre erroneo del frente",
                "--agent", "lider")
        out = self.ok("close", "--outcome", "success", "--force",
                      "--reason", "correccion: si cumplia todo",
                      "--cost-unknown-reason", "sin coste en test",
                      "--report-resultado", "hecho de verdad",
                      "--report-evidencia", "tests en verde",
                      "--report-pendiente", "ninguno",
                      "--agent", "lider")
        self.assertEqual(out["outcome"], "success")

    def test_close_success_con_failed_bloquea(self):
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "frente que falla")
        c = self.ok("claim", "t1", "ana")
        self.ok("task-status", "t1", "failed", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "fallo documentado del frente")
        # c04: la unica tarea failed marca a ana done; reactivar
        self.ok("agent-status", "ana", "active")
        ev = self.finding()
        self.ok("verdict", str(ev["seq"]), "--by", "beto",
                "--status", "rejected", "--final-severity", "baja",
                "--reason", "no se reproduce en local",
                "--evidence", "repro ejecutada sin fallo")
        self.close_bad()

    def test_seguridad_profundo_por_defecto(self):
        out = self.ok("init", "--objective", "seg", "--mode",
                      "seguridad")
        self.assertEqual(out["level"], "profundo")


if __name__ == "__main__":
    unittest.main()

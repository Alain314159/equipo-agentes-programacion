#!/usr/bin/env python3
"""Regresiones fix2-d02 (R2 puertas): 459/461 close, 462/v19-F3
placeholder, 473/479/465 norm_url, 474 approval degradada, 477
negaciones, 478 glob /**/, 482 coverage, 464 mode-change expres,
residuos 74/152/156/270."""
import importlib.util
import json
import os
import tempfile
import unittest
import sys
sys.path.insert(0, os.path.dirname(__file__))
import harness
from datetime import datetime, timedelta, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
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
        self.ok("agent", "lider", "--role", "lead")
        self.ok("agent", "ana", "--role", "impl")


class CloseTest(H):
    def test_459_no_success_no_lider_con_trabajo_vivo(self):
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "trabajo vivo")
        self.bad("close", "--outcome", "failed", "--reason", "me voy",
                 "--agent", "ana")
        self.bad("close", "--outcome", "failed", "--reason", "me voy")
        self.ok("close", "--outcome", "failed",
                "--reason", "frente abandonado", "--agent", "lider")

    def test_459_sin_trabajo_vivo_escape_sigue(self):
        self.init(); self.agents()
        self.ok("close", "--outcome", "failed",
                "--reason", "sin trabajo que cerrar")

    def test_461_recierre_mismo_outcome_exige_lider(self):
        self.init(); self.agents()
        self.ok("close", "--outcome", "failed", "--reason", "fallo real",
                "--agent", "lider", "--input-tokens", "100")
        self.bad("close", "--outcome", "failed", "--force",
                 "--reason", "reescrito anonimo",
                 "--input-tokens", "999999")
        self.bad("close", "--outcome", "failed", "--force",
                 "--reason", "reescrito por ana", "--agent", "ana",
                 "--input-tokens", "999999")
        rep = self.ok("report")
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.input_tokens"], 100)
        self.ok("close", "--outcome", "failed", "--force",
                "--reason", "correccion del lider", "--agent", "lider",
                "--input-tokens", "120")
        rep = self.ok("report")
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.input_tokens"], 120)


class PlaceholderTest(H):
    def test_462_v19f3_variantes(self):
        for txt in ("texto provisional aqui", "a rellenar por favor",
                    "a definir por el equipo",
                    "se completara mas adelante", "por hacer manana",
                    "en curso todavia", "definir mas adelante equipo",
                    "proximamente en esta zona", "por hacer", "to do",
                    "sin hacer", "queda pendiente", "aun no",
                    "todavia no", "en curso", "en proceso", "mas tarde",
                    "luego", "despues", "ya veremos", "to-do", "not yet",
                    "in progress", "work pending", "fill me",
                    "change me", "edit me", "your text", "sampletext",
                    "dummytext", "fillertext", "test123", "ejemplo123",
                    "foo123", "bar", "xyxy", "abab", "abc123", "a1b2c3",
                    "123456", "qwertz", "azerty", "n.a.", "na/a", "t0do",
                    "tod0", "t.o.d.o", "t-o-d-o", "7bd", "p1aceholder",
                    "place-holder", "l0rem", "qazwsx"):
            self.assertFalse(board._clean_text(txt, 2), txt)
        for txt in ("pendiente de definir", "por ahora nada",
                    "nada de momento", "alpha gamma epsilon",
                    "uno tres cinco",
                    "contenido por venir pronto aqui",
                    "descripcion por venir en breve",
                    "rellenar luego con calma",
                    "esto se completa despues",
                    "se escribe mas adelante", "pending for now thanks",
                    "to be added later", "will fill later",
                    "add description later",
                    "description coming eventually",
                    "texto de relleno aqui con palabras adicionales "
                    "varias distintas para superar el minimo exigido "
                    "del campo completo"):
            self.assertFalse(board._clean_text(txt, 10), txt)
        for txt in ("sin datos nuevos", "no hay nada pendiente",
                    "ejemplo de uso del canal",
                    "prueba de concepto en VM local", "test",
                    "informe entregado y revisado"):
            self.assertTrue(board._clean_text(txt, 2), txt)

    def test_156_done_evidence_placeholder(self):
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "auditar frente")
        c = self.ok("claim", "t1", "ana")
        for ev in ("123456", "qazwsx"):
            self.bad("task-status", "t1", "done", "--by", "ana",
                     "--lease-token", c["lease_token"],
                     "--evidence", ev)
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "busqueda negativa completa")


class UrlTest(H):
    def test_473_idempotente(self):
        for u in ("https://example.com/paper?articleId=5",
                  "https://example.com/paper.html.html",
                  "https://example.com/%252e%252e/paper",
                  "https://example.com/a%5cb",
                  "https://example.com/café",
                  "https://example.com/paper?postId=9",
                  "https://example.com/index.html.html"):
            n = board.norm_url(u)
            self.assertEqual(board.norm_url(n), n, u)
            n = board.norm_url(u, strict=True)
            self.assertEqual(board.norm_url(n, strict=True), n, u)

    def test_479_splits(self):
        same = [
            ("https://example.com/p?id[]=5",
             "https://example.com/p?id=5"),
            ("https://example.com/p?article-id=5",
             "https://example.com/p?article_id=5"),
            ("https://example.com/p?id=5;page=2",
             "https://example.com/p?page=2&id=5"),
            ("https://example.com/es-419/paper",
             "https://example.com/paper"),
            ("https://example.com/zh-hans/paper",
             "https://example.com/paper"),
            ("https://es-419.example.com/paper",
             "https://example.com/paper"),
            ("https://example.com/p?id=ABC",
             "https://example.com/p?id=abc"),
            ("https://example.com/app#/paper",
             "https://example.com/paper"),
        ]
        for a, b in same:
            self.assertEqual(board.norm_url(a), board.norm_url(b), (a, b))

    def test_479_465_merges(self):
        diff_root = [
            ("https://example.com/a/m/b",
             "https://example.com/a/b"),
            ("https://api.tumblr.com/post1",
             "https://tumblr.com/post1"),
            ("https://example.com/a%2Fb",
             "https://example.com/a/b"),
            ("https://straße.de/paper",
             "https://strasse.de/paper"),
        ]
        for a, b in diff_root:
            self.assertNotEqual(board.norm_url(a), board.norm_url(b),
                                (a, b))
        # identidad estricta de placement: caso/%2F/www no fusionan
        for a, b in (("https://example.com/Post1",
                      "https://example.com/post1"),
                     ("https://example.com/a%2Fb",
                      "https://example.com/a/b"),
                     ("https://www.example.com/post1",
                      "https://example.com/post1")):
            self.assertNotEqual(board.norm_url(a, strict=True),
                                board.norm_url(b, strict=True), (a, b))
        # name/title no se guardan en claro
        n = board.norm_url("https://example.com/p?name=secreto")
        self.assertNotIn("secreto", n)
        self.assertEqual(board.norm_url(n), n)

    def test_465_warning_no_lo_resuelve_variante(self):
        self.init("campana"); self.agents()
        disc = "aviso de afiliado visible en el post"
        self.ok("publish", "ana", "placement", "post", "--meta",
                self.meta(url="https://example.com/Post1",
                           channel="foro", status="warning",
                           disclosure=disc))
        self.ok("publish", "ana", "placement", "post", "--meta",
                self.meta(url="https://example.com/post1",
                           channel="foro", status="removed",
                           disclosure=disc))
        snap = self.ok("snapshot", "--campaign", "--json")["campaign"]
        self.assertTrue(snap["warnings"], snap)
        self.ok("publish", "ana", "placement", "post", "--meta",
                self.meta(url="https://example.com/Post1",
                           channel="foro", status="removed",
                           disclosure=disc))
        snap = self.ok("snapshot", "--campaign", "--json")["campaign"]
        self.assertEqual(snap["warnings"], [])


class ApprovalTest(H):
    def test_474_scope_degradado_no_salda(self):
        self.init("desplegar"); self.agents()
        self.ok("publish", "ana", "approval-request", "permiso",
                "--meta", self.meta(scope="deploy:app"))
        for scope in (" deploy:app", "Deploy:app", "DEPLOY:app"):
            self.bad("publish", "lider", "approval", "ok", "--meta",
                     self.meta(scope=scope, hash=SHA, expires=FUTURE))
        self.ok("publish", "ana", "delivery", "entrega", "--meta",
                self.meta(artifact="app", sha=SHA))
        ev = self.ok("publish", "lider", "approval", "ok", "--meta",
                     self.meta(scope=" Deploy:app", hash=SHA,
                                expires=FUTURE))
        self.assertEqual(ev["meta"]["scope"], "deploy:app")

    def test_74_152_hash_y_expires(self):
        self.init("refactorizar"); self.agents()
        self.ok("task", "t1", "--title", "migrar zona",
                "--meta", self.meta(zone="vieja"))
        self.bad("publish", "lider", "approval", "exenta", "--meta",
                 self.meta(scope="parity_exempt:t1", hash="0000000",
                            expires=FUTURE))
        self.bad("publish", "lider", "approval", "exenta", "--meta",
                 self.meta(scope="parity_exempt:t1", hash=SHA,
                            expires="9999-12-31"))
        self.bad("publish", "lider", "approval", "generica", "--meta",
                 self.meta(scope="prod", hash=SHA,
                            expires="9999-12-31"))
        ev = self.ok("publish", "lider", "approval", "exenta", "--meta",
                     self.meta(scope="parity_exempt:t1", hash=SHA,
                                expires=FUTURE))
        self.assertEqual(ev["meta"]["hash"], SHA)


class NegacionesTest(H):
    def test_477_bypass_y_falsos_positivos(self):
        for txt in ("sin fallos no: fallaron dos",
                    "cero fallos no, hubo tres",
                    "fallos: 0 no, fueron 2",
                    "nunca dejaron de fallar", "no dejaron de fallar",
                    "sin dejar de fallar", "never not failing",
                    "es falso que no fallaran", "no sin fallos",
                    "jamas sin fallos", "tampoco sin fallos",
                    "no pasaron los tests", "no paso la suite",
                    "no esta probado", "se rompio todo",
                    "falla intermitente", "fallas en CI"):
            self.assertTrue(board._evidence_declares_failure(txt), txt)
        for txt in ("no aparecieron fallos", "no surgieron errores",
                    "ausencia de fallos", "exento de fallos",
                    "fallos ausentes", "errores ausentes",
                    "no se registro fallo alguno", "ni un fallo",
                    "ni un solo error", "without any failure",
                    "ninguna prueba fallo", "never a failure",
                    "not a single failure", "no single error",
                    "sin fallos", "fallos: ninguno", "failing: 0"):
            self.assertFalse(board._evidence_declares_failure(txt), txt)


class GlobTest(H):
    def test_478_doble_globstar(self):
        self.assertTrue(board.patterns_overlap("src/**/**", "src/*.py"))
        self.assertTrue(board.patterns_overlap("**/**", "*.py"))
        self.assertTrue(board.patterns_overlap("a/**/**", "a/*.py"))
        self.assertTrue(board.pattern_match("**/**", "src/**"))
        self.assertTrue(board.pattern_match("src/**/**", "src/a.py"))
        self.init(); self.agents()
        self.ok("reserve", "ana", "--files", "src/**/**")
        self.bad("reserve", "lider", "--files", "src/*.py")


class CoverageTest(H):
    def test_482_verify_tras_close_auditar_sin_findings(self):
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "auditar frente")
        c = self.ok("claim", "t1", "ana")
        self.ok("publish", "lider", "final-report", "informe",
                "--meta", self.meta(
                    resultado="sin hallazgos",
                    evidencia="busqueda completa", pendiente="ninguno",
                    coverage="revisadas todas las zonas del frente"))
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "busqueda negativa completa")
        self.ok("close", "--outcome", "success", "--agent", "lider",
                "--cost-unknown-reason", "sin coste en test",
                "--report-resultado", "sin hallazgos",
                "--report-evidencia", "busqueda completa",
                "--report-pendiente", "ninguno")
        rep = self.ok("report")
        self.assertTrue(
            rep["success_criteria"]["cobertura_o_findings"], rep)
        self.assertIn("coverage", rep["final_report"])

    def test_482_report_coverage_en_close(self):
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "auditar frente")
        c = self.ok("claim", "t1", "ana")
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "busqueda negativa completa")
        self.bad("close", "--outcome", "success", "--agent", "lider",
                 "--cost-unknown-reason", "sin coste en test",
                 "--report-resultado", "sin hallazgos",
                 "--report-evidencia", "busqueda completa",
                 "--report-pendiente", "ninguno")
        self.ok("close", "--outcome", "success", "--agent", "lider",
                "--cost-unknown-reason", "sin coste en test",
                "--report-resultado", "sin hallazgos",
                "--report-evidencia", "busqueda completa",
                "--report-pendiente", "ninguno",
                "--report-coverage",
                "revisadas todas las zonas del frente")
        rep = self.ok("report")
        self.assertTrue(
            rep["success_criteria"]["cobertura_o_findings"], rep)


class ModeChangeTest(H):
    def test_464_seguridad_expres_level_suelto(self):
        self.init(); self.agents()
        self.bad("publish", "lider", "mode-change", "cambio",
                 "--meta", self.meta(**{
                     "from": "arreglar", "to": "seguridad",
                     "level": "expres", "reason": "motivo real"}))
        self.bad("publish", "lider", "mode-change", "cambio",
                 "--meta", self.meta(**{
                     "from": "arreglar", "to": "seguridad/expres",
                     "reason": "motivo real"}))
        ev = self.ok("publish", "lider", "mode-change", "cambio",
                     "--meta", self.meta(**{
                         "from": "arreglar", "to": "seguridad",
                         "reason": "motivo real"}))
        self.assertEqual(ev["meta"]["to"], "seguridad/profundo")


class SuscripcionTest(H):
    def test_270_retroactiva_solo_agente_nuevo(self):
        self.init(); self.agents()
        ev = self.ok("publish", "lider", "discovery", "antes",
                     "--topics", "ui", "--severity", "important")
        # existente sin topics que anade ui: no retroactiva
        out = self.ok("agent", "ana", "--role", "impl",
                      "--topics", "ui")
        self.assertEqual(out["backfilled"], 0)
        # agente nuevo suscrito a ui: recibe el previo
        out = self.ok("agent", "tardio", "--role", "impl",
                      "--topics", "ui")
        self.assertEqual(out["backfilled"], 1)
        inbox = self.ok("inbox", "tardio")
        self.assertEqual([i["event_seq"] for i in inbox], [ev["seq"]])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Fase g05 F3: dedup sugerido en lote, nunca automatico.

Huella file_canon+symbol+mechanism+ids+tokens (stdlib Jaccard/
TF-IDF), bandas J>=0.30 sugerir y 0.15-0.30 cola con proximidad,
fusion solo del coordinador con status=duplicate reversible y
variants[] en el canonico. Precision medida sobre la pizarra real
enjambre-perfecta en informes-fases/g05-f3-dedup.md (54/58=93,1%
en banda sugerir; recall 8/8 duplicados declarados como
candidatos). Aqui: unidad de la huella/bandas + integracion board.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _load(name, *parts):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, *parts))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dedup = _load("dedup_g05", "scripts", "dedup.py")
board = _load("board_g05", "scripts", "board.py")


def finding(seq, author, summary, location, status="proposed",
            fix="arreglo real del fallo"):
    return {"seq": seq, "author": author, "summary": summary,
            "status": status,
            "meta": {"location": location, "fix": fix,
                     "scenario": "escenario real del fallo",
                     "evidence": "evidencia real del fallo",
                     "check": "comprobacion real del arreglo"}}


class HuellaTest(unittest.TestCase):
    def test_file_canon_prefijo_y_ancla(self):
        known = {"scripts/board.py", "scripts/enjambre.py"}
        self.assertEqual(dedup.file_canon("board.py", known),
                         "scripts/board.py")
        self.assertEqual(dedup.file_canon("scripts/board.py", known),
                         "scripts/board.py")
        self.assertEqual(dedup.parse_location("scripts/board.py:1"),
                         ("scripts/board.py", 1, 1, True))
        self.assertEqual(
            dedup.parse_location("scripts/board.py:10-20"),
            ("scripts/board.py", 10, 20, True))
        self.assertFalse(
            dedup.parse_location("scripts/board.py:10")[3])

    def test_huella_completa_y_familia(self):
        h = dedup.huella(
            finding(1, "ana",
                    "norm_url fusiona identidad placement",
                    "board.py:100"),
            known_files={"scripts/board.py"})
        self.assertEqual(h["file_canon"], "scripts/board.py")
        self.assertEqual(h["symbol"], "norm_url")
        self.assertEqual(h["mechanism"], "identidad")
        self.assertIn("norm_url", h["ids"])
        self.assertIn("fusiona", h["tokens"])
        self.assertEqual(
            h["family"], "scripts/board.py:norm_url:identidad")

    def test_ids_sin_etiquetas_de_ronda(self):
        ids = dedup.identifiers("R2 v05 z31 norm_url _HEAD_RE rc0")
        self.assertEqual(ids, {"norm_url", "_head_re"})

    def test_symbol_ast_con_repo(self):
        sym = dedup.symbol_at(ROOT, "scripts/dedup.py", 1)
        self.assertIsNone(sym)  # linea 1: fuera de todo def
        import inspect
        line = inspect.getsourcelines(dedup.huella)[1] + 2
        self.assertEqual(
            dedup.symbol_at(ROOT, "scripts/dedup.py", line), "huella")


class BandasTest(unittest.TestCase):
    def test_bandas_exactas(self):
        self.assertEqual(dedup.band(0.30, 0, False, False), "sugerir")
        self.assertEqual(
            dedup.band(0.29, 0, False, False, proximity=True), "cola")
        # Cola sin proximidad: ruido entre archivos, fuera.
        self.assertIsNone(dedup.band(0.20, 0, False, False))
        self.assertIsNone(
            dedup.band(0.14, 0, False, False, proximity=True))
        # Vias extra con J>=0.08.
        self.assertEqual(dedup.band(0.10, 2, False, False), "cola")
        self.assertEqual(dedup.band(0.10, 0, True, False), "cola")
        self.assertEqual(
            dedup.band(0.10, 0, False, False, same_line=True), "cola")
        # Mismo autor+linea+J bajo: variantes, ni cola.
        self.assertIsNone(dedup.band(0.10, 3, True, True,
                                     same_line=True))

    def test_par_sugerir_y_canonico_sugerido(self):
        a = finding(1, "ana",
                    "norm_url fusiona identidad placement por caso",
                    "scripts/board.py:100")
        b = finding(2, "beto",
                    "norm_url fusiona identidad placement y warning",
                    "board.py:102", status="verified")
        (c,) = dedup.candidates([a, b])
        self.assertEqual(c["band"], "sugerir")
        self.assertGreaterEqual(c["jaccard"], 0.30)
        self.assertTrue(c["same_file"])  # board.py canonizado
        self.assertEqual(c["suggested_canonical"], 2)  # verificado

    def test_variantes_mismo_autor_misma_linea_no_cola(self):
        # Patron medido en a06: un verificador enumera variantes
        # con la misma ancla; no son duplicados.
        a = finding(1, "ana", "launch deja tmp hardlink y marcador",
                    "scripts/enjambre.py:1568")
        b = finding(2, "ana",
                    "permisos board publish sin enforcement brief",
                    "scripts/enjambre.py:1568")
        self.assertEqual(dedup.candidates([a, b]), [])

    def test_misma_linea_otro_autor_j_bajo_es_cola(self):
        # Como 317->206 de la corrida real (J=0.10, misma linea).
        a = finding(1, "ana",
                    "comentario entre nombre sensible y separador "
                    "evade", "scripts/gemini_worker.py:321")
        b = finding(2, "beto",
                    "operadores comentarios bracket password literal "
                    "config", "scripts/gemini_worker.py:321")
        (c,) = dedup.candidates([a, b])
        self.assertEqual(c["band"], "cola")

    def test_candidates_for_aviso_publish(self):
        new = finding(0, "beto",
                      "norm_url fusiona identidad placement warning",
                      "board.py:102")
        old = finding(5, "ana",
                      "norm_url fusiona identidad placement por caso",
                      "scripts/board.py:100")
        cands, huella = dedup.candidates_for(new, [old])
        self.assertEqual(cands[0]["band"], "sugerir")
        self.assertEqual(cands[0]["seq"], 5)
        self.assertEqual(huella["file_canon"], "scripts/board.py")


class BoardDedupTest(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self, prefix="g05-")
        self.db = os.path.join(self.dir, "board.db")
        harness.ok(self, board, self.db, "init",
                   "--objective", "dedup g05", "--mode", "auditar")
        harness.ok(self, board, self.db, "agent", "lider",
                   "--role", "coordinador")
        harness.ok(self, board, self.db, "agent", "ana",
                   "--role", "auditora")
        harness.ok(self, board, self.db, "agent", "beto",
                   "--role", "auditor")

    def ok(self, *args):
        return harness.ok(self, board, self.db, *args)

    def bad(self, *args, contiene=None):
        return harness.bad(self, board, self.db, *args,
                           contiene=contiene)

    def publish(self, author, summary, location, severity="important"):
        meta = {"location": location,
                "scenario": "escenario real del fallo",
                "evidence": "evidencia real del fallo",
                "fix": "arreglo real del fallo",
                "check": "comprobacion real del arreglo"}
        return self.ok("publish", author, "finding", summary,
                       "--severity", severity,
                       "--meta", json.dumps(meta))

    def pair(self):
        a = self.publish(
            "ana", "norm_url fusiona identidad placement por caso "
                   "y lava warning", "scripts/board.py:100")
        b = self.publish(
            "beto", "norm_url fusiona identidad placement y "
                    "warning se levanta", "board.py:102",
            severity="critical")
        return a, b

    def row(self, seq):
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        r = db.execute("SELECT * FROM events WHERE seq=?",
                       (seq,)).fetchone()
        db.close()
        return r

    def test_publish_avisa_sin_bloquear_y_guarda_huella(self):
        _a, b = self.pair()
        self.assertEqual(b["possible_duplicates"], [1])
        self.assertEqual(b["dedup_candidates"][0]["band"], "sugerir")
        self.assertEqual(b["status"], "proposed")  # no fusiona solo
        meta = json.loads(self.row(2)["meta"])
        huella = meta["_board"]["dedup"]
        self.assertEqual(huella["file_canon"], "scripts/board.py")
        self.assertEqual(huella["symbol"], "norm_url")

    def test_lote_solo_sugiere(self):
        self.pair()
        out = self.ok("dedup-candidates")
        self.assertEqual(out["sugerir"], 1)
        self.assertEqual(out["pairs"][0]["suggested_canonical"], 1)
        self.assertEqual(self.row(2)["status"], "proposed")

    def test_fusion_solo_coordinador_y_reversible(self):
        self.pair()
        self.bad("dedup", "--canonical", "1", "--dup", "2",
                 "--by", "ana", "--reason", "mismo fallo",
                 contiene="lider")
        out = self.ok("dedup", "--canonical", "1", "--dup", "2",
                      "--by", "lider", "--reason", "mismo fallo")
        self.assertEqual(out["status"], "duplicate")
        self.assertEqual(out["canonical_severity"], "critical")
        dup = self.row(2)
        self.assertEqual(dup["status"], "duplicate")
        dm = json.loads(dup["meta"])
        self.assertEqual(dm["duplicate_of"], 1)
        cm = json.loads(self.row(1)["meta"])
        self.assertEqual([v["seq"] for v in cm["variants"]], [2])
        # Fuera de la cola de verdict; verdict sobre dup bloqueado.
        actions = self.ok("next-actions")["actions"]
        self.assertNotIn(
            2, [a.get("seq") for a in actions
                if a["action"] == "finding-sin-verdict"])
        self.bad("verdict", "2", "--by", "ana", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "prueba real", "--evidence",
                 "evidencia real", contiene="duplicado")
        # Reversible.
        out = self.ok("undedup", "--dup", "2", "--by", "lider")
        self.assertEqual(out["status"], "proposed")
        self.assertEqual(self.row(2)["status"], "proposed")
        cm = json.loads(self.row(1)["meta"])
        self.assertEqual(cm["variants"], [])

    def test_canonico_rechazado_resucita_duplicado(self):
        self.pair()
        self.ok("dedup", "--canonical", "1", "--dup", "2",
                "--by", "lider", "--reason", "mismo fallo")
        self.ok("verdict", "1", "--by", "beto", "--status",
                "rejected", "--final-severity", "baja",
                "--reason", "no es fallo", "--evidence",
                "prueba contraria real")
        self.assertEqual(self.row(2)["status"], "proposed")
        dm = json.loads(self.row(2)["meta"])
        self.assertNotIn("duplicate_of", dm)

    def test_sin_cadenas_ni_autofusion(self):
        self.pair()
        c = self.publish(
            "ana", "norm_url fusiona identidad placement warning "
                   "campana", "scripts/board.py:110")
        self.bad("dedup", "--canonical", "1", "--dup", "1",
                 "--by", "lider", "--reason", "mismo",
                 contiene="mismo")
        self.ok("dedup", "--canonical", "1", "--dup", "2",
                "--by", "lider", "--reason", "mismo fallo")
        # 2 ya es duplicate: no puede ser canonico ni dup otra vez.
        self.bad("dedup", "--canonical", "2", "--dup",
                 str(c["seq"]), "--by", "lider",
                 "--reason", "cadena", contiene="duplicate")
        # 1 es canonico con variantes: no se fusiona dentro de otro.
        self.bad("dedup", "--canonical", str(c["seq"]), "--dup",
                 "1", "--by", "lider", "--reason", "cadena",
                 contiene="canonico")

    def test_duplicate_no_cuenta_como_rejected(self):
        self.pair()
        self.ok("dedup", "--canonical", "1", "--dup", "2",
                "--by", "lider", "--reason", "mismo fallo")
        snap = self.ok("snapshot", "--findings", "--json")
        findings = snap["findings"]
        self.assertEqual(len(findings["duplicates"]), 1)
        self.assertEqual(len(findings["rejected"]), 0)
        self.assertEqual(len(findings["pending"]), 1)
        integ = self.ok("integrity")
        self.assertTrue(integ["ok"], integ)


if __name__ == "__main__":
    unittest.main()

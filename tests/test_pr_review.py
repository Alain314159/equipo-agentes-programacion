import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import pr_review as pr


def finding(**kw):
    base = {"file": "A.kt", "line": 10, "severity": "P1",
            "title": "export lost on recreation",
            "scenario": "picker open rotation loses pending export",
            "evidence": "remember", "fix": "saveable", "check": "rotate",
            "confidence": 0.8, "sources": ["gemini"]}
    base.update(kw)
    return base


class ParseTest(unittest.TestCase):
    def test_fenced_json(self):
        self.assertEqual(pr.parse_json('```json\n{"findings":[]}\n```'),
                         {"findings": []})

    def test_garbage(self):
        self.assertIsNone(pr.parse_json("sin json"))


class DedupTest(unittest.TestCase):
    def test_merges_same_issue(self):
        out = pr.dedup([finding(), finding(
            line=14, sources=["glm"], severity="P2",
            title="pending export lost when activity recreated")])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["sources"], ["gemini", "glm"])
        self.assertEqual(out[0]["severity"], "P1")

    def test_keeps_distinct(self):
        out = pr.dedup([finding(), finding(
            line=12, title="dialog buttons unreachable landscape",
            scenario="short window done button below fold no scroll")])
        self.assertEqual(len(out), 2)


class ValidTest(unittest.TestCase):
    def test_rejects_unknown_file(self):
        self.assertIsNone(pr.valid_finding(finding(file="Z.kt"), ["A.kt"]))

    def test_accepts_basename(self):
        # Basename pelado inequivoco si; prefijo ajeno no (583).
        v = pr.valid_finding(finding(file="A.kt"), ["src/A.kt"])
        self.assertEqual(v["line"], 10)
        self.assertEqual(v["file"], "src/A.kt")
        self.assertIsNone(
            pr.valid_finding(finding(file="x/A.kt"), ["src/A.kt"]))


class EnclosingTest(unittest.TestCase):
    def test_unit_span(self):
        text = ("fun a() {\n val x = 1\n}\n"
                "@Composable\nfun B() {\n Text(\"hi\")\n val y = 2\n}\n")
        out = pr.enclosing_units(text, [7])
        self.assertIn("unidad `B`", out)
        self.assertIn("7:  val y = 2", out)


class ParseStrictTest(unittest.TestCase):
    """Salida no parseable del revisor: degradado, nunca limpio."""

    def test_parse_findings(self):
        self.assertEqual(pr.parse_findings('{"findings":[]}'), [])
        self.assertIsNone(pr.parse_findings("basura sin json"))
        self.assertIsNone(pr.parse_findings('{"otra":[]}'))
        self.assertIsNone(pr.parse_findings('{"findings":"no-lista"}'))
        self.assertIsNone(pr.parse_findings(""))
        self.assertIsNone(pr.parse_findings(None))

    def test_parse_verdicts(self):
        self.assertEqual(pr.parse_verdicts('{"verdicts":[]}'), [])
        self.assertIsNone(pr.parse_verdicts('{"findings":[]}'))

    def test_review_one_unparseable_is_degraded(self):
        with mock.patch.object(
                pr, "call_model",
                return_value=("no soy json", 0.1, None, False)):
            (_n, findings, _s, _e, ok, degraded,
             parse_failures) = pr.review_one("glm", "x", "pkg",
                                             ["A.kt"], 10)
        self.assertEqual(findings, [])
        self.assertFalse(ok)
        self.assertTrue(degraded)
        self.assertEqual(parse_failures, 1)
        # Y ese degradado es exit 3, nunca 0.
        ci = pr.ci_evidence_status("success")
        self.assertEqual(pr.decide_exit(0, degraded, ci), 3)

    def test_review_one_clean_parse_not_degraded(self):
        with mock.patch.object(
                pr, "call_model",
                return_value=('{"findings":[]}', 0.1, None, False)):
            (_n, _f, _s, _e, ok, degraded,
             parse_failures) = pr.review_one("glm", "x", "pkg",
                                             ["A.kt"], 10)
        self.assertTrue(ok)
        self.assertFalse(degraded)
        self.assertEqual(parse_failures, 0)


class CiEvidenceTest(unittest.TestCase):
    def test_missing_is_not_green(self):
        ci = pr.ci_evidence_status(None)
        self.assertFalse(ci["proporcionada"])
        self.assertEqual(ci["estado"], "sin-evidencia")
        self.assertFalse(ci["cuenta_como_verde"])
        # Revision limpia sin CI: exit 0 de revision, pero no verde.
        self.assertEqual(pr.decide_exit(0, False, ci), 0)
        self.assertFalse(pr.es_verde(0, False, ci))

    def test_green_evidence(self):
        ci = pr.ci_evidence_status("gh run 123: success, 0 failed")
        self.assertEqual(ci["estado"], "verde-aportada")
        self.assertTrue(ci["cuenta_como_verde"])
        self.assertTrue(pr.es_verde(0, False, ci))
        self.assertEqual(pr.decide_exit(0, False, ci), 0)

    def test_red_evidence_is_exit_3(self):
        ci = pr.ci_evidence_status("build: 2 failed")
        self.assertEqual(ci["estado"], "roja-aportada")
        self.assertFalse(pr.es_verde(0, False, ci))
        self.assertEqual(pr.decide_exit(0, False, ci), 3)

    def test_inconclusive_evidence_not_green(self):
        ci = pr.ci_evidence_status("ci ejecutandose todavia")
        self.assertEqual(ci["estado"], "aportada-sin-conclusion")
        self.assertFalse(ci["cuenta_como_verde"])

    def test_evidence_from_file(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".log", delete=False) as fh:
            fh.write("tests passed\n")
            path = fh.name
        try:
            ci = pr.ci_evidence_status(path)
        finally:
            os.unlink(path)
        self.assertTrue(ci["cuenta_como_verde"])

    def test_blocking_wins_over_degraded(self):
        ci = pr.ci_evidence_status(None)
        self.assertEqual(pr.decide_exit(1, True, ci), 2)
        self.assertFalse(pr.es_verde(1, False,
                                     pr.ci_evidence_status("success")))


if __name__ == "__main__":
    unittest.main()

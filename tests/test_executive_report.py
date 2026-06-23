from __future__ import annotations

import unittest

from modules.executive_report import ExecutiveReport


def _status(hostname="ubuntu"):
    return {
        "system": {"hostname": hostname},
        "security": {"hardening_score": 70, "posture": "guarded", "findings": [{"severity": "HIGH"}, {"severity": "LOW"}]},
        "health": {"score": 90, "grade": "A", "label": "Ausgezeichnet", "prediction_count": 1},
        "sentinel": {"threat_level": "MEDIUM", "threat_score": 0.3, "signal_count": 2},
        "doctrine": {"state": "safe_mode", "resonance": "MEDIUM"},
        "governance": {
            "mandatory_artifacts": {"completeness_score": 100},
            "risk_classification": {"risk_id": "R1"},
            "compliance_mapping": {"frameworks": ["EU AI Act", "SLSA", "OWASP LLM / GenAI Security"], "mapping": ["a", "b", "c", "d"]},
        },
        "trust": {"status": "ok"},
        "actions": {"items": [{"title": "Firewall aktivieren"}, {"title": "Updates einspielen"}]},
    }


class TestExecutiveReport(unittest.TestCase):
    def setUp(self):
        self.report = ExecutiveReport()

    def test_summary_shape(self):
        s = self.report.summary(_status(), {"autonomy_level": "detect_only", "autonomy_label": "Erkennen & Warnen"})
        self.assertEqual(s["status"], "ok")
        self.assertIsInstance(s["overall_score"], int)
        self.assertEqual(len(s["compliance"]["frameworks"]), 3)
        for fw in s["compliance"]["frameworks"]:
            self.assertIn(fw["status"], {"covered", "partial", "gap"})
            self.assertTrue(0 <= fw["coverage"] <= 100)
        self.assertEqual(s["security"]["critical_findings"], 1)
        self.assertEqual(s["compliance"]["controls_total"], 4)

    def test_overall_score_blend(self):
        # 0.4*90 + 0.4*70 + 0.2*100 = 84
        s = self.report.summary(_status())
        self.assertEqual(s["overall_score"], 84)

    def test_render_html_escapes_hostname(self):
        html_doc = self.report.render_html(_status(hostname="<script>alert(1)</script>"))
        self.assertIn("DOKTRIN-AI Executive Report", html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;", html_doc)

    def test_handles_minimal_status(self):
        s = self.report.summary({})
        self.assertEqual(s["status"], "ok")
        self.assertEqual(s["compliance"]["frameworks"], [])


if __name__ == "__main__":
    unittest.main()

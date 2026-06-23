from __future__ import annotations

import unittest

from modules.health_score import HealthScoreEngine


class TestHealthScore(unittest.TestCase):
    def setUp(self):
        self.engine = HealthScoreEngine()

    def test_healthy_system_scores_high(self):
        result = self.engine.evaluate(
            system={"cpu_percent": 5, "ram_percent": 20, "swap_percent": 0, "disks": [{"percent": 30, "mountpoint": "/", "free_gb": 200}], "load_avg_5m": 0.2, "cpu_count": 8, "zombie_count": 0, "uptime_hours": 10},
            security={"controls": {"pending_updates": 0, "security_updates": 0}},
        )
        self.assertGreaterEqual(result["score"], 90)
        self.assertEqual(result["grade"], "A")
        self.assertEqual(result["predictions"], [])

    def test_stressed_system_scores_low_with_drivers(self):
        result = self.engine.evaluate(
            system={"cpu_percent": 99, "ram_percent": 96, "swap_percent": 70, "disks": [{"percent": 96, "mountpoint": "/", "free_gb": 1.0}], "load_avg_5m": 32, "cpu_count": 4, "zombie_count": 7, "uptime_hours": 1000},
            anomaly={"score": 0.8, "severity": "HIGH"},
            security={"controls": {"pending_updates": 40, "security_updates": 9}},
        )
        self.assertLess(result["score"], 40)
        self.assertEqual(result["grade"], "E")
        components = {d["component"] for d in result["drivers"]}
        self.assertIn("cpu", components)
        self.assertIn("disk", components)
        self.assertIn("patching", components)
        prediction_ids = {p["id"] for p in result["predictions"]}
        self.assertIn("disk_fill", prediction_ids)
        self.assertIn("memory_pressure", prediction_ids)
        self.assertIn("patch_backlog", prediction_ids)

    def test_handles_empty_input(self):
        result = self.engine.evaluate(system={})
        self.assertEqual(result["status"], "ok")
        self.assertIsInstance(result["score"], int)
        self.assertTrue(0 <= result["score"] <= 100)

    def test_predictive_risk_surfaces_prediction(self):
        result = self.engine.evaluate(
            system={"cpu_percent": 10, "ram_percent": 30, "disks": []},
            predictive_risk={"risk_score": 0.8, "explanation": "Trend steigt", "recommended_next_action": "observe"},
        )
        self.assertIn("predictive_risk", {p["id"] for p in result["predictions"]})


if __name__ == "__main__":
    unittest.main()

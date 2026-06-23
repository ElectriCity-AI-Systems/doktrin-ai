from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import app as app_module
from modules.doctrine_brain import DoctrineBrain
from modules.doctrine_memory import DoctrineMemory


class DoctrineBrainTests(unittest.TestCase):
    def test_doctrine_brain_is_deterministic(self):
        brain = DoctrineBrain()
        kwargs = {
            "doctrine": {"state": "safe_mode", "resonance": "HIGH"},
            "security": {"score": 0.52},
            "runtime": {"high_severity_events": 1},
            "gpu": {"risk_score": 0.1},
            "predictive_risk": {"risk_score": 0.51},
            "trust": {"status": "ok"},
            "release_gate": {"latest": {"passed": True}},
            "advisories": {"counts": {"affected": 0}},
            "governance": {"mandatory_artifacts": {"completeness_score": 100}},
        }
        first = brain.evaluate(**kwargs)
        second = brain.evaluate(**kwargs)

        self.assertEqual(first["recommended_state"], second["recommended_state"])
        self.assertEqual(first["blocked_domains"], second["blocked_domains"])
        self.assertEqual(first["summary"], second["summary"])

    def test_doctrine_brain_blocks_release_when_trust_or_gate_fails(self):
        brain = DoctrineBrain()
        verdict = brain.evaluate(
            doctrine={"state": "controlled_apply", "resonance": "LOW"},
            security={"score": 0.2},
            runtime={"high_severity_events": 0},
            gpu={"risk_score": 0.0},
            predictive_risk={"risk_score": 0.1},
            trust={"status": "blocked"},
            release_gate={"latest": {"passed": False}},
            advisories={"counts": {"affected": 1}},
            governance={"mandatory_artifacts": {"completeness_score": 100}},
        )

        self.assertIn("release", verdict["blocked_domains"])
        self.assertEqual(verdict["recommended_state"], "safe_mode")

    def test_doctrine_brain_arbitrates_protection_above_optimization(self):
        brain = DoctrineBrain()
        actions = {
            "summary": "2 priorisierte Massnahmen.",
            "items": [
                {
                    "action_id": "optimize-journal",
                    "title": "Optimize logs",
                    "category": "optimize",
                    "priority": 80,
                    "explain_why": "optimize",
                    "executor_action": "resource.journald_vacuum",
                },
                {
                    "action_id": "protect-firewall",
                    "title": "Protect firewall",
                    "category": "protect",
                    "priority": 78,
                    "explain_why": "protect",
                    "executor_action": "firewall.apply_baseline",
                },
            ],
        }
        verdict = {
            "recommended_state": "safe_mode",
            "blocked_domains": ["optimization"],
            "arbitration_mode": "priority_guarded",
        }
        arbitrated = brain.arbitrate_actions(actions, verdict, doctrine_state="safe_mode")

        self.assertEqual(arbitrated["items"][0]["action_id"], "protect-firewall")
        self.assertEqual(arbitrated["items"][1]["status"], "doctrine_blocked")

    def test_doctrine_memory_deduplicates_identical_verdicts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            memory = DoctrineMemory(memory_path=Path(tmpdir) / "doctrine_memory.jsonl")
            doctrine = {"state": "safe_mode", "resonance": "HIGH"}
            verdict = {
                "recommended_state": "safe_mode",
                "cognitive_mode": "stabilization_brain",
                "arbitration_mode": "priority_guarded",
                "blocked_domains": ["optimization"],
                "tensions": [{"tension_id": "optimization_vs_protection"}],
                "summary": "test",
            }
            first = memory.remember(doctrine=doctrine, verdict=verdict)
            second = memory.remember(doctrine=doctrine, verdict=verdict)
            summary = memory.summary()

        self.assertTrue(first["recorded"])
        self.assertFalse(second["recorded"])
        self.assertEqual(summary["entries"], 1)

    def test_doctrine_brain_and_memory_api_are_visible(self):
        client = app_module.app.test_client()
        brain = client.get("/api/doctrine/brain")
        memory = client.get("/api/doctrine/memory")

        self.assertEqual(brain.status_code, 200)
        self.assertEqual(memory.status_code, 200)
        self.assertIn("doctrine_brain", brain.get_json())
        self.assertIn("doctrine_memory", memory.get_json())


if __name__ == "__main__":
    unittest.main()

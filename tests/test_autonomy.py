from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from modules.autonomy_manager import AutonomyManager


class ReloadSpy:
    def __init__(self):
        self.reloaded = 0

    def reload(self):
        self.reloaded += 1
        return {}


class TestAutonomyManager(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.policies = base / "policies.json"
        self.sentinel = base / "sentinel.json"
        self.policies.write_text(json.dumps({"self_healing_enabled": False, "maintenance_windows": []}), encoding="utf-8")
        self.sentinel.write_text(json.dumps({"enabled": True, "auto_block_sources": False, "daemon": {"self_healing": False}}), encoding="utf-8")
        self.mgr = AutonomyManager(policies_path=self.policies, sentinel_path=self.sentinel)

    def tearDown(self):
        self.tmp.cleanup()

    def test_status_defaults_detect_only(self):
        status = self.mgr.status()
        self.assertEqual(status["autonomy_level"], "detect_only")
        self.assertTrue(status["switches"]["sentinel_enabled"])
        self.assertFalse(status["switches"]["self_healing_enabled"])

    def test_update_persists_and_levels_up(self):
        spy_policy, spy_sentinel = ReloadSpy(), ReloadSpy()
        result = self.mgr.update(
            {"self_healing_enabled": True, "auto_block_sources": True, "bogus": "x"},
            policy_engine=spy_policy, threat_sentinel=spy_sentinel,
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["autonomy_level"], "active_defense")
        # bogus key ignored
        self.assertNotIn("bogus", result.get("changed", {}))
        # persisted to disk
        policies = json.loads(self.policies.read_text())
        sentinel = json.loads(self.sentinel.read_text())
        self.assertTrue(policies["self_healing_enabled"])
        self.assertTrue(sentinel["auto_block_sources"])
        self.assertTrue(sentinel["daemon"]["self_healing"])  # kept consistent
        # reloads triggered
        self.assertEqual(spy_policy.reloaded, 1)
        self.assertEqual(spy_sentinel.reloaded, 1)

    def test_disabling_sentinel_is_blind(self):
        result = self.mgr.update({"sentinel_enabled": False})
        self.assertEqual(result["autonomy_level"], "blind")

    def test_no_valid_keys_fails_closed(self):
        result = self.mgr.update({"nope": True})
        self.assertFalse(result["success"])

    def test_string_coercion(self):
        result = self.mgr.update({"self_healing_enabled": "on"})
        self.assertTrue(result["switches"]["self_healing_enabled"])


if __name__ == "__main__":
    unittest.main()

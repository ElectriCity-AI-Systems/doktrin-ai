from __future__ import annotations

import unittest

from modules.hardening_orchestrator import HardeningOrchestrator, PROFILES


class FakeExecutor:
    """Minimaler Executor-Stub fuer den Haertungs-Orchestrator."""

    def __init__(self, allow_apply: bool = False):
        self.allow_apply = allow_apply
        self.simulated: list[str] = []
        self.applied: list[str] = []

    def catalog(self):
        ids = [
            "firewall.apply_baseline", "ssh.apply_baseline", "fail2ban.enable_sshd",
            "patch.refresh_index", "patch.apply_security_updates",
            "resource.tune_swappiness", "resource.journald_vacuum",
        ]
        return [{"action_id": i, "title": i.title(), "risk_level": "LOW", "category": "x"} for i in ids]

    def simulate(self, action_id, parameters=None):
        self.simulated.append(action_id)
        return {"success": True, "message": f"sim {action_id}", "simulation": {"summary": "ok"}}

    def apply(self, action_id, **kwargs):
        self.applied.append(action_id)
        if self.allow_apply:
            return {"success": True, "message": f"applied {action_id}"}
        # Doktrin blockiert (z. B. observe_only): policy vorhanden => blocked, nicht failed.
        return {"success": False, "message": "blockiert", "policy": {"allowed": False, "reason": "observe_only"}}


class TestHardeningOrchestrator(unittest.TestCase):
    def test_profiles_metadata(self):
        orch = HardeningOrchestrator(FakeExecutor())
        data = orch.profiles()
        ids = {p["profile_id"] for p in data["profiles"]}
        self.assertEqual(ids, set(PROFILES.keys()))
        for profile in data["profiles"]:
            self.assertTrue(profile["steps"])
            self.assertTrue(all(step["registered"] for step in profile["steps"]))

    def test_simulate_runs_all_steps(self):
        ex = FakeExecutor()
        orch = HardeningOrchestrator(ex)
        result = orch.simulate("b2c_default")
        self.assertEqual(result["mode"], "simulate")
        self.assertTrue(result["success"])
        self.assertEqual(result["simulated_ok"], result["step_count"])
        self.assertEqual(len(ex.simulated), len(PROFILES["b2c_default"].steps))

    def test_apply_fail_closed_when_doctrine_blocks(self):
        ex = FakeExecutor(allow_apply=False)
        orch = HardeningOrchestrator(ex)
        result = orch.apply("b2b_server", approved_by="op", doctrine_state="observe_only", resonance="LOW", host_role="ubuntu_control_plane")
        self.assertFalse(result["success"])
        self.assertEqual(result["applied"], 0)
        self.assertEqual(result["blocked"], result["step_count"])
        self.assertIn("blockiert", result["message"].lower())

    def test_apply_succeeds_when_allowed(self):
        ex = FakeExecutor(allow_apply=True)
        orch = HardeningOrchestrator(ex)
        result = orch.apply("b2c_default", approved_by="op", doctrine_state="controlled_apply", resonance="LOW", host_role="ubuntu_control_plane")
        self.assertTrue(result["success"])
        self.assertEqual(result["applied"], result["step_count"])

    def test_unknown_profile_fails_closed(self):
        orch = HardeningOrchestrator(FakeExecutor())
        self.assertFalse(orch.simulate("does_not_exist")["success"])
        self.assertFalse(orch.has_profile("does_not_exist"))


if __name__ == "__main__":
    unittest.main()

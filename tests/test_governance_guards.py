from __future__ import annotations

import datetime
import unittest

import app as app_module
from doktrin_engine import DocktrinEngine, DocktrinState, ResonanceLevel
from modules.change_executor import ChangeExecutor, ChangeRequest, ValidationResult
from modules.commercial_catalog import CommercialCatalog
from modules.governance_manager import GovernanceManager
from modules.operator_auth import OperatorAuth
from modules.security_guard import SecurityGuard
from modules.system_observer import SystemSnapshot


class MemoryRollbackManager:
    def __init__(self):
        self.records = []
        self.restores = []

    def record(self, **kwargs):
        self.records.append(kwargs)

    def snapshot_file(self, filepath):
        return None

    def restore_snapshot(self, snapshot_path, target_path):
        self.restores.append((snapshot_path, target_path))
        return True


class UnknownControlsGuard(SecurityGuard):
    def _ufw_state(self):
        return {"observable": False, "active": None, "error": "permission denied"}

    def _pending_updates(self):
        return {"observable": False, "count": 0, "security_count": 0, "packages": [], "error": "apt unavailable"}

    def _recent_auth_failures(self):
        return {"observable": False, "count": 0, "error": "auth logs unavailable"}


class GovernanceGuardsTests(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()
        self.original_auth = app_module.operator_auth
        self.original_state = app_module.engine.state
        self.original_resonance = app_module.engine.resonance

    def tearDown(self):
        app_module.operator_auth = self.original_auth
        app_module.engine.state = self.original_state
        app_module.engine.resonance = self.original_resonance

    def test_state_transition_requires_operator_token(self):
        app_module.operator_auth = OperatorAuth({"top-secret": "tester"})
        response = self.client.post(
            "/api/state/transition",
            json={"state": "safe_mode", "reason": "Testgrund mit ausreichender Laenge"},
        )
        self.assertEqual(response.status_code, 401)

    def test_state_transition_requires_breakglass_for_less_defensive_target(self):
        app_module.operator_auth = OperatorAuth({"top-secret": "tester"})
        app_module.engine.state = DocktrinState.SAFE_MODE
        app_module.engine.resonance = ResonanceLevel.HIGH
        response = self.client.post(
            "/api/state/transition",
            json={"state": "observe_only", "reason": "Riskanter Downgrade ohne Breakglass"},
            headers={"Authorization": "Bearer top-secret"},
        )
        self.assertEqual(response.status_code, 409)

    def test_state_transition_accepts_token_and_breakglass(self):
        app_module.operator_auth = OperatorAuth({"top-secret": "tester"})
        app_module.engine.state = DocktrinState.SAFE_MODE
        app_module.engine.resonance = ResonanceLevel.HIGH
        response = self.client.post(
            "/api/state/transition",
            json={
                "state": "observe_only",
                "reason": "Riskanter Downgrade mit explizitem Breakglass",
                "breakglass": True,
            },
            headers={"Authorization": "Bearer top-secret"},
        )
        payload = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(payload["success"])
        self.assertEqual(payload["approved_by"]["operator_id"], "tester")

    def test_change_executor_enters_rollback_mode_on_validation_failure(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.SAFE_MODE
        rollback = MemoryRollbackManager()
        executor = ChangeExecutor(engine=engine, rollback_manager=rollback)

        result = executor.execute(
            ChangeRequest(
                change_id="failing-change",
                action_type="apply",
                description="Testaenderung",
                risk_level="HIGH",
                requires_approval=True,
                doctrine_state=engine.state.value,
                mutate=lambda: {"status": "mutated"},
                validate=lambda payload: ValidationResult(ok=False, message=f"ungueltig: {payload['status']}"),
                bypass_apply_guard=True,
            ),
            approved_by="tester",
        )

        self.assertFalse(result["success"])
        self.assertEqual(engine.state, DocktrinState.ROLLBACK_MODE)
        self.assertTrue(any(record["action_type"] == "rollback" for record in rollback.records))

    def test_unknown_security_controls_force_safe_mode(self):
        snapshot = SystemSnapshot(
            timestamp=datetime.datetime.now().isoformat(),
            cpu_percent=10.0,
            cpu_count=4,
            ram_total_gb=16.0,
            ram_used_gb=5.0,
            ram_percent=31.0,
            swap_percent=0.0,
            hostname="guard-test",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
        )
        anomaly = app_module.detector.analyze(snapshot)
        assessment = UnknownControlsGuard().assess(snapshot, anomaly)

        codes = {finding.code for finding in assessment.findings}
        self.assertEqual(assessment.recommended_state, "safe_mode")
        self.assertIn("ufw_status_unknown", codes)
        self.assertIn("update_visibility_unknown", codes)

    def test_commercial_catalog_exposes_priced_offers(self):
        summary = CommercialCatalog().summary()
        self.assertEqual(summary["currency"], "EUR")
        self.assertTrue(any(offer["base_price_eur"] > 0 for offer in summary["offers"]))

    def test_governance_manager_reports_doktrin_8_foundation(self):
        governance = GovernanceManager().build(
            doctrine={
                "state": "observe_only",
                "requires_human_approval": False,
            },
            security={"posture": "guarded"},
            fleet={"summary": {"total_devices": 1}},
        ).to_dict()

        self.assertEqual(governance["doctrine"]["version"], "8.0")
        self.assertIn("verify_source", governance["doctrine"]["action_cycle"])
        self.assertIn("agent_supervised_mode", governance["doctrine"]["states"])
        self.assertGreaterEqual(governance["mandatory_artifacts"]["completeness_score"], 80)


if __name__ == "__main__":
    unittest.main()

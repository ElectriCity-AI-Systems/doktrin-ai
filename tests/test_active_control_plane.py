from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import app as app_module
from doktrin_engine import DocktrinEngine, DocktrinState
from modules.action_planner import ActionPlanner
from modules.change_executor import ChangeExecutor, ChangeRequest, ValidationResult
from modules.operator_auth import OperatorAuth
from modules.policy_engine import PolicyContext, PolicyEngine
from modules.privileged_executor import PrivilegedExecutor, RegisteredAction
from modules.rollback_manager import RollbackManager
from modules.security_guard import SecurityAssessment, SecurityFinding
from modules.system_observer import SystemSnapshot


class ActiveControlPlaneTests(unittest.TestCase):
    def test_observe_only_blocks_mutations(self):
        engine = DocktrinEngine()
        allowed, reason = engine.can_apply_change(
            action_type="protect",
            risk_level="LOW",
            category="containment",
        )
        self.assertFalse(allowed)
        self.assertIn("observe_only", reason)

    def test_safe_mode_allows_only_low_risk_allowlisted_categories(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.SAFE_MODE

        low_allowed, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="LOW",
            category="containment",
        )
        medium_blocked, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="MEDIUM",
            category="containment",
        )
        optimize_blocked, _ = engine.can_apply_change(
            action_type="optimize",
            risk_level="LOW",
            category="optimize",
        )

        self.assertTrue(low_allowed)
        self.assertFalse(medium_blocked)
        self.assertFalse(optimize_blocked)

    def test_policy_engine_is_fail_closed_for_unknown_action(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "policies.json"
            config_path.write_text(json.dumps({"states": {}, "actions": {}}), encoding="utf-8")
            policy = PolicyEngine(config_path=config_path)

            decision = policy.evaluate(
                PolicyContext(
                    action_id="unknown.action",
                    action_type="protect",
                    category="containment",
                    risk_level="LOW",
                    doctrine_state="controlled_apply",
                    resonance="LOW",
                    requires_approval=False,
                    approval_present=True,
                    host_role="ubuntu_control_plane",
                )
            )

        self.assertFalse(decision.allowed)
        self.assertIn("Unbekannter Doctrine-State", decision.reason)

    def test_privileged_executor_rejects_unknown_actions(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.CONTROLLED_APPLY
        executor = PrivilegedExecutor(
            engine=engine,
            change_executor=ChangeExecutor(engine=engine, rollback_manager=RollbackManager()),
            rollback_manager=RollbackManager(),
            policy_engine=PolicyEngine(),
        )

        result = executor.apply(
            "unknown.action",
            approved_by="tester",
            doctrine_state="controlled_apply",
            resonance="LOW",
            host_role="ubuntu_control_plane",
        )

        self.assertFalse(result["success"])
        self.assertIn("Fail-closed", result["message"])

    def test_failed_validation_restores_snapshot_for_ssh_like_change(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.CONTROLLED_APPLY
        rollback = RollbackManager()

        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "sshd_config"
            config_path.write_text("PasswordAuthentication yes\n", encoding="utf-8")

            def mutate():
                config_path.write_text("this is not valid ssh config\n", encoding="utf-8")
                return {"path": str(config_path)}

            executor = ChangeExecutor(engine=engine, rollback_manager=rollback)
            result = executor.execute(
                ChangeRequest(
                    change_id="ssh-test",
                    action_type="protect",
                    category="protect",
                    description="SSH baseline test",
                    risk_level="MEDIUM",
                    requires_approval=True,
                    doctrine_state=engine.state.value,
                    mutate=mutate,
                    snapshot_targets=[str(config_path)],
                    validate=lambda _payload: ValidationResult(ok=False, message="sshd -t fehlgeschlagen"),
                ),
                approved_by="tester",
            )

            self.assertFalse(result["success"])
            self.assertEqual(config_path.read_text(encoding="utf-8"), "PasswordAuthentication yes\n")
            self.assertEqual(engine.state, DocktrinState.ROLLBACK_MODE)

    def test_timed_rollback_is_scheduled_and_executed(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.CONTROLLED_APPLY
        rollback = RollbackManager()
        policy = PolicyEngine()
        executor = PrivilegedExecutor(
            engine=engine,
            change_executor=ChangeExecutor(engine=engine, rollback_manager=rollback),
            rollback_manager=rollback,
            policy_engine=policy,
        )

        rollback_calls: list[str] = []
        executor._actions["firewall.block_source"] = RegisteredAction(
            action_id="firewall.block_source",
            title="Block test source",
            action_type="protect",
            category="containment",
            risk_level="LOW",
            requires_approval=False,
            simulate=lambda _params: {"ok": True},
            apply=lambda params: {"ok": True, "source": params["source"]},
            validate=lambda _result, _params: ValidationResult(ok=True, message="validated"),
            rollback=lambda result, _snapshots: {"ok": True, "message": f"rolled back {result['source']}"},
            timed_rollback_seconds=0,
            default_parameters={"source": "10.0.0.8"},
            self_healing_allowed=True,
        )

        apply_result = executor.apply(
            "firewall.block_source",
            approved_by="tester",
            doctrine_state="controlled_apply",
            resonance="LOW",
            host_role="ubuntu_control_plane",
        )
        self.assertTrue(apply_result["success"])
        self.assertEqual(len(rollback.list_timed_rollbacks()), 1)

        rollback_results = executor.tick_timed_rollbacks("tester")
        self.assertEqual(len(rollback_results), 1)
        self.assertTrue(rollback_results[0]["success"])

    def test_action_planner_emits_fail2ban_remediation(self):
        planner = ActionPlanner()
        snapshot = SystemSnapshot(
            timestamp="2026-04-05T00:00:00",
            cpu_percent=12.0,
            cpu_count=4,
            ram_total_gb=16.0,
            ram_used_gb=4.0,
            ram_percent=25.0,
            swap_percent=0.0,
            hostname="planner-test",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
        )
        security = SecurityAssessment(
            score=0.5,
            posture="elevated",
            hardening_score=50,
            recommended_state="safe_mode",
            findings=[
                SecurityFinding(
                    code="auth_failures_spike",
                    severity="HIGH",
                    title="Auth spike",
                    evidence="22 fehlgeschlagene Auth-Events",
                    recommendation="Fail2ban aktivieren",
                    rollback="Jail deaktivieren",
                    requires_approval=False,
                    recommended_actions=[{"action_id": "fail2ban.enable_sshd", "parameters": {"jail_name": "sshd"}}],
                )
            ],
            controls={"pending_updates": 0, "public_ports": 0, "unexpected_public_ports": 0},
        )
        doctrine = {"can_apply": False, "requires_human_approval": True, "state": "safe_mode", "resonance": "HIGH"}
        fleet = {"summary": {"total_devices": 1}, "server_mode": "single-node seed control plane"}
        governance = {"mandatory_artifacts": {"completeness_score": 100}, "risk_classification": {"risk_id": "R1"}}
        anomaly = type("A", (), {"score": 0.0, "anomalies": [], "severity": "LOW"})()

        plan = planner.build(snapshot, anomaly, security, doctrine, fleet, governance)
        mapped = {item.executor_action for item in plan.items}
        self.assertIn("fail2ban.enable_sshd", mapped)

    def test_api_auth_protects_apply_endpoint(self):
        client = app_module.app.test_client()
        original_auth = app_module.operator_auth
        original_status = app_module.current_status
        original_apply = app_module.privileged_executor.apply

        app_module.operator_auth = OperatorAuth(
            {
                "top-secret": {
                    "operator_id": "tester",
                    "role": "admin",
                    "scopes": ["apply", "rollback", "state_transition", "emergency"],
                }
            }
        )
        app_module.current_status = lambda: {
            "doctrine": {"state": "controlled_apply", "resonance": "LOW"},
            "executor": {"status": "ok"},
            "incidents": [],
            "governance": {"risk_classification": {"risk_id": "R1"}},
            "actions": {"items": []},
            "fleet": {"summary": {"total_devices": 1}, "subscription_ready": True},
            "security": {"posture": "guarded", "hardening_score": 80},
        }
        app_module.privileged_executor.apply = lambda *args, **kwargs: {"success": True, "message": "applied"}

        try:
            denied = client.post("/api/actions/apply/firewall.block_source", json={"parameters": {"source": "1.2.3.4"}})
            allowed = client.post(
                "/api/actions/apply/firewall.block_source",
                json={"parameters": {"source": "1.2.3.4"}},
                headers={"X-Operator-Token": "top-secret"},
            )
        finally:
            app_module.operator_auth = original_auth
            app_module.current_status = original_status
            app_module.privileged_executor.apply = original_apply

        self.assertEqual(denied.status_code, 401)
        self.assertEqual(allowed.status_code, 200)

    def test_emergency_freeze_blocks_mutations(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.EMERGENCY_FREEZE
        allowed, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="LOW",
            category="containment",
        )
        self.assertFalse(allowed)

    def test_self_healing_active_only_allows_self_healing_low_medium(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.SELF_HEALING_ACTIVE

        allowed, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="LOW",
            category="containment",
            requires_approval=False,
            self_healing=True,
        )
        denied_high, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="HIGH",
            category="containment",
            requires_approval=False,
            self_healing=True,
        )
        denied_non_self_heal, _ = engine.can_apply_change(
            action_type="protect",
            risk_level="LOW",
            category="containment",
            requires_approval=False,
            self_healing=False,
        )

        self.assertTrue(allowed)
        self.assertFalse(denied_high)
        self.assertFalse(denied_non_self_heal)


if __name__ == "__main__":
    unittest.main()

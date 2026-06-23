from __future__ import annotations

import datetime
import unittest

from doktrin_engine import DocktrinEngine
from modules.action_planner import ActionPlan, ActionPlanItem
from modules.anomaly_detector import AnomalyReport
from modules.control_plane import UbuntuControlPlane
from modules.security_guard import SecurityAssessment
from modules.system_observer import SystemSnapshot


class StubObserver:
    def snapshot(self):
        return SystemSnapshot(
            timestamp=datetime.datetime.now().isoformat(),
            cpu_percent=20.0,
            cpu_count=4,
            ram_total_gb=16.0,
            ram_used_gb=6.0,
            ram_percent=37.0,
            swap_percent=0.0,
            hostname="cp-host",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
        )


class StubDetector:
    def analyze(self, _snapshot):
        return AnomalyReport(score=0.2, severity="LOW", anomalies=[], recommendations=["OK"])


class StubGuard:
    def assess(self, _snapshot, _anomaly):
        return SecurityAssessment(
            score=0.8,
            posture="critical",
            hardening_score=20,
            recommended_state="containment_mode",
            findings=[],
            controls={"pending_updates": 0, "public_ports": 0},
        )


class StubPlanner:
    def build(self, _snapshot, _anomaly, _security, doctrine, _fleet, _governance):
        return ActionPlan(
            generated_at=datetime.datetime.now().isoformat(),
            autonomy_mode=doctrine.get("autonomy_profile", "human_gated"),
            summary="stub",
            items=[
                ActionPlanItem(
                    action_id="stub",
                    title="Stub",
                    category="observe",
                    priority=1,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="observe_only",
                    target="local_system",
                    summary="stub",
                    rationale="stub",
                    rollback="none",
                    commands=[],
                )
            ],
        )


class StubFleet:
    def sync_local_node(self, _snapshot, _anomaly, _security, _doctrine):
        return {
            "subscription_ready": True,
            "server_mode": "single-node seed control plane",
            "next_stage": "next",
            "plans": [{"tier": "pro"}],
            "tenants": [{"tenant_id": "local-lab", "plan_tier": "pro"}],
            "devices": [],
            "summary": {"total_devices": 1, "tenant_count": 1},
        }


class StubGovernanceStatus:
    def to_dict(self):
        return {
            "doctrine": {"version": "8.0"},
            "risk_classification": {"risk_id": "R1"},
            "mandatory_artifacts": {"completeness_score": 100},
            "ai_management_system": {"control_posture": "managed"},
        }


class StubGovernance:
    def build(self, _doctrine, _security, _fleet):
        return StubGovernanceStatus()


class ControlPlaneTests(unittest.TestCase):
    def test_control_plane_escalates_doctrine_on_critical_security(self):
        engine = DocktrinEngine()
        plane = UbuntuControlPlane(
            engine=engine,
            observer=StubObserver(),
            detector=StubDetector(),
            guard=StubGuard(),
            planner=StubPlanner(),
            fleet=StubFleet(),
            governance=StubGovernance(),
        )

        status = plane.snapshot().to_dict()

        self.assertEqual(status["doctrine"]["state"], "containment_mode")
        self.assertEqual(status["security"]["posture"], "critical")
        self.assertTrue(status["fleet"]["subscription_ready"])
        self.assertEqual(status["management"]["doctrine_version"], "8.0")
        self.assertIn("telemetry", status)
        self.assertIn("predictive_risk", status)
        self.assertIn("evidence", status)


if __name__ == "__main__":
    unittest.main()

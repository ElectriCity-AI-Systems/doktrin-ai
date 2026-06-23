from __future__ import annotations

import datetime
import unittest

from modules.action_planner import ActionPlanner
from modules.anomaly_detector import AnomalyDetector
from modules.security_guard import SecurityAssessment
from modules.security_guard import SecurityGuard
from modules.system_observer import ListeningPortInfo, SystemSnapshot


class StubSecurityGuard(SecurityGuard):
    def _ufw_state(self):
        return {"observable": True, "active": False, "error": ""}

    def _pending_updates(self):
        return {
            "observable": True,
            "count": 32,
            "security_count": 7,
            "packages": ["openssl", "openssh-server", "linux-image"],
            "error": "",
        }

    def _recent_auth_failures(self):
        return {"observable": True, "count": 18, "error": ""}


class SecurityAndActionTests(unittest.TestCase):
    def test_high_risk_snapshot_generates_guarded_action_queue(self):
        snapshot = SystemSnapshot(
            timestamp=datetime.datetime.now().isoformat(),
            cpu_percent=96.0,
            cpu_count=8,
            ram_total_gb=32.0,
            ram_used_gb=29.0,
            ram_percent=91.0,
            swap_percent=55.0,
            listening_ports=[
                ListeningPortInfo(protocol="tcp", address="0.0.0.0", port=6379, process="redis-server", exposed=True),
                ListeningPortInfo(protocol="tcp", address="127.0.0.1", port=5432, process="postgres", exposed=False),
            ],
            hostname="ubuntu-lab",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
            load_avg_1m=18.0,
            load_avg_5m=12.0,
            load_avg_15m=9.0,
            zombie_count=5,
        )

        anomaly = AnomalyDetector().analyze(snapshot)
        security = StubSecurityGuard().assess(snapshot, anomaly)
        doctrine = {
            "can_apply": False,
            "requires_human_approval": True,
            "state": "observe_only",
            "resonance": "HIGH",
        }
        fleet = {
            "summary": {"total_devices": 1},
            "server_mode": "single-node seed control plane",
        }
        governance = {
            "mandatory_artifacts": {"completeness_score": 100},
            "risk_classification": {"risk_id": "R1"},
        }

        plan = ActionPlanner().build(snapshot, anomaly, security, doctrine, fleet, governance)

        action_ids = {item.action_id for item in plan.items}
        self.assertEqual(security.posture, "critical")
        self.assertIn("protect-ufw-baseline", action_ids)
        self.assertIn("protect-upgrade-window", action_ids)
        self.assertIn("protect-public-surface", action_ids)
        self.assertIn("fleet-server-prep", action_ids)
        self.assertEqual(plan.autonomy_mode, "human_gated")

    def test_high_udp_ephemeral_bindings_do_not_count_as_actionable_public_surface(self):
        snapshot = SystemSnapshot(
            timestamp=datetime.datetime.now().isoformat(),
            cpu_percent=12.0,
            cpu_count=8,
            ram_total_gb=32.0,
            ram_used_gb=12.0,
            ram_percent=37.0,
            swap_percent=0.0,
            listening_ports=[
                ListeningPortInfo(protocol="udp", address="0.0.0.0", port=52405, process="firefox", exposed=True),
                ListeningPortInfo(protocol="udp", address="*", port=38963, process="cloudflared", exposed=True),
                ListeningPortInfo(protocol="udp", address="0.0.0.0", port=5353, process="avahi-daemon", exposed=True),
                ListeningPortInfo(protocol="tcp", address="*", port=80, process="nginx", exposed=True),
            ],
            hostname="ubuntu-lab",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
        )

        anomaly = AnomalyDetector().analyze(snapshot)
        security = StubSecurityGuard().assess(snapshot, anomaly)

        self.assertEqual(security.controls["public_ports"], 1)
        self.assertEqual(security.controls["raw_public_bindings"], 4)
        self.assertEqual(security.controls["unexpected_public_ports"], 0)

    def test_high_memory_pressure_creates_profile_action_even_without_high_global_score(self):
        snapshot = SystemSnapshot(
            timestamp=datetime.datetime.now().isoformat(),
            cpu_percent=20.0,
            cpu_count=8,
            ram_total_gb=32.0,
            ram_used_gb=28.0,
            ram_percent=87.9,
            swap_percent=22.0,
            top_processes=[],
            hostname="ubuntu-lab",
            os_info="Ubuntu 24.04 LTS",
            kernel_version="6.8.0",
            logged_in_users=1,
        )

        anomaly = AnomalyDetector().analyze(snapshot)
        doctrine = {
            "can_apply": False,
            "requires_human_approval": True,
            "state": "observe_only",
            "resonance": "MEDIUM",
        }
        fleet = {
            "summary": {"total_devices": 1},
            "server_mode": "single-node seed control plane",
        }
        governance = {
            "mandatory_artifacts": {"completeness_score": 100},
            "risk_classification": {"risk_id": "R1"},
        }

        security = SecurityAssessment(
            score=0.2,
            posture="guarded",
            hardening_score=80,
            recommended_state="observe_only",
            findings=[],
            controls={"pending_updates": 0, "public_ports": 0},
        )

        plan = ActionPlanner().build(snapshot, anomaly, security, doctrine, fleet, governance)
        action_ids = {item.action_id for item in plan.items}
        self.assertIn("profile-memory-pressure", action_ids)


if __name__ == "__main__":
    unittest.main()

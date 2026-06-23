from __future__ import annotations

import datetime
import tempfile
import unittest
from pathlib import Path

from modules.anomaly_detector import AnomalyReport
from modules.fleet_manager import FleetManager
from modules.security_guard import SecurityAssessment
from modules.system_observer import SystemSnapshot


class FleetManagerTests(unittest.TestCase):
    def test_sync_local_node_creates_single_registered_device(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            registry_path = Path(tmpdir) / "fleet_registry.json"
            manager = FleetManager(registry_path=registry_path)

            snapshot = SystemSnapshot(
                timestamp=datetime.datetime.now().isoformat(),
                cpu_percent=12.0,
                cpu_count=4,
                ram_total_gb=16.0,
                ram_used_gb=5.2,
                ram_percent=32.0,
                swap_percent=0.0,
                hostname="local-host",
                os_info="Ubuntu 24.04 LTS",
                kernel_version="6.8.0",
                logged_in_users=1,
            )
            anomaly = AnomalyReport(
                score=0.1,
                severity="LOW",
                anomalies=[],
                recommendations=["System im Normalbetrieb."],
            )
            security = SecurityAssessment(
                score=0.1,
                posture="hardened",
                hardening_score=90,
                recommended_state="observe_only",
                findings=[],
                controls={"pending_updates": 0, "public_ports": 0},
            )
            doctrine = {"state": "observe_only", "resonance": "LOW"}

            summary = manager.sync_local_node(snapshot, anomaly, security, doctrine)
            second_summary = manager.sync_local_node(snapshot, anomaly, security, doctrine)

            self.assertTrue(registry_path.exists())
            self.assertEqual(summary["summary"]["total_devices"], 1)
            self.assertEqual(second_summary["summary"]["total_devices"], 1)
            self.assertEqual(summary["summary"]["tenant_count"], 1)
            self.assertTrue(summary["subscription_ready"])


if __name__ == "__main__":
    unittest.main()

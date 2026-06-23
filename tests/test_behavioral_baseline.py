from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from modules.behavioral_baseline import BehavioralBaseline


def _snapshot(cpu: float, connections: int, ports: list[int], processes: list[tuple[str, float]]) -> dict:
    return {
        "cpu_percent": cpu,
        "ram_percent": 40.0,
        "swap_percent": 0.0,
        "network": {"connections": connections},
        "listening_ports": [{"port": p, "protocol": "tcp", "exposed": True, "process": "svc"} for p in ports],
        "top_processes": [{"name": name, "cpu_percent": pct, "pid": 1} for name, pct in processes],
    }


class BehavioralBaselineTests(unittest.TestCase):
    def _baseline(self, tmp: Path, **cfg) -> BehavioralBaseline:
        config = {"warmup_observations": 10, "flush_every": 2, **cfg}
        return BehavioralBaseline(host_id="test", path=tmp / "baseline.json", config=config)

    def test_learns_and_persists_normal_profile(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            baseline = self._baseline(tmp)
            for index in range(12):
                baseline.observe(
                    _snapshot(10.0 + (index % 3), 30 + (index % 4), [22, 80], [("sshd", 1.0), ("nginx", 2.0)]),
                    {"failed_auth_events_recent": 1},
                    learn=True,
                )
            baseline.flush()

            summary = baseline.summary()
            self.assertTrue(summary["warmed_up"])
            self.assertEqual(summary["maturity"], 1.0)
            self.assertIn("22/tcp", summary["known_public_ports"])
            self.assertIn("sshd", summary["known_processes"])

            reloaded = self._baseline(tmp)
            self.assertGreaterEqual(reloaded.summary()["observations"], 10)

    def test_detects_new_port_and_rare_process_and_deviation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            baseline = self._baseline(Path(tmpdir))
            for _ in range(12):
                baseline.observe(_snapshot(10.0, 30, [22, 80], [("sshd", 1.0)]), {"failed_auth_events_recent": 1}, learn=True)

            evaluation = baseline.evaluate(
                _snapshot(95.0, 400, [22, 80, 3306], [("sshd", 1.0), ("xmrig", 88.0)]),
                {"failed_auth_events_recent": 40},
            )
            new_ports = {port["key"] for port in evaluation["new_public_ports"]}
            self.assertIn("3306/tcp", new_ports)
            self.assertNotIn("22/tcp", new_ports)

            rare_names = {proc["name"] for proc in evaluation["rare_processes"]}
            self.assertIn("xmrig", rare_names)

            self.assertGreater(evaluation["deviations"]["connections"], 3.0)
            self.assertGreater(evaluation["deviations"]["auth_failure_rate"], 3.0)

    def test_learn_false_does_not_poison_baseline(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            baseline = self._baseline(Path(tmpdir))
            for _ in range(12):
                baseline.observe(_snapshot(10.0, 30, [22], [("sshd", 1.0)]), {"failed_auth_events_recent": 0}, learn=True)
            observations_before = baseline.summary()["observations"]

            # Simulated attack observations must not move the learned normal.
            for _ in range(5):
                baseline.observe(_snapshot(99.0, 900, [4444], [("xmrig", 95.0)]), {"failed_auth_events_recent": 80}, learn=False)

            summary = baseline.summary()
            self.assertEqual(summary["observations"], observations_before)
            self.assertNotIn("4444/tcp", summary["known_public_ports"])
            self.assertNotIn("xmrig", summary["known_processes"])


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from modules.threat_sentinel import ThreatSentinel


def _sentinel(tmp: Path, **overrides) -> ThreatSentinel:
    sentinel = ThreatSentinel(config_path=Path("/nonexistent-sentinel-config"), state_path=tmp / "fp.json")
    sentinel.config.update(overrides)
    return sentinel


def _prime_auth(sentinel: ThreatSentinel, lines: list[str]) -> dict:
    intel = sentinel._parse_auth_lines(lines)
    sentinel._auth_cache = (time.time(), intel)
    return intel


_CALM_SNAPSHOT = {"cpu_percent": 5.0, "network": {"connections": 10}, "listening_ports": [], "top_processes": []}
_WARM_BASELINE = {
    "warmed_up": True,
    "maturity": 1.0,
    "deviations": {"auth_failure_rate": 0.0, "connections": 0.0},
    "new_public_ports": [],
    "rare_processes": [],
}


class ThreatSentinelTests(unittest.TestCase):
    def test_auth_parser_counts_failures_and_accepted_sources(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir))
            lines = ["Failed password for invalid user a from 203.0.113.5 port 1 ssh2"] * 8 + [
                "Accepted password for root from 203.0.113.5 port 2 ssh2",
            ]
            intel = sentinel._parse_auth_lines(lines)
            self.assertTrue(intel["observable"])
            self.assertEqual(intel["total_failures"], 8)
            self.assertEqual(intel["top_failure_source"], ("203.0.113.5", 8))
            self.assertIn("203.0.113.5", intel["accepted_sources"])

    def test_brute_force_signal_recommends_self_healing_fail2ban(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir))
            _prime_auth(sentinel, [])
            evaluation = sentinel.evaluate(
                _CALM_SNAPSHOT,
                {"controls": {"failed_auth_events_recent": 30}},
                _WARM_BASELINE,
            )
            categories = {sig["category"]: sig for sig in evaluation["signals"]}
            self.assertIn("brute_force", categories)
            self.assertEqual(categories["brute_force"]["recommended_action"], "fail2ban.enable_sshd")
            self.assertTrue(categories["brute_force"]["self_healing_allowed"])

    def test_credential_compromise_is_critical_and_not_self_healing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir))
            lines = ["Failed password for root from 198.51.100.7 port 1 ssh2"] * 7 + [
                "Accepted publickey for root from 198.51.100.7 port 2 ssh2",
            ]
            _prime_auth(sentinel, lines)
            evaluation = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {}}, _WARM_BASELINE)
            compromise = [sig for sig in evaluation["signals"] if sig["category"] == "credential_compromise"]
            self.assertTrue(compromise)
            self.assertEqual(compromise[0]["severity"], "CRITICAL")
            self.assertFalse(compromise[0]["self_healing_allowed"])
            self.assertEqual(evaluation["threat_level"], "CRITICAL")

    def test_new_port_and_suspicious_process_from_baseline(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir))
            _prime_auth(sentinel, [])
            baseline = {
                **_WARM_BASELINE,
                "new_public_ports": [{"key": "3306/tcp", "port": 3306, "process": "evil"}],
                "rare_processes": [{"name": "xmrig", "cpu_percent": 90.0, "learned_count": 0, "pid": 7}],
            }
            evaluation = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {}}, baseline)
            categories = {sig["category"] for sig in evaluation["signals"]}
            self.assertIn("new_listening_port", categories)
            self.assertIn("suspicious_process", categories)

    def test_disabled_sentinel_emits_no_signals(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir), enabled=False)
            evaluation = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {"failed_auth_events_recent": 99}}, _WARM_BASELINE)
            self.assertFalse(evaluation["enabled"])
            self.assertEqual(evaluation["signals"], [])

    def test_persistence_change_detected_on_second_pass(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            watched = tmp / "authorized_keys"
            watched.write_text("ssh-ed25519 AAAA original\n", encoding="utf-8")
            sentinel = _sentinel(tmp, persistence_watch=[str(watched)], persistence_cache_seconds=0.0)
            _prime_auth(sentinel, [])

            first = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {}}, _WARM_BASELINE)
            self.assertFalse([s for s in first["signals"] if s["category"] == "persistence_change"])

            watched.write_text("ssh-ed25519 AAAA original\nssh-rsa BBBB attacker-key\n", encoding="utf-8")
            second = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {}}, _WARM_BASELINE)
            persistence = [s for s in second["signals"] if s["category"] == "persistence_change"]
            self.assertTrue(persistence)
            self.assertEqual(persistence[0]["severity"], "HIGH")

    def test_findings_shape_maps_self_healing_to_approval(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = _sentinel(Path(tmpdir))
            _prime_auth(sentinel, [])
            evaluation = sentinel.evaluate(_CALM_SNAPSHOT, {"controls": {"failed_auth_events_recent": 30}}, _WARM_BASELINE)
            findings = sentinel.as_security_findings(evaluation)
            brute = next(f for f in findings if f["code"] == "sentinel_brute_force")
            self.assertFalse(brute["requires_approval"])
            self.assertEqual(brute["recommended_actions"][0]["action_id"], "fail2ban.enable_sshd")
            self.assertTrue(brute["recommended_actions"][0]["self_healing_allowed"])


if __name__ == "__main__":
    unittest.main()

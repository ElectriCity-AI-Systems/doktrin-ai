from __future__ import annotations

import datetime
import os
import tempfile
import unittest
from pathlib import Path

from modules.subscription_manager import SubscriptionManager, TRIAL_DAYS
from modules.enrollment_manager import EnrollmentManager, ALLOWED_REMOTE_ACTIONS
from modules.capacity_planner import CapacityPlanner


class TestSubscription(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "subs.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_trial_is_entitled_for_30_days(self):
        sub = SubscriptionManager(storage_path=self.path)
        s = sub.start_trial("acme")
        self.assertEqual(s["state"], "trial")
        self.assertTrue(s["entitled"])
        self.assertEqual(s["days_remaining"], TRIAL_DAYS)
        self.assertEqual(s["device_cap"], 10)

    def test_trial_expires_and_blocks(self):
        past = lambda: datetime.datetime.now() - datetime.timedelta(days=TRIAL_DAYS + 5)
        SubscriptionManager(storage_path=self.path, now_fn=past).start_trial("acme")
        sub = SubscriptionManager(storage_path=self.path)  # now = real now
        s = sub.status("acme")
        self.assertEqual(s["state"], "expired")
        self.assertFalse(s["entitled"])
        self.assertEqual(s["device_cap"], 0)

    def test_activation_entitles(self):
        sub = SubscriptionManager(storage_path=self.path)
        sub.start_trial("acme")
        s = sub.activate("acme", "pro")
        self.assertEqual(s["state"], "active")
        self.assertTrue(s["entitled"])
        self.assertEqual(s["device_cap"], 25)


class TestEnrollment(unittest.TestCase):
    def setUp(self):
        os.environ["DOKTRIN_FLEET_SECRET"] = "unit-test-secret"
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.sub = SubscriptionManager(storage_path=base / "subs.json")
        self.enr = EnrollmentManager(self.sub, storage_path=base / "enr.json")
        self.sub.start_trial("acme")

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_flow_and_token_is_one_time(self):
        issued = self.enr.issue_enrollment("acme")
        self.assertTrue(issued["success"])
        dev = self.enr.enroll_device(issued["token"], {"hostname": "edge-1"})
        self.assertTrue(dev["success"])
        # reuse must fail
        self.assertFalse(self.enr.enroll_device(issued["token"], {})["success"])

    def test_unentitled_tenant_cannot_enroll(self):
        self.assertFalse(self.enr.issue_enrollment("unknown-tenant")["success"])

    def test_device_cap_enforced(self):
        for _ in range(10):
            tok = self.enr.issue_enrollment("acme")
            self.assertTrue(tok["success"])
            self.enr.enroll_device(tok["token"], {})
        self.assertFalse(self.enr.issue_enrollment("acme")["success"])  # 11th blocked

    def test_command_allowlist_and_signed_heartbeat(self):
        tok = self.enr.issue_enrollment("acme")
        dev = self.enr.enroll_device(tok["token"], {})
        did, secret = dev["device_id"], dev["device_secret"]
        self.assertTrue(self.enr.enqueue_command(did, "fail2ban.enable_sshd")["success"])
        self.assertFalse(self.enr.enqueue_command(did, "rm.-rf")["success"])
        payload = {"ts": "x", "posture": {"health": 90}}
        sig = self.enr.sign_payload(secret, payload)
        hb = self.enr.device_heartbeat(did, payload, sig)
        self.assertTrue(hb["success"])
        self.assertEqual([c["action_id"] for c in hb["commands"]], ["fail2ban.enable_sshd"])
        self.assertFalse(self.enr.device_heartbeat(did, payload, "bad")["success"])

    def test_revoke_blocks_device(self):
        tok = self.enr.issue_enrollment("acme")
        dev = self.enr.enroll_device(tok["token"], {})
        self.enr.revoke_device(dev["device_id"])
        sig = self.enr.sign_payload(dev["device_secret"], {"x": 1})
        self.assertFalse(self.enr.device_heartbeat(dev["device_id"], {"x": 1}, sig)["success"])

    def test_allowlist_only_reversible(self):
        self.assertNotIn("shell.exec", ALLOWED_REMOTE_ACTIONS)
        self.assertIn("rollback.execute", ALLOWED_REMOTE_ACTIONS)


class TestCapacity(unittest.TestCase):
    def test_more_ram_more_devices(self):
        cap = CapacityPlanner()
        small = cap.compute(4, 4)["max_devices"]
        big = cap.compute(4, 32)["max_devices"]
        self.assertGreater(big, small)

    def test_reference_table_shape(self):
        table = CapacityPlanner().reference_table()
        self.assertEqual(len(table["tiers"]), 4)
        for row in table["tiers"]:
            self.assertIn(row["bottleneck"], {"cpu", "ram", "bandwidth"})
            self.assertGreater(row["max_devices"], 0)
            self.assertGreaterEqual(row["standard_customers"], row["pro_customers"])

    def test_overrides_change_result(self):
        cap = CapacityPlanner()
        base = cap.compute(4, 8)["max_devices"]
        lean = cap.compute(4, 8, overrides={"ram_mb_per_device": 0.5})["max_devices"]
        self.assertGreater(lean, base)


if __name__ == "__main__":
    unittest.main()

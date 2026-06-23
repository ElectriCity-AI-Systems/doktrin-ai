from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from modules import licensing
from modules.license_manager import LicenseManager, PRO_FEATURES


class TestLicensing(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = licensing.generate_keypair()
        self._orig_pub = licensing.PUBLIC_KEY_B64
        licensing.PUBLIC_KEY_B64 = self.pub  # use an ephemeral keypair for tests

    def tearDown(self):
        licensing.PUBLIC_KEY_B64 = self._orig_pub

    def test_sign_verify_roundtrip(self):
        key = licensing.sign("Jane Doe", "jane@example.com", self.priv)
        lic = licensing.verify(key)
        self.assertIsNotNone(lic)
        self.assertEqual(lic.name, "Jane Doe")
        self.assertEqual(lic.email, "jane@example.com")
        self.assertEqual(lic.edition, "pro")
        self.assertTrue(licensing.is_valid(key))

    def test_tampered_key_is_invalid(self):
        key = licensing.sign("J", "j@x.com", self.priv)
        self.assertIsNone(licensing.verify(key[:-4] + "AAAA"))

    def test_key_from_other_signer_is_invalid(self):
        other_priv, _ = licensing.generate_keypair()
        key = licensing.sign("J", "j@x.com", other_priv)  # signed by the wrong key
        self.assertIsNone(licensing.verify(key))

    def test_garbage_and_empty_invalid(self):
        self.assertFalse(licensing.is_valid(""))
        self.assertIsNone(licensing.verify("not-a-key"))
        self.assertIsNone(licensing.verify("a.b"))


class TestLicenseManager(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = licensing.generate_keypair()
        self._orig_pub = licensing.PUBLIC_KEY_B64
        licensing.PUBLIC_KEY_B64 = self.pub
        self.tmp = tempfile.TemporaryDirectory()
        self.lm = LicenseManager(storage_path=Path(self.tmp.name) / "license.json")

    def tearDown(self):
        licensing.PUBLIC_KEY_B64 = self._orig_pub
        self.tmp.cleanup()

    def test_free_by_default_locks_pro_features(self):
        self.assertEqual(self.lm.edition(), "free")
        self.assertFalse(self.lm.is_pro())
        for feat in PRO_FEATURES:
            self.assertFalse(self.lm.has_feature(feat))
        # unknown / free feature is always allowed
        self.assertTrue(self.lm.has_feature("overview"))

    def test_activate_unlocks_and_persists(self):
        key = licensing.sign("Pierre", "p@x.com", self.priv)
        res = self.lm.activate(key)
        self.assertTrue(res["success"])
        self.assertEqual(self.lm.edition(), "pro")
        for feat in PRO_FEATURES:
            self.assertTrue(self.lm.has_feature(feat))
        # persisted: a fresh manager on the same file is still PRO
        fresh = LicenseManager(storage_path=self.lm.storage_path)
        self.assertTrue(fresh.is_pro())

    def test_invalid_key_rejected(self):
        res = self.lm.activate("garbage")
        self.assertFalse(res["success"])
        self.assertEqual(self.lm.edition(), "free")

    def test_deactivate(self):
        key = licensing.sign("P", "p@x.com", self.priv)
        self.lm.activate(key)
        self.lm.deactivate()
        self.assertFalse(self.lm.is_pro())


if __name__ == "__main__":
    unittest.main()

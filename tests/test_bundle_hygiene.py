from __future__ import annotations

import unittest

from modules.bundle_sanitizer import BundleSanitizer


class BundleHygieneTests(unittest.TestCase):
    def test_env_and_venv_artifacts_block_release_bundle(self):
        sanitizer = BundleSanitizer()
        report = sanitizer.scan(
            [
                ".env",
                ".venv/bin/python",
                "__pycache__/module.pyc",
                "app.py",
            ]
        )

        self.assertFalse(report["passed"])
        self.assertIn(".env", report["blocked_paths"])
        self.assertIn(".venv/bin/python", report["blocked_paths"])
        self.assertIn("__pycache__/module.pyc", report["removed_paths"])


if __name__ == "__main__":
    unittest.main()

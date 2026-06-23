from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from modules.secret_guard import SecretGuard


class SecretGuardTests(unittest.TestCase):
    def test_secret_guard_blocks_env_and_detects_credentials(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_path = root / ".env"
            env_path.write_text("GEMINI_API_KEY=super-secret-key\n", encoding="utf-8")

            report = SecretGuard().scan_paths(root, [".env"])

        self.assertFalse(report["passed"])
        kinds = {item["kind"] for item in report["findings"]}
        self.assertIn("env_file", kinds)
        self.assertIn("gemini_api_key", kinds)


if __name__ == "__main__":
    unittest.main()

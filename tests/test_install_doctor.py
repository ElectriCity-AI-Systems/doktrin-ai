from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from modules.install_doctor import InstallDoctor


class InstallDoctorTests(unittest.TestCase):
    def test_install_doctor_blocks_missing_release_artifacts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = Path(tmpdir) / "bundle"
            bundle_dir.mkdir(parents=True, exist_ok=True)
            report = InstallDoctor().run(bundle_dir=bundle_dir, target_dir=Path(tmpdir))

        self.assertEqual(report["status"], "block")
        failing = {item["check_id"]: item["status"] for item in report["checks"]}
        self.assertEqual(failing["release_manifest"], "block")
        self.assertEqual(failing["release_archive"], "block")


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.release_test_utils import create_minimal_release_project, make_release_builder, signed_release_environment


class ReproducibleBuildsTests(unittest.TestCase):
    def test_build_drift_is_explained(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "project"
            export_dir = Path(tmpdir) / "exports"
            root.mkdir(parents=True, exist_ok=True)
            create_minimal_release_project(root)

            with signed_release_environment():
                builder = make_release_builder(root, export_dir)
                first = builder.build("dev")
                (root / "app.py").write_text("print('changed')\n", encoding="utf-8")
                second = builder.build("dev")
                status = builder.status()["reproducibility"]

        self.assertNotEqual(first["release_id"], second["release_id"])
        self.assertEqual(status["status"], "drift")
        self.assertTrue(any(item["path"] == "app.py" for item in status["drift"]))


if __name__ == "__main__":
    unittest.main()

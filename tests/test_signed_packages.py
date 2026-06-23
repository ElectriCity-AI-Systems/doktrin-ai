from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from modules.artifact_trust import ArtifactTrust
from modules.policy_package_manager import DoctrinePackageManager, PolicyPackageManager
from modules.provenance_engine import ProvenanceEngine
from modules.release_gate import ReleaseGate


class SignedPackageTests(unittest.TestCase):
    def test_unsigned_policy_package_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            export_dir = Path(tmpdir) / "packages"
            provenance = ProvenanceEngine(db_path=Path(tmpdir) / "prov.db", schema_path=Path(__file__).resolve().parent.parent / "storage" / "provenance_schema.sql")
            manager = PolicyPackageManager(
                export_dir=export_dir,
                trust=ArtifactTrust(),
                provenance=provenance,
                release_gate=ReleaseGate(),
            )
            package = manager.export_package("baseline", {"policy": "value"}, version="1.0")
            result = manager.import_package(package, doctrine_state="controlled_apply")

        self.assertFalse(result["accepted"])
        self.assertFalse(result["verification"]["verified"])

    def test_unsigned_doctrine_package_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            export_dir = Path(tmpdir) / "packages"
            provenance = ProvenanceEngine(db_path=Path(tmpdir) / "prov.db", schema_path=Path(__file__).resolve().parent.parent / "storage" / "provenance_schema.sql")
            manager = DoctrinePackageManager(
                export_dir=export_dir,
                trust=ArtifactTrust(),
                provenance=provenance,
                release_gate=ReleaseGate(),
            )
            package = manager.export_package("doktrin", {"policy": "value"}, version="8.0")
            result = manager.import_package(package, doctrine_state="controlled_apply")

        self.assertFalse(result["accepted"])
        self.assertFalse(result["verification"]["verified"])


if __name__ == "__main__":
    unittest.main()

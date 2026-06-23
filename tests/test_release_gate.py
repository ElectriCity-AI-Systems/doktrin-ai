from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import app as app_module
from modules.operator_auth import OperatorAuth
from modules.release_gate import ReleaseGate
from scripts.install_release import install_release
from scripts.rollback_release import rollback_release
from tests.release_test_utils import create_minimal_release_project, make_release_builder, signed_release_environment


class ReleaseGateTests(unittest.TestCase):
    def test_release_gate_returns_deterministic_status(self):
        gate = ReleaseGate()
        candidate = {
            "profile": "prod",
            "tests_passed": True,
            "provenance_present": True,
            "signature_valid": True,
            "sbom_export_succeeded": True,
            "aibom_export_succeeded": True,
            "required_approvals_present": True,
            "policy_compatibility_passed": True,
            "rollback_plan_available": True,
            "hygiene_scan_passed": True,
            "secret_scan_passed": True,
            "reproducibility_check_passed": True,
            "signed_policy_package_present": True,
            "signed_doctrine_package_present": True,
            "attestation_present": True,
            "docs_minimum_present": True,
            "install_doctor_passed": True,
            "smoke_tests_passed": True,
            "rollback_bundle_present": True,
            "doctrine_state": "controlled_apply",
        }

        first = gate.evaluate(candidate, profile="prod")
        second = gate.evaluate(candidate, profile="prod")

        self.assertEqual(first, second)
        self.assertTrue(first["passed"])

    def test_clean_bundle_can_be_installed_in_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "project"
            export_dir = Path(tmpdir) / "exports"
            target_dir = Path(tmpdir) / "install"
            root.mkdir(parents=True, exist_ok=True)
            target_dir.mkdir(parents=True, exist_ok=True)
            create_minimal_release_project(root)

            with signed_release_environment():
                builder = make_release_builder(root, export_dir)
                built = builder.build("dev")
                result = install_release(Path(built["bundle_dir"]), target_dir, dry_run=False, skip_deps=True)
                state_exists = (target_dir / ".doktrin_release_state.json").exists()
                release_root_exists = Path(result.get("release_root", "")).exists()

        self.assertTrue(result["success"])
        self.assertTrue(state_exists)
        self.assertTrue(release_root_exists)

    def test_rollback_release_path_exists_and_works_in_dry_run(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            state_path = target_dir / ".doktrin_release_state.json"
            state_path.write_text(
                json.dumps(
                    {
                        "current_release": "/srv/doktrin/current",
                        "previous_release": "/srv/doktrin/previous",
                        "venv": "/srv/doktrin/.venv",
                    },
                    indent=2,
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            result = rollback_release(target_dir, dry_run=True)

        self.assertTrue(result["success"])
        self.assertEqual(result["rollback_target"], "/srv/doktrin/previous")

    def test_release_build_endpoint_requires_operator_token(self):
        client = app_module.app.test_client()
        original_auth = app_module.operator_auth
        original_status = app_module.current_status
        original_execute = app_module.change_executor.execute

        app_module.operator_auth = OperatorAuth(
            {
                "release-secret": {
                    "operator_id": "release-tester",
                    "role": "admin",
                    "scopes": ["release_build"],
                }
            }
        )
        app_module.current_status = lambda: {"doctrine": {"state": "controlled_apply", "resonance": "LOW"}}
        app_module.change_executor.execute = lambda *args, **kwargs: {"success": True, "validation": {"message": "ok"}, "result": {"release_id": "rel-1"}}

        try:
            denied = client.post("/api/release/build", json={"profile": "dev"})
            allowed = client.post("/api/release/build", json={"profile": "dev"}, headers={"X-Operator-Token": "release-secret"})
        finally:
            app_module.operator_auth = original_auth
            app_module.current_status = original_status
            app_module.change_executor.execute = original_execute

        self.assertEqual(denied.status_code, 401)
        self.assertEqual(allowed.status_code, 200)


if __name__ == "__main__":
    unittest.main()

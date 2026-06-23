from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import app as app_module
from doktrin_engine import DocktrinEngine, DocktrinState
from modules.artifact_trust import ArtifactTrust
from modules.change_executor import ChangeExecutor, ChangeRequest, ValidationResult
from modules.control_mapper import ControlMapper
from modules.intoto_adapter import IntotoAdapter
from modules.oscal_exporter import OSCALExporter
from modules.policy_package_manager import PolicyPackageManager
from modules.provenance_engine import ProvenanceEngine
from modules.release_gate import ReleaseGate
from modules.rollback_manager import RollbackManager
from modules.sbom_manager import SBOMManager
from modules.sigstore_adapter import SigstoreAdapter
from modules.advisory_intake import AdvisoryIntake
from modules.vex_manager import VEXManager
from modules.operator_auth import OperatorAuth


class TrustFabricTests(unittest.TestCase):
    def test_unsigned_required_artifact_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            trust = ArtifactTrust(
                config_path=tmp / "trust_policy.yaml",
                identities_path=tmp / "trusted_identities.yaml",
            )
            (tmp / "trust_policy.yaml").write_text(
                json.dumps({"enabled": True, "required_artifact_types": ["policy_package"], "artifact_policies": {"policy_package": {"verification_required": True}}}),
                encoding="utf-8",
            )
            (tmp / "trusted_identities.yaml").write_text(json.dumps({"identities": []}), encoding="utf-8")
            trust.reload()
            result = trust.verify_artifact(
                artifact_id="policy_package:test:1.0",
                artifact_type="policy_package",
                package={"package_name": "test", "version": "1.0", "payload": {}, "created_at": "2026-04-06T00:00:00"},
                persist=False,
            )

        self.assertFalse(result["verified"])
        self.assertTrue(result["fail_closed"])

    def test_invalid_signature_is_rejected(self):
        previous_secret = os.environ.get("DOKTRIN_POLICY_FEDERATION_SECRET")
        previous_signer = os.environ.get("DOKTRIN_PACKAGE_SIGNER")
        os.environ["DOKTRIN_POLICY_FEDERATION_SECRET"] = "unit-test-secret"
        os.environ["DOKTRIN_PACKAGE_SIGNER"] = "local-operator"
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                trust = ArtifactTrust(
                    config_path=tmp / "trust_policy.yaml",
                    identities_path=tmp / "trusted_identities.yaml",
                )
                (tmp / "trust_policy.yaml").write_text(
                    json.dumps(
                        {
                            "enabled": True,
                            "required_artifact_types": ["policy_package"],
                            "artifact_policies": {"policy_package": {"verification_required": True, "expected_signer": "local-operator"}},
                        }
                    ),
                    encoding="utf-8",
                )
                (tmp / "trusted_identities.yaml").write_text(
                    json.dumps({"identities": [{"id": "local-operator", "issuer": "local-hmac", "artifact_types": ["policy_package"]}]}),
                    encoding="utf-8",
                )
                trust.reload()
                manager = PolicyPackageManager(
                    export_dir=tmp / "packages",
                    trust=trust,
                    provenance=ProvenanceEngine(db_path=tmp / "prov.db", schema_path=Path(__file__).resolve().parent.parent / "storage" / "provenance_schema.sql"),
                    release_gate=ReleaseGate(config_path=tmp / "release_gate.yaml"),
                )
                (tmp / "release_gate.yaml").write_text(json.dumps({"enabled": True, "required_checks": []}), encoding="utf-8")
                package = manager.export_package("baseline", {"policy": "value"}, version="1.0")
                package["signature"] = "tampered"
                result = trust.verify_artifact(
                    artifact_id="policy_package:baseline:1.0",
                    artifact_type="policy_package",
                    package=package,
                    persist=False,
                )
        finally:
            if previous_secret is None:
                os.environ.pop("DOKTRIN_POLICY_FEDERATION_SECRET", None)
            else:
                os.environ["DOKTRIN_POLICY_FEDERATION_SECRET"] = previous_secret
            if previous_signer is None:
                os.environ.pop("DOKTRIN_PACKAGE_SIGNER", None)
            else:
                os.environ["DOKTRIN_PACKAGE_SIGNER"] = previous_signer

        self.assertFalse(result["verified"])
        self.assertIn("ungueltig", result["reason"])

    def test_missing_provenance_blocks_release_gate(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "release_gate.yaml"
            config_path.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "required_checks": [
                            "tests_passed",
                            "provenance_present",
                            "signature_valid",
                            "sbom_export_succeeded",
                            "required_approvals_present",
                            "policy_compatibility_passed",
                            "rollback_plan_available",
                        ]
                    }
                ),
                encoding="utf-8",
            )
            gate = ReleaseGate(config_path=config_path)
            result = gate.evaluate(
                {
                    "tests_passed": True,
                    "provenance_present": False,
                    "signature_valid": True,
                    "sbom_export_succeeded": True,
                    "required_approvals_present": True,
                    "policy_compatibility_passed": True,
                    "rollback_plan_available": True,
                    "doctrine_state": "controlled_apply",
                }
            )

        self.assertFalse(result["passed"])
        self.assertIn("Provenance-Nachweis fehlt.", result["blocking_reasons"])

    def test_sbom_export_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = SBOMManager(export_dir=Path(tmpdir))
            first = manager.export("operations")
            second = manager.export("operations")

        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(first["components"], second["components"])

    def test_advisory_matching_against_components_works(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "advisory_sources.yaml"
            config_path.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "manual_advisories": [
                            {
                                "advisory_id": "ADV-1",
                                "title": "Runtime issue",
                                "severity": "HIGH",
                                "affected_components": ["runtime-adapter"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            intake = AdvisoryIntake(config_path=config_path)
            advisories = intake.advisories()
            relevance = VEXManager().evaluate(advisories, [{"name": "runtime-adapter", "version": "local"}])

        self.assertEqual(relevance["items"][0]["status"], "affected")
        self.assertEqual(relevance["items"][0]["matched_components"], ["runtime-adapter"])

    def test_oscal_export_produces_structured_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            exporter = OSCALExporter(export_dir=Path(tmpdir), mapper=ControlMapper())
            payload = exporter.export(
                {
                    "doctrine": {"state": "safe_mode", "requires_human_approval": True},
                    "security": {"posture": "guarded"},
                    "executor": {"recent_executions": [], "timed_rollbacks_pending": 0},
                    "telemetry": {"total_events": 4},
                    "governance": {"risk_classification": {"risk_id": "R1"}},
                },
                profile_name="baseline",
            )

        self.assertIn("control_catalog_fragment", payload)
        self.assertIn("component_record", payload)
        self.assertIn("assessment_evidence", payload)

    def test_policy_package_compatibility_check(self):
        previous_secret = os.environ.get("DOKTRIN_POLICY_FEDERATION_SECRET")
        os.environ["DOKTRIN_POLICY_FEDERATION_SECRET"] = "unit-test-secret"
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                manager = PolicyPackageManager(
                    export_dir=Path(tmpdir),
                    provenance=ProvenanceEngine(db_path=Path(tmpdir) / "prov.db", schema_path=Path(__file__).resolve().parent.parent / "storage" / "provenance_schema.sql"),
                    release_gate=ReleaseGate(config_path=Path(tmpdir) / "release_gate.yaml"),
                )
                (Path(tmpdir) / "release_gate.yaml").write_text(json.dumps({"enabled": True, "required_checks": []}), encoding="utf-8")
                package = manager.export_package(
                    "baseline",
                    {"policy": "value"},
                    version="1.0",
                    compatibility={"doctrine_version": "9.x"},
                )
                result = manager.compatibility(package, doctrine_version="8.0")
        finally:
            if previous_secret is None:
                os.environ.pop("DOKTRIN_POLICY_FEDERATION_SECRET", None)
            else:
                os.environ["DOKTRIN_POLICY_FEDERATION_SECRET"] = previous_secret

        self.assertFalse(result["compatible"])

    def test_observe_only_does_not_allow_hidden_trust_bypass(self):
        engine = DocktrinEngine()
        rollback = RollbackManager()
        executor = ChangeExecutor(engine=engine, rollback_manager=rollback)
        result = executor.execute(
            ChangeRequest(
                change_id="policy-import",
                action_type="apply",
                category="policy",
                description="Policy import",
                risk_level="LOW",
                requires_approval=True,
                doctrine_state="observe_only",
                mutate=lambda: {"accepted": True},
                validate=lambda value: ValidationResult(ok=bool(value.get("accepted")), message="ok"),
            ),
            approved_by="tester",
        )

        self.assertFalse(result["success"])
        self.assertIn("observe_only", result["message"])

    def test_emergency_freeze_blocks_policy_mutation_paths(self):
        engine = DocktrinEngine()
        engine.state = DocktrinState.EMERGENCY_FREEZE
        rollback = RollbackManager()
        executor = ChangeExecutor(engine=engine, rollback_manager=rollback)
        result = executor.execute(
            ChangeRequest(
                change_id="policy-import",
                action_type="apply",
                category="policy",
                description="Policy import",
                risk_level="LOW",
                requires_approval=True,
                doctrine_state="emergency_freeze",
                mutate=lambda: {"accepted": True},
                validate=lambda value: ValidationResult(ok=bool(value.get("accepted")), message="ok"),
            ),
            approved_by="tester",
        )

        self.assertFalse(result["success"])
        self.assertIn("Emergency freeze", result["message"])

    def test_absence_of_sigstore_and_intoto_degrades_gracefully(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sigstore_config = Path(tmpdir) / "sigstore.yaml"
            sigstore_config.write_text(
                json.dumps({"enabled": True, "binary_candidates": ["definitely-not-installed-cosign"], "allow_local_bundle_fallback": True}),
                encoding="utf-8",
            )
            sigstore = SigstoreAdapter(config_path=sigstore_config)
            intoto = IntotoAdapter(binary_candidates=["definitely-not-installed-intoto"])
            provenance = ProvenanceEngine(db_path=Path(tmpdir) / "prov.db", schema_path=Path(__file__).resolve().parent.parent / "storage" / "provenance_schema.sql", intoto_adapter=intoto)
            self.assertFalse(sigstore.status()["available"])
            self.assertFalse(provenance.status()["intoto"]["available"])

    def test_policy_package_import_api_stays_protected(self):
        client = app_module.app.test_client()
        original_auth = app_module.operator_auth
        app_module.operator_auth = OperatorAuth(
            {
                "top-secret": {
                    "operator_id": "tester",
                    "role": "admin",
                    "scopes": ["policy_import"],
                }
            }
        )
        try:
            denied = client.post("/api/policy-package/import", json={"package": {}})
            allowed = client.post("/api/policy-package/import", json={"package": {}}, headers={"X-Operator-Token": "top-secret"})
        finally:
            app_module.operator_auth = original_auth

        self.assertEqual(denied.status_code, 401)
        self.assertIn(allowed.status_code, {200, 409})

"""
POLICY-PACKAGE-MANAGER - Signed, versioned doctrine/policy package handling.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path

from modules.artifact_trust import ArtifactTrust
from modules.policy_federation import PolicyFederation
from modules.provenance_engine import ProvenanceEngine
from modules.release_gate import ReleaseGate


EXPORT_DIR = Path(__file__).parent.parent / "exports" / "packages"


class PolicyPackageManager:
    def __init__(
        self,
        *,
        package_kind: str = "policy_package",
        export_dir: Path | None = None,
        federation: PolicyFederation | None = None,
        trust: ArtifactTrust | None = None,
        provenance: ProvenanceEngine | None = None,
        release_gate: ReleaseGate | None = None,
    ):
        self.package_kind = package_kind
        self.export_dir = export_dir or EXPORT_DIR
        self.federation = federation or PolicyFederation()
        self.trust = trust or ArtifactTrust()
        self.provenance = provenance or ProvenanceEngine()
        self.release_gate = release_gate or ReleaseGate()
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.export_dir / "package_history.jsonl"

    def export_package(
        self,
        package_name: str,
        payload: dict[str, object],
        *,
        version: str,
        compatibility: dict[str, object] | None = None,
        metadata: dict[str, object] | None = None,
        created_at: str | None = None,
    ) -> dict[str, object]:
        created_at = created_at or dt.datetime.now().isoformat()
        base_payload = {
            "package_name": package_name,
            "version": version,
            "created_at": created_at,
            "payload": payload,
        }
        signed = self.federation.export_package(package_name, payload, version, created_at=created_at)
        manifest = {
            "kind": self.package_kind,
            "package_name": package_name,
            "version": version,
            "created_at": created_at,
            "compatibility": compatibility or {"doctrine_version": "8.x"},
            "metadata": metadata or {},
        }
        digest = hashlib.sha256(json.dumps(base_payload, sort_keys=True).encode("utf-8")).hexdigest()
        package = {
            **signed,
            "kind": self.package_kind,
            "compatibility": manifest["compatibility"],
            "metadata": manifest["metadata"],
            "digest": digest,
            "signer_id": os.environ.get("DOKTRIN_PACKAGE_SIGNER", "local-operator"),
            "issuer": "local-hmac",
            "manifest": manifest,
        }
        path = self.export_dir / f"{self.package_kind}-{package_name}-{version}.json"
        path.write_text(json.dumps(package, indent=2, sort_keys=True), encoding="utf-8")
        self._append_history({"event": "export", "package": package, "path": str(path)})
        self.provenance.record_artifact(
            artifact_id=f"{self.package_kind}:{package_name}:{version}",
            artifact_type=self.package_kind,
            artifact_digest=digest,
            source_revision=os.environ.get("DOKTRIN_SOURCE_REVISION", ""),
            build_input_digest=hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest(),
            builder_identity=os.environ.get("DOKTRIN_BUILDER_IDENTITY", "local-builder"),
            doctrine_version="8.0",
            policy_version=str(metadata.get("policy_version", "")) if isinstance(metadata, dict) else "",
            signer_identity=package["signer_id"],
            approval_chain_ref=str((metadata or {}).get("approval_chain_ref", "")),
            metadata={"path": str(path), "package_name": package_name, "version": version},
        )
        package["path"] = str(path)
        return package

    def verify_package(self, package: dict[str, object], *, doctrine_version: str = "8.0") -> dict[str, object]:
        trust = self.trust.verify_artifact(
            artifact_id=f"{self.package_kind}:{package.get('package_name', 'package')}:{package.get('version', '')}",
            artifact_type=self.package_kind,
            package=package,
            metadata={"signer": package.get("signer_id", ""), "issuer": package.get("issuer", "")},
            persist=False,
        )
        compatibility = self.compatibility(package, doctrine_version=doctrine_version)
        return {
            "verified": bool(trust.get("verified", False) and compatibility["compatible"]),
            "trust": trust,
            "compatibility": compatibility,
            "reason": "Paket verifiziert und kompatibel." if trust.get("verified", False) and compatibility["compatible"] else "Paket ist nicht vertrauenswuerdig oder inkompatibel.",
        }

    def import_package(
        self,
        package: dict[str, object],
        *,
        doctrine_state: str,
        doctrine_version: str = "8.0",
        tests_passed: bool = True,
        approvals_present: bool = True,
        rollback_plan_available: bool = True,
    ) -> dict[str, object]:
        verification = self.verify_package(package, doctrine_version=doctrine_version)
        provenance_present = self.provenance.get_artifact(
            f"{self.package_kind}:{package.get('package_name', 'package')}:{package.get('version', '')}"
        ).get("found", False)
        gate = self.release_gate.evaluate(
            {
                "profile": "dev",
                "tests_passed": tests_passed,
                "provenance_present": provenance_present,
                "signature_valid": verification["trust"]["verified"],
                "sbom_export_succeeded": True,
                "aibom_export_succeeded": True,
                "required_approvals_present": approvals_present,
                "policy_compatibility_passed": verification["compatibility"]["compatible"],
                "rollback_plan_available": rollback_plan_available,
                "hygiene_scan_passed": True,
                "secret_scan_passed": True,
                "reproducibility_check_passed": True,
                "signed_policy_package_present": verification["trust"]["verified"] if self.package_kind == "policy_package" else True,
                "signed_doctrine_package_present": verification["trust"]["verified"] if self.package_kind == "doctrine_package" else True,
                "attestation_present": True,
                "docs_minimum_present": True,
                "install_doctor_passed": True,
                "smoke_tests_passed": True,
                "rollback_bundle_present": rollback_plan_available,
                "doctrine_state": doctrine_state,
            }
        )
        accepted = bool(verification["verified"] and gate["passed"])
        path = self.export_dir / f"imported-{self.package_kind}-{package.get('package_name', 'package')}-{package.get('version', 'latest')}.json"
        if accepted:
            path.write_text(json.dumps(package, indent=2, sort_keys=True), encoding="utf-8")
        self._append_history(
            {
                "event": "import",
                "accepted": accepted,
                "package_name": package.get("package_name", ""),
                "version": package.get("version", ""),
                "verification": verification,
                "gate": gate,
                "path": str(path),
            }
        )
        return {
            "accepted": accepted,
            "verification": verification,
            "gate": gate,
            "path": str(path),
        }

    def list_packages(self, limit: int = 20) -> list[dict[str, object]]:
        if not self.history_path.exists():
            return []
        items: list[dict[str, object]] = []
        try:
            with self.history_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    items.append(json.loads(line))
        except (OSError, json.JSONDecodeError):
            return []
        return items[-max(int(limit), 1):][::-1]

    def latest_status(self) -> dict[str, object]:
        entries = self.list_packages(20)
        latest_export = next((item for item in entries if item.get("event") == "export"), None)
        latest_import = next((item for item in entries if item.get("event") == "import"), None)
        package = latest_export.get("package", {}) if isinstance(latest_export, dict) else {}
        verification = self.verify_package(package) if isinstance(package, dict) and package else {"verified": False, "trust": {"verified": False}, "compatibility": {"compatible": False}}
        return {
            "package_kind": self.package_kind,
            "entries": len(entries),
            "latest_export": latest_export,
            "latest_import": latest_import,
            "verified": bool(verification.get("verified", False)),
            "trust": verification.get("trust", {}),
            "compatibility": verification.get("compatibility", {}),
            "signed": bool(package.get("signature_present") or package.get("signature")),
            "rollback_available": len([item for item in entries if item.get("event") == "export"]) > 1,
        }

    def status(self, package: dict[str, object]) -> dict[str, object]:
        verification = self.verify_package(package)
        return {
            "package_kind": self.package_kind,
            "package_name": package.get("package_name", ""),
            "version": package.get("version", ""),
            "verified": bool(verification.get("verified", False)),
            "signed": bool(package.get("signature_present") or package.get("signature")),
            "trust": verification.get("trust", {}),
            "compatibility": verification.get("compatibility", {}),
            "path": package.get("path", ""),
        }

    def rollback_target(self) -> dict[str, object]:
        exports = [item for item in self.list_packages(20) if item.get("event") == "export" and isinstance(item.get("package"), dict)]
        if len(exports) < 2:
            return {"available": False, "reason": "Kein vorheriges signiertes Paket vorhanden."}
        previous = exports[1]["package"]
        return {
            "available": True,
            "package_name": previous.get("package_name", ""),
            "version": previous.get("version", ""),
            "path": previous.get("path", ""),
        }

    def compatibility(self, package: dict[str, object], *, doctrine_version: str) -> dict[str, object]:
        compatibility = package.get("compatibility", {})
        if not isinstance(compatibility, dict):
            return {"compatible": False, "reason": "Kompatibilitaetsmetadaten fehlen."}
        expected = str(compatibility.get("doctrine_version", "8.x"))
        compatible = expected.endswith(".x") and doctrine_version.startswith(expected[:-2]) or expected == doctrine_version
        return {
            "compatible": compatible,
            "expected_doctrine_version": expected,
            "reason": "Kompatibel." if compatible else f"Paket erwartet {expected}, aktuell ist {doctrine_version}.",
        }

    def _append_history(self, payload: dict[str, object]):
        with self.history_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")


class DoctrinePackageManager(PolicyPackageManager):
    def __init__(self, **kwargs):
        super().__init__(package_kind="doctrine_package", **kwargs)

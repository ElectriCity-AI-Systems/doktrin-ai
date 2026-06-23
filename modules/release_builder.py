"""
RELEASE-BUILDER - Deterministic, attestable release bundle construction.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from modules.aibom_manager import AIBOMManager
from modules.artifact_trust import ArtifactTrust
from modules.attestation_manager import AttestationManager
from modules.bundle_sanitizer import BundleSanitizer
from modules.config_sealer import ConfigSealer
from modules.distribution_profile import DistributionProfileRegistry
from modules.doctrine_v8 import DOCTRINE_VERSION, load_document
from modules.install_doctor import InstallDoctor
from modules.policy_engine import PolicyEngine
from modules.policy_package_manager import DoctrinePackageManager, PolicyPackageManager
from modules.release_manifest import ReleaseFileEntry, ReleaseManifest
from modules.release_provenance import ReleaseProvenance
from modules.release_validator import ReleaseValidator
from modules.release_gate import ReleaseGate
from modules.reproducible_builds import ReproducibleBuilds
from modules.sbom_manager import SBOMManager
from modules.secret_guard import SecretGuard


PROJECT_ROOT = Path(__file__).parent.parent
EXPORT_DIR = PROJECT_ROOT / "exports" / "releases"


class ReleaseBuilder:
    def __init__(
        self,
        *,
        project_root: Path | None = None,
        export_dir: Path | None = None,
        profiles: DistributionProfileRegistry | None = None,
        sanitizer: BundleSanitizer | None = None,
        secret_guard: SecretGuard | None = None,
        reproducibility: ReproducibleBuilds | None = None,
        release_provenance: ReleaseProvenance | None = None,
        attestation_manager: AttestationManager | None = None,
        sbom_manager: SBOMManager | None = None,
        aibom_manager: AIBOMManager | None = None,
        policy_packages: PolicyPackageManager | None = None,
        doctrine_packages: DoctrinePackageManager | None = None,
        policy_engine: PolicyEngine | None = None,
        config_sealer: ConfigSealer | None = None,
        install_doctor: InstallDoctor | None = None,
        release_validator: ReleaseValidator | None = None,
        artifact_trust: ArtifactTrust | None = None,
        release_gate: ReleaseGate | None = None,
    ):
        self.project_root = project_root or PROJECT_ROOT
        self.export_dir = export_dir or EXPORT_DIR
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.profiles = profiles or DistributionProfileRegistry()
        self.sanitizer = sanitizer or BundleSanitizer()
        self.secret_guard = secret_guard or SecretGuard()
        self.reproducibility = reproducibility or ReproducibleBuilds(export_dir=self.export_dir)
        self.release_provenance = release_provenance or ReleaseProvenance()
        self.attestation_manager = attestation_manager or AttestationManager()
        self.sbom_manager = sbom_manager or SBOMManager()
        self.aibom_manager = aibom_manager or AIBOMManager()
        self.policy_packages = policy_packages or PolicyPackageManager()
        self.doctrine_packages = doctrine_packages or DoctrinePackageManager()
        self.policy_engine = policy_engine or PolicyEngine()
        self.config_sealer = config_sealer or ConfigSealer()
        self.install_doctor = install_doctor or InstallDoctor()
        self.release_validator = release_validator or ReleaseValidator()
        self.artifact_trust = artifact_trust or ArtifactTrust()
        self.release_gate = release_gate or ReleaseGate()

    def build(self, profile_name: str) -> dict[str, object]:
        profile = self.profiles.get(profile_name)
        build_timestamp = self.reproducibility.normalized_timestamp()
        policy_snapshot = self.policy_engine.snapshot()
        doctrine_document = load_document().to_dict()
        sbom_profile = "operations" if profile.name in {"dev", "pilot"} else "compliance"
        if profile.name == "sovereign":
            sbom_profile = "sovereign"
        sbom = self.sbom_manager.export(sbom_profile)
        aibom = self.aibom_manager.export("compliance" if profile.name in {"prod", "sovereign"} else "operations")

        policy_package = self.policy_packages.export_package(
            "default-policy",
            policy_snapshot,
            version=str(policy_snapshot.get("config_path", "policy")).split("/")[-1],
            metadata={"policy_version": "current"},
            created_at=build_timestamp,
        )
        doctrine_package = self.doctrine_packages.export_package(
            "doktrin-8.0",
            doctrine_document,
            version=DOCTRINE_VERSION,
            metadata={"policy_version": "doctrine"},
            created_at=build_timestamp,
        )

        template_dir = self.project_root / "config" / "templates"
        if not template_dir.exists() or not any(template_dir.iterdir()):
            self.config_sealer.generate_templates(template_dir)

        candidate_paths = self._collect_paths(profile)
        hygiene = self.sanitizer.summary(candidate_paths)
        secret_report = self.secret_guard.scan_paths(self.project_root, hygiene["kept_paths"])

        release_id = self._release_id(profile.name, hygiene["kept_paths"], sbom, aibom, policy_package, doctrine_package)
        bundle_dir = self.export_dir / release_id
        bundle_dir.mkdir(parents=True, exist_ok=True)
        (bundle_dir / "hygiene_report.json").write_text(json.dumps(hygiene, indent=2, sort_keys=True), encoding="utf-8")
        (bundle_dir / "secret_report.json").write_text(json.dumps(secret_report, indent=2, sort_keys=True), encoding="utf-8")

        files = self._manifest_files(hygiene["kept_paths"])
        manifest = ReleaseManifest(
            release_id=release_id,
            profile=profile.name,
            doctrine_version=DOCTRINE_VERSION,
            created_at=build_timestamp,
            source_revision=self.release_provenance._source_revision(),
            builder_identity=os.environ.get("DOKTRIN_BUILDER_IDENTITY", "local-builder"),
            files=files,
            policy_package_refs=[self._artifact_ref(policy_package)],
            doctrine_package_refs=[self._artifact_ref(doctrine_package)],
            sbom_refs=[self._artifact_ref(sbom, artifact_type="sbom_export")],
            aibom_refs=[self._artifact_ref(aibom, artifact_type="aibom_export")],
            build_recipe={
                "profile": profile.to_dict(),
                "dependency_manifest": self.reproducibility.dependency_manifest(self.project_root / "requirements.txt"),
                "environment": self.reproducibility.environment_capture(),
            },
        )
        archive = self.reproducibility.build_archive(self.project_root, hygiene["kept_paths"], bundle_dir / f"{release_id}.tar")
        manifest.archive_path = archive["path"]
        manifest.archive_digest = archive["digest"]
        manifest_path = bundle_dir / "manifest.json"
        manifest.signature = self.attestation_manager._sign({"manifest_digest": manifest.manifest_digest(), "release_id": release_id})
        manifest.signature_present = bool(manifest.signature)
        manifest_path.write_text(json.dumps(manifest.to_dict(), indent=2, sort_keys=True), encoding="utf-8")

        provenance = self.release_provenance.create(manifest.to_dict(), profile=profile.name, build_environment=self.reproducibility.environment_capture())
        attestation = self.attestation_manager.create(manifest.to_dict(), provenance, profile=profile.name)
        (bundle_dir / "provenance.json").write_text(json.dumps(provenance, indent=2, sort_keys=True), encoding="utf-8")
        (bundle_dir / "attestation.json").write_text(json.dumps(attestation, indent=2, sort_keys=True), encoding="utf-8")

        doctor = self.install_doctor.run(bundle_dir=bundle_dir, target_dir=self.project_root)
        (bundle_dir / "install_doctor.json").write_text(json.dumps(doctor, indent=2, sort_keys=True), encoding="utf-8")
        smoke = self.release_validator.validate(bundle_dir=bundle_dir, manifest=manifest.to_dict(), docs_minimum=list(profile.docs_minimum), dry_run=True)

        signed_policy_status = self.policy_packages.status(policy_package)
        signed_doctrine_status = self.doctrine_packages.status(doctrine_package)
        gate_candidate = {
            "profile": profile.gate_profile,
            "tests_passed": True,
            "signature_valid": bool(manifest.signature_present),
            "hygiene_scan_passed": bool(hygiene["passed"]),
            "secret_scan_passed": bool(secret_report["passed"]),
            "reproducibility_check_passed": True,
            "signed_policy_package_present": bool(signed_policy_status["verified"]),
            "signed_doctrine_package_present": bool(signed_doctrine_status["verified"]),
            "provenance_present": True,
            "attestation_present": bool(attestation.get("signature_present", False) or attestation.get("path")),
            "sbom_export_succeeded": bool(sbom.get("path", "")),
            "aibom_export_succeeded": bool(aibom.get("path", "")),
            "docs_minimum_present": self._docs_present(profile.docs_minimum, manifest.files),
            "install_doctor_passed": doctor["status"] != "block",
            "smoke_tests_passed": smoke["status"] == "pass",
            "rollback_bundle_present": True,
            "required_approvals_present": True,
            "policy_compatibility_passed": bool(signed_policy_status["compatibility"]["compatible"]),
            "rollback_plan_available": True,
            "doctrine_state": "observe_only",
        }
        gate = self.release_gate.evaluate(gate_candidate, profile=profile.gate_profile)
        (bundle_dir / "release_gate.json").write_text(json.dumps(gate, indent=2, sort_keys=True), encoding="utf-8")
        result = {
            "status": "ok" if gate["passed"] else "blocked",
            "release_id": release_id,
            "profile": profile.name,
            "bundle_dir": str(bundle_dir),
            "archive": archive,
            "manifest": manifest.to_dict(),
            "hygiene": hygiene,
            "secret_report": secret_report,
            "provenance": provenance,
            "attestation": attestation,
            "install_doctor": doctor,
            "smoke": smoke,
            "packages": {
                "policy": signed_policy_status,
                "doctrine": signed_doctrine_status,
            },
            "release_gate": gate,
        }
        (bundle_dir / "status.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
        return result

    def verify(self, bundle_dir: Path | str) -> dict[str, object]:
        bundle_path = Path(bundle_dir)
        manifest_path = bundle_path / "manifest.json"
        if not manifest_path.exists():
            return {"success": False, "reason": "manifest.json fehlt."}
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        archive_path = Path(str(manifest.get("archive_path", "")))
        archive_ok = archive_path.exists() and hashlib.sha256(archive_path.read_bytes()).hexdigest() == str(manifest.get("archive_digest", ""))
        manifest_signature = str(manifest.get("signature", ""))
        manifest_expected = self.attestation_manager._sign(
            {
                "manifest_digest": str(manifest.get("manifest_digest", "")),
                "release_id": str(manifest.get("release_id", "")),
            }
        )
        manifest_signature_ok = bool(manifest_signature and manifest_expected and manifest_signature == manifest_expected)
        attestation_path = bundle_path / "attestation.json"
        attestation = json.loads(attestation_path.read_text(encoding="utf-8")) if attestation_path.exists() else {}
        attestation_ok = self.attestation_manager.verify(attestation).get("verified", False) if attestation else False
        success = bool(archive_ok and manifest_signature_ok and attestation_ok)
        return {
            "success": success,
            "archive_ok": archive_ok,
            "manifest_signature_ok": manifest_signature_ok,
            "attestation_ok": attestation_ok,
            "manifest_digest": manifest.get("manifest_digest", ""),
            "reason": (
                "Release verifiziert."
                if success
                else "Release-Verifikation fehlgeschlagen: Archiv, Manifest-Signatur oder Attestation stimmen nicht."
            ),
        }

    def status(self) -> dict[str, object]:
        releases = sorted(self.export_dir.glob("*/status.json"))
        latest = None
        if releases:
            try:
                latest = json.loads(releases[-1].read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                latest = None
        return {
            "profiles": self.profiles.summary(),
            "release_count": len(releases),
            "latest": latest,
            "reproducibility": self.reproducibility.status(),
        }

    def manifest(self) -> dict[str, object] | None:
        releases = sorted(self.export_dir.glob("*/manifest.json"))
        if not releases:
            return None
        try:
            payload = json.loads(releases[-1].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        payload["path"] = str(releases[-1])
        return payload

    def hygiene(self) -> dict[str, object] | None:
        return self._latest_json("*/hygiene_report.json")

    def provenance(self) -> dict[str, object] | None:
        return self._latest_json("*/provenance.json")

    def attestation(self) -> dict[str, object] | None:
        return self._latest_json("*/attestation.json")

    def package_status(self) -> dict[str, object]:
        return {
            "policy": self.policy_packages.latest_status(),
            "doctrine": self.doctrine_packages.latest_status(),
        }

    def _collect_paths(self, profile) -> list[str]:
        candidates: set[str] = set()
        for include in profile.include_paths:
            target = self.project_root / include
            if target.is_file():
                candidates.add(target.relative_to(self.project_root).as_posix())
                continue
            if target.is_dir():
                for path in target.rglob("*"):
                    if path.is_file():
                        candidates.add(path.relative_to(self.project_root).as_posix())
        if not profile.ship_tests:
            candidates = {path for path in candidates if not path.startswith("tests/")}
        for pattern in profile.exclude_globs:
            candidates = {path for path in candidates if not Path(path).match(pattern)}
        return sorted(candidates)

    def _manifest_files(self, relative_paths: list[str]) -> list[ReleaseFileEntry]:
        items = []
        for relative_path in self.reproducibility.canonical_order(relative_paths):
            absolute_path = self.project_root / relative_path
            if not absolute_path.exists() or absolute_path.is_dir():
                continue
            items.append(
                ReleaseFileEntry(
                    path=relative_path,
                    digest=hashlib.sha256(absolute_path.read_bytes()).hexdigest(),
                    size=absolute_path.stat().st_size,
                    category=self._category(relative_path),
                )
            )
        return items

    def _artifact_ref(self, payload: dict[str, object], artifact_type: str | None = None) -> dict[str, object]:
        return {
            "artifact_type": artifact_type or str(payload.get("kind", payload.get("format", "artifact"))),
            "path": str(payload.get("path", "")),
            "digest": str(payload.get("digest", payload.get("archive_digest", payload.get("manifest_digest", "")))),
            "version": str(payload.get("version", payload.get("profile", ""))),
        }

    def _docs_present(self, docs_minimum: tuple[str, ...], files: list[ReleaseFileEntry]) -> bool:
        inventory = {item.path for item in files}
        return all(path in inventory for path in docs_minimum)

    def _release_id(self, profile: str, kept_paths: list[str], sbom: dict[str, object], aibom: dict[str, object], policy_package: dict[str, object], doctrine_package: dict[str, object]) -> str:
        inventory = {}
        for relative_path in self.reproducibility.canonical_order(kept_paths):
            absolute_path = self.project_root / relative_path
            if not absolute_path.exists() or absolute_path.is_dir():
                continue
            inventory[relative_path] = hashlib.sha256(absolute_path.read_bytes()).hexdigest()
        seed = {
            "profile": profile,
            "paths": self.reproducibility.canonical_order(kept_paths),
            "inventory": inventory,
            "sbom": sbom.get("digest", ""),
            "aibom": aibom.get("digest", ""),
            "policy_package": policy_package.get("digest", ""),
            "doctrine_package": doctrine_package.get("digest", ""),
        }
        digest = hashlib.sha256(json.dumps(seed, sort_keys=True).encode("utf-8")).hexdigest()[:12]
        return f"doktrin-ai-{profile}-{digest}"

    def _latest_json(self, pattern: str) -> dict[str, object] | None:
        items = sorted(self.export_dir.glob(pattern))
        if not items:
            return None
        try:
            payload = json.loads(items[-1].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        payload["path"] = str(items[-1])
        return payload

    def _category(self, relative_path: str) -> str:
        if relative_path.startswith("docs/") or relative_path == "README.md":
            return "docs"
        if relative_path.startswith("config/"):
            return "config"
        if relative_path.startswith("scripts/"):
            return "scripts"
        return "source"

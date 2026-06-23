"""
RELEASE-GATE - Hard, explainable release and import gate evaluation.
"""

from __future__ import annotations

import json
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "release_gate.yaml"


class ReleaseGate:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.status({})

    def evaluate(self, candidate: dict[str, object], *, profile: str | None = None) -> dict[str, object]:
        profile = profile or str(candidate.get("profile", "default"))
        checks = [
            self._check(profile, "tests_passed", candidate.get("tests_passed"), "Tests fehlen oder sind fehlgeschlagen."),
            self._check(profile, "provenance_present", candidate.get("provenance_present"), "Provenance-Nachweis fehlt."),
            self._check(profile, "signature_valid", candidate.get("signature_valid"), "Signatur fehlt oder ist ungueltig."),
            self._check(profile, "sbom_export_succeeded", candidate.get("sbom_export_succeeded"), "SBOM-Export fehlt."),
            self._check(profile, "required_approvals_present", candidate.get("required_approvals_present"), "Freigabe-Nachweis fehlt."),
            self._check(profile, "policy_compatibility_passed", candidate.get("policy_compatibility_passed"), "Kompatibilitaetspruefung fehlgeschlagen."),
            self._check(profile, "rollback_plan_available", candidate.get("rollback_plan_available"), "Rollback-Plan fehlt."),
            self._check(profile, "hygiene_scan_passed", candidate.get("hygiene_scan_passed"), "Bundle-Hygiene fehlgeschlagen."),
            self._check(profile, "secret_scan_passed", candidate.get("secret_scan_passed"), "Secret- oder Sensitive-Scan fehlgeschlagen."),
            self._check(profile, "reproducibility_check_passed", candidate.get("reproducibility_check_passed"), "Reproduzierbarkeitscheck fehlgeschlagen."),
            self._check(profile, "signed_policy_package_present", candidate.get("signed_policy_package_present"), "Signiertes Policy-Paket fehlt."),
            self._check(profile, "signed_doctrine_package_present", candidate.get("signed_doctrine_package_present"), "Signiertes Doctrine-Paket fehlt."),
            self._check(profile, "attestation_present", candidate.get("attestation_present"), "Attestation fehlt."),
            self._check(profile, "aibom_export_succeeded", candidate.get("aibom_export_succeeded"), "AI-BOM-Export fehlt."),
            self._check(profile, "docs_minimum_present", candidate.get("docs_minimum_present"), "Dokumentationsminimum fehlt."),
            self._check(profile, "install_doctor_passed", candidate.get("install_doctor_passed"), "Install Doctor blockiert."),
            self._check(profile, "smoke_tests_passed", candidate.get("smoke_tests_passed"), "Smoke-Tests fehlen oder schlagen fehl."),
            self._check(profile, "rollback_bundle_present", candidate.get("rollback_bundle_present"), "Rollback-Bundle oder Rollback-Pfad fehlt."),
        ]
        doctrine_state = str(candidate.get("doctrine_state", "observe_only"))
        if doctrine_state == "emergency_freeze":
            checks.append({"check_id": "emergency_freeze", "required": True, "severity": "blocker", "ok": False, "reason": "Emergency freeze blockiert Release- und Importpfade."})
        blockers = [item for item in checks if item["required"] and not item["ok"] and item.get("severity", "blocker") == "blocker"]
        warnings = [item for item in checks if item["required"] and not item["ok"] and item.get("severity") == "warning"]
        passed = not blockers
        return {
            "passed": passed,
            "profile": profile,
            "candidate": dict(candidate),
            "checks": checks,
            "blocking_reasons": [item["reason"] for item in blockers],
            "warnings": [item["reason"] for item in warnings],
            "reason": "Release-Gate erfuellt." if passed else "Release-Gate blockiert.",
        }

    def status(self, candidate: dict[str, object]) -> dict[str, object]:
        profiles = self._profiles()
        default_profile = str(self._config.get("default_profile", "default"))
        return {
            "enabled": bool(self._config.get("enabled", True)),
            "required_checks": list(self._config.get("required_checks", [])) if isinstance(self._config.get("required_checks"), list) else [],
            "default_profile": default_profile,
            "profiles": sorted(profiles.keys()),
            "latest": self.evaluate(candidate, profile=str(candidate.get("profile", default_profile))) if candidate else None,
        }

    def _check(self, profile: str, check_id: str, value: object, reason: str) -> dict[str, object]:
        profile_rules = self._profiles().get(profile, {})
        if not isinstance(profile_rules, dict):
            profile_rules = {}
        required_checks = profile_rules.get("required_checks", self._config.get("required_checks", []))
        warning_checks = profile_rules.get("warning_checks", self._config.get("warning_checks", []))
        required = check_id in set(required_checks) if isinstance(required_checks, list) else True
        severity = "warning" if check_id in set(warning_checks) else "blocker"
        ok = bool(value) if required else True
        return {"check_id": check_id, "required": required, "severity": severity, "ok": ok, "reason": "ok" if ok else reason}

    def _profiles(self) -> dict[str, object]:
        value = self._config.get("profiles", {})
        return value if isinstance(value, dict) else {}

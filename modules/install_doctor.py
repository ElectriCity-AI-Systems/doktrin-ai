"""
INSTALL-DOCTOR - Preflight system checks for install and upgrade.
"""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class DoctorCheck:
    check_id: str
    status: str
    message: str
    details: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class InstallDoctor:
    def run(self, *, bundle_dir: Path | None = None, target_dir: Path | None = None) -> dict[str, object]:
        checks: list[DoctorCheck] = []
        python_ok = tuple(int(part) for part in platform.python_version_tuple()[:2]) >= (3, 10)
        checks.append(
            DoctorCheck(
                "python_version",
                "pass" if python_ok else "block",
                f"Python {platform.python_version()} {'ist geeignet' if python_ok else 'ist zu alt'}.",
                {"version": platform.python_version()},
            )
        )

        pip_ok = shutil.which("pip3") is not None or shutil.which("pip") is not None
        checks.append(DoctorCheck("pip_available", "pass" if pip_ok else "block", "pip ist verfuegbar." if pip_ok else "pip fehlt.", {}))

        target = target_dir or Path.cwd()
        disk = shutil.disk_usage(target)
        disk_ok = disk.free >= 200 * 1024 * 1024
        checks.append(
            DoctorCheck(
                "disk_space",
                "pass" if disk_ok else "block",
                "Genug freier Speicher vorhanden." if disk_ok else "Zu wenig freier Speicher.",
                {"free_bytes": disk.free},
            )
        )

        writable = target.exists() and target.is_dir()
        checks.append(
            DoctorCheck(
                "target_dir",
                "pass" if writable else "block",
                "Zielverzeichnis ist verfuegbar." if writable else "Zielverzeichnis fehlt.",
                {"target_dir": str(target)},
            )
        )
        permissions_ok = writable and os.access(target, os.W_OK | os.X_OK)
        checks.append(
            DoctorCheck(
                "filesystem_permissions",
                "pass" if permissions_ok else "block",
                "Zielverzeichnis ist beschreibbar." if permissions_ok else "Zielverzeichnis ist nicht beschreibbar.",
                {"target_dir": str(target)},
            )
        )
        venv_ok = importlib.util.find_spec("venv") is not None
        checks.append(
            DoctorCheck(
                "venv_module",
                "pass" if venv_ok else "block",
                "Python-venv ist verfuegbar." if venv_ok else "Python-venv fehlt.",
                {},
            )
        )

        template_dir = Path(__file__).parent.parent / "config" / "templates"
        checks.append(
            DoctorCheck(
                "config_templates",
                "pass" if template_dir.exists() else "block",
                "Config-Templates vorhanden." if template_dir.exists() else "Config-Templates fehlen.",
                {"path": str(template_dir)},
            )
        )
        config_dir = Path(__file__).parent.parent / "config"
        checks.append(
            DoctorCheck(
                "config_root",
                "pass" if config_dir.exists() else "block",
                "Config-Wurzel vorhanden." if config_dir.exists() else "Config-Wurzel fehlt.",
                {"path": str(config_dir)},
            )
        )
        executor_ok = shutil.which("sudo") is not None or shutil.which("systemctl") is not None
        checks.append(
            DoctorCheck(
                "executor_prerequisites",
                "pass" if executor_ok else "warn",
                "Lokale Executor-Voraussetzungen erkannt." if executor_ok else "Weder sudo noch systemctl gefunden. Nur eingeschraenkter Betrieb moeglich.",
                {"sudo": shutil.which("sudo"), "systemctl": shutil.which("systemctl")},
            )
        )
        old_state_path = target / ".doktrin_release_state.json"
        checks.append(
            DoctorCheck(
                "old_artifacts_conflict",
                "warn" if old_state_path.exists() else "pass",
                "Vorheriger Release-State vorhanden." if old_state_path.exists() else "Keine konfliktbehafteten Altartefakte erkannt.",
                {"path": str(old_state_path)},
            )
        )
        checks.append(
            DoctorCheck(
                "optional_gpu_tools",
                "pass",
                "Optionale GPU-Tools geprueft.",
                {"nvidia_smi": shutil.which("nvidia-smi"), "dcgmi": shutil.which("dcgmi")},
            )
        )
        checks.append(
            DoctorCheck(
                "optional_runtime_tools",
                "pass",
                "Optionale Runtime-Tools geprueft.",
                {"falco": shutil.which("falco"), "tetragon": shutil.which("tetra")},
            )
        )

        if bundle_dir is not None:
            manifest_ok = (bundle_dir / "manifest.json").exists()
            archive_ok = any(bundle_dir.glob("*.tar"))
            checks.append(
                DoctorCheck(
                    "release_manifest",
                    "pass" if manifest_ok else "block",
                    "Release-Manifest vorhanden." if manifest_ok else "Release-Manifest fehlt.",
                    {"bundle_dir": str(bundle_dir)},
                )
            )
            checks.append(
                DoctorCheck(
                    "release_archive",
                    "pass" if archive_ok else "block",
                    "Release-Archiv vorhanden." if archive_ok else "Release-Archiv fehlt.",
                    {"bundle_dir": str(bundle_dir)},
                )
            )
            provenance_ok = (bundle_dir / "provenance.json").exists()
            attestation_ok = (bundle_dir / "attestation.json").exists()
            checks.append(
                DoctorCheck(
                    "release_provenance",
                    "pass" if provenance_ok else "block",
                    "Release-Provenance vorhanden." if provenance_ok else "Release-Provenance fehlt.",
                    {},
                )
            )
            checks.append(
                DoctorCheck(
                    "release_attestation",
                    "pass" if attestation_ok else "block",
                    "Release-Attestation vorhanden." if attestation_ok else "Release-Attestation fehlt.",
                    {},
                )
            )
            signature_ok = False
            if manifest_ok:
                try:
                    manifest_payload = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
                    signature_ok = bool(manifest_payload.get("signature_present"))
                except (OSError, json.JSONDecodeError):
                    signature_ok = False
            checks.append(
                DoctorCheck(
                    "release_signature",
                    "pass" if signature_ok else "block",
                    "Release-Signatur vorhanden." if signature_ok else "Release-Signatur fehlt.",
                    {"bundle_dir": str(bundle_dir)},
                )
            )

        overall = "pass"
        if any(item.status == "block" for item in checks):
            overall = "block"
        elif any(item.status == "warn" for item in checks):
            overall = "warn"
        return {
            "status": overall,
            "checks": [item.to_dict() for item in checks],
            "summary": f"Install Doctor: {overall.upper()} bei {len(checks)} Checks.",
        }

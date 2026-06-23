"""
RELEASE-VALIDATOR - Smoke validation for release bundles.
"""

from __future__ import annotations

import json
import tarfile
import tempfile
from pathlib import Path


class ReleaseValidator:
    def validate(self, *, bundle_dir: Path, manifest: dict[str, object], docs_minimum: list[str], dry_run: bool = True) -> dict[str, object]:
        archive_candidates = list(bundle_dir.glob("*.tar"))
        archive_path = archive_candidates[0] if archive_candidates else None
        checks: list[dict[str, object]] = []
        essential = {"app.py", "doktrin_engine.py", "requirements.txt"}
        inventory = {str(item.get("path", "")) for item in manifest.get("files", []) if isinstance(item, dict)}
        for required in sorted(essential.union(set(docs_minimum))):
            present = required in inventory
            checks.append({"check_id": f"manifest:{required}", "ok": present, "reason": "ok" if present else f"{required} fehlt im Bundle."})

        install_scripts = {"scripts/install_release.py", "scripts/upgrade_release.py", "scripts/rollback_release.py"}
        for required in sorted(install_scripts):
            present = required in inventory
            checks.append({"check_id": f"install:{required}", "ok": present, "reason": "ok" if present else f"{required} fehlt im Bundle."})

        extracted_ok = False
        extracted_files = 0
        if archive_path and archive_path.exists():
            try:
                with tarfile.open(archive_path, "r") as archive:
                    members = archive.getnames()
                    extracted_files = len(members)
                    if dry_run:
                        extracted_ok = all(name in inventory or name == "README.md" for name in members)
                    else:
                        with tempfile.TemporaryDirectory() as tmpdir:
                            archive.extractall(Path(tmpdir))
                            extracted_ok = True
            except (tarfile.TarError, OSError):
                extracted_ok = False
        checks.append({"check_id": "archive_extractable", "ok": extracted_ok, "reason": "ok" if extracted_ok else "Archiv ist nicht extrahierbar."})
        passed = all(item["ok"] for item in checks)
        report = {
            "status": "pass" if passed else "block",
            "checks": checks,
            "dry_run": dry_run,
            "archive_files": extracted_files,
            "summary": "Smoke-Validation bestanden." if passed else "Smoke-Validation blockiert.",
        }
        (bundle_dir / "smoke_report.json").write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        return report

    def latest(self, export_root: Path) -> dict[str, object] | None:
        items = sorted(export_root.glob("*/smoke_report.json"))
        if not items:
            return None
        try:
            payload = json.loads(items[-1].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        payload["path"] = str(items[-1])
        return payload

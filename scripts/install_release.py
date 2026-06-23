#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import subprocess
import tarfile
import venv
from pathlib import Path

from modules.config_sealer import ConfigSealer
from modules.install_doctor import InstallDoctor


def _safe_extract(handle: tarfile.TarFile, target_dir: Path):
    target_root = target_dir.resolve()
    for member in handle.getmembers():
        member_target = (target_root / member.name).resolve()
        try:
            member_target.relative_to(target_root)
        except ValueError as exc:
            raise ValueError(f"Unsicherer Archivpfad erkannt: {member.name}") from exc
    handle.extractall(target_root)


def install_release(bundle_dir: Path, target_dir: Path, *, dry_run: bool = False, skip_deps: bool = False) -> dict[str, object]:
    doctor = InstallDoctor().run(bundle_dir=bundle_dir, target_dir=target_dir)
    archive_candidates = list(bundle_dir.glob("*.tar"))
    if not archive_candidates:
        return {"success": False, "reason": "Kein Release-Archiv gefunden.", "doctor": doctor}
    archive = archive_candidates[0]
    release_root = target_dir / bundle_dir.name
    config_dir = target_dir / "config"
    if dry_run:
        return {
            "success": doctor["status"] != "block",
            "dry_run": True,
            "archive": str(archive),
            "release_root": str(release_root),
            "doctor": doctor,
            "skip_deps": skip_deps,
        }

    release_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r") as handle:
        _safe_extract(handle, release_root)
    ConfigSealer().generate_templates(config_dir)
    venv_dir = target_dir / ".venv"
    if not venv_dir.exists():
        venv.create(venv_dir, with_pip=True)
    install_result = {"skipped": skip_deps, "requirements": ""}
    requirements_path = release_root / "requirements.txt"
    if requirements_path.exists() and not skip_deps:
        pip_bin = venv_dir / "bin" / "pip"
        completed = subprocess.run(
            [str(pip_bin), "install", "-r", str(requirements_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        install_result = {
            "skipped": False,
            "requirements": str(requirements_path),
            "returncode": completed.returncode,
            "stdout": completed.stdout[-4000:],
            "stderr": completed.stderr[-4000:],
        }
        if completed.returncode != 0:
            return {
                "success": False,
                "doctor": doctor,
                "release_root": str(release_root),
                "venv": str(venv_dir),
                "dependency_install": install_result,
                "reason": "Abhaengigkeiten konnten nicht installiert werden.",
            }
    state = {
        "current_release": str(release_root),
        "previous_release": "",
        "venv": str(venv_dir),
        "skip_deps": skip_deps,
        "dependency_install": install_result,
    }
    (target_dir / ".doktrin_release_state.json").write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    return {
        "success": True,
        "doctor": doctor,
        "release_root": str(release_root),
        "venv": str(venv_dir),
        "skip_deps": skip_deps,
        "dependency_install": install_result,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Install a DOKTRIN-AI release bundle.")
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-deps", action="store_true")
    args = parser.parse_args()
    result = install_release(Path(args.bundle_dir), Path(args.target_dir), dry_run=args.dry_run, skip_deps=args.skip_deps)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())

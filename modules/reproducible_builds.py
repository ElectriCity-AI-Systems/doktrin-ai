"""
REPRODUCIBLE-BUILDS - Deterministic archive creation and drift explanation.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import platform
import tarfile
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "reproducibility.yaml"
EXPORT_DIR = Path(__file__).parent.parent / "exports" / "releases"


class ReproducibleBuilds:
    def __init__(self, config_path: Path | None = None, export_dir: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self.export_dir = export_dir or EXPORT_DIR
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        self.export_dir.mkdir(parents=True, exist_ok=True)
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.status()

    def canonical_order(self, relative_paths: list[str]) -> list[str]:
        return sorted({Path(path).as_posix().lstrip("./") for path in relative_paths if str(path).strip()})

    def normalized_timestamp(self) -> str:
        source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        if source_date_epoch:
            try:
                return dt.datetime.utcfromtimestamp(int(source_date_epoch)).replace(microsecond=0).isoformat() + "Z"
            except ValueError:
                pass
        value = str(self._config.get("default_timestamp", "2026-01-01T00:00:00Z"))
        return value

    def dependency_manifest(self, requirements_path: Path) -> dict[str, object]:
        if not requirements_path.exists():
            return {"path": str(requirements_path), "lines": [], "digest": ""}
        lines = [line.strip() for line in requirements_path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")]
        payload = {"path": str(requirements_path), "lines": lines}
        payload["digest"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        return payload

    def environment_capture(self) -> dict[str, object]:
        return {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "normalized_timestamp": self.normalized_timestamp(),
        }

    def build_archive(self, root: Path, relative_paths: list[str], output_path: Path) -> dict[str, object]:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        normalized_epoch = self._normalized_epoch()
        with tarfile.open(output_path, "w") as archive:
            for relative_path in self.canonical_order(relative_paths):
                absolute_path = root / relative_path
                if not absolute_path.exists() or absolute_path.is_dir():
                    continue
                data = absolute_path.read_bytes()
                info = tarfile.TarInfo(name=relative_path)
                info.size = len(data)
                info.mtime = normalized_epoch
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o755 if os.access(absolute_path, os.X_OK) or absolute_path.suffix in {".sh"} else 0o644
                archive.addfile(info, io.BytesIO(data))
        digest = hashlib.sha256(output_path.read_bytes()).hexdigest()
        return {"path": str(output_path), "digest": digest, "timestamp": self.normalized_timestamp()}

    def compare_manifests(self, first: dict[str, object], second: dict[str, object]) -> dict[str, object]:
        first_files = {str(item.get("path", "")): str(item.get("digest", "")) for item in first.get("files", []) if isinstance(item, dict)}
        second_files = {str(item.get("path", "")): str(item.get("digest", "")) for item in second.get("files", []) if isinstance(item, dict)}
        added = sorted(path for path in second_files if path not in first_files)
        removed = sorted(path for path in first_files if path not in second_files)
        changed = sorted(path for path in first_files if path in second_files and first_files[path] != second_files[path])
        same = not added and not removed and not changed and str(first.get("archive_digest", "")) == str(second.get("archive_digest", ""))
        reasons = []
        if added:
            reasons.append(f"Added files: {', '.join(added[:5])}")
        if removed:
            reasons.append(f"Removed files: {', '.join(removed[:5])}")
        if changed:
            reasons.append(f"Changed digests: {', '.join(changed[:5])}")
        if str(first.get("archive_digest", "")) != str(second.get("archive_digest", "")) and not reasons:
            reasons.append("Archive digest drift without file inventory drift.")
        return {"same": same, "added": added, "removed": removed, "changed": changed, "reason": " | ".join(reasons) or "Builds sind reproduzierbar."}

    def status(self) -> dict[str, object]:
        manifests = sorted(self.export_dir.glob("*/manifest.json"))
        comparison = None
        if len(manifests) >= 2:
            try:
                previous = json.loads(manifests[-2].read_text(encoding="utf-8"))
                current = json.loads(manifests[-1].read_text(encoding="utf-8"))
                comparison = self.compare_manifests(previous, current)
            except (OSError, json.JSONDecodeError):
                comparison = None
        if comparison is None:
            status = "insufficient_history"
            reason = "Zu wenig Build-Historie fuer einen Driftvergleich."
            drift: list[dict[str, object]] = []
        elif comparison.get("same", False):
            status = "match"
            reason = str(comparison.get("reason", "Builds sind reproduzierbar."))
            drift = []
        else:
            status = "drift"
            reason = str(comparison.get("reason", "Build-Drift erkannt."))
            drift = [{"path": path, "reason": "Digest oder Inventar abweichend."} for path in comparison.get("added", []) + comparison.get("removed", []) + comparison.get("changed", [])]
        return {
            "config_path": str(self.config_path),
            "normalized_timestamp": self.normalized_timestamp(),
            "release_count": len(manifests),
            "latest_manifest": str(manifests[-1]) if manifests else "",
            "comparison": comparison,
            "status": status,
            "reason": reason,
            "drift": drift,
        }

    def _normalized_epoch(self) -> int:
        value = self.normalized_timestamp().replace("Z", "")
        try:
            return int(dt.datetime.fromisoformat(value).timestamp())
        except ValueError:
            return 0

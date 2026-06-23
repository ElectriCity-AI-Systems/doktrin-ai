"""
ADVISORY-INTAKE - Local-first advisory normalization and listing.
"""

from __future__ import annotations

import json
from pathlib import Path

from modules.csaf_adapter import CSAFAdapter


CONFIG_PATH = Path(__file__).parent.parent / "config" / "advisory_sources.yaml"


class AdvisoryIntake:
    def __init__(self, config_path: Path | None = None, csaf_adapter: CSAFAdapter | None = None):
        self.config_path = config_path or CONFIG_PATH
        self.csaf = csaf_adapter or CSAFAdapter()
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.summary()

    def advisories(self, extra: list[dict[str, object]] | None = None) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for advisory in self._config.get("manual_advisories", []) if isinstance(self._config.get("manual_advisories"), list) else []:
            if isinstance(advisory, dict):
                items.append(self._normalize_manual(advisory))
        for source in self._config.get("local_files", []) if isinstance(self._config.get("local_files"), list) else []:
            if not isinstance(source, dict):
                continue
            path = Path(str(source.get("path", "")))
            if not path.exists():
                continue
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            source_type = str(source.get("type", "manual"))
            if source_type == "csaf" and isinstance(payload, dict):
                items.extend(self.csaf.normalize(payload))
            elif isinstance(payload, list):
                for entry in payload:
                    if isinstance(entry, dict):
                        items.append(self._normalize_manual(entry))
            elif isinstance(payload, dict):
                items.append(self._normalize_manual(payload))
        for advisory in extra or []:
            if isinstance(advisory, dict):
                items.append(self._normalize_manual(advisory))
        return sorted(items, key=lambda item: (str(item.get("advisory_id", "")), str(item.get("severity", ""))))

    def summary(self) -> dict[str, object]:
        advisories = self.advisories()
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "configured": bool(self._config),
            "total": len(advisories),
            "advisories": advisories[:20],
        }

    def _normalize_manual(self, payload: dict[str, object]) -> dict[str, object]:
        return {
            "advisory_id": str(payload.get("advisory_id") or payload.get("id") or payload.get("cve") or "advisory"),
            "title": str(payload.get("title", "Advisory")),
            "severity": str(payload.get("severity", "MEDIUM")).upper(),
            "affected_components": sorted(str(item) for item in payload.get("affected_components", []) if isinstance(item, str)),
            "summary": str(payload.get("summary", "")),
            "status": str(payload.get("status", "published")),
            "raw": payload,
        }

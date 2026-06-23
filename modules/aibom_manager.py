"""
AIBOM-MANAGER - Deterministic AI-BOM export for doctrine, models, policies and sources.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "sbom_policy.yaml"
EXPORT_DIR = Path(__file__).parent.parent / "exports" / "sbom"


class AIBOMManager:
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

    def export(self, profile: str = "operations") -> dict[str, object]:
        root = Path(__file__).parent.parent
        governance = self._load_json(root / "governance" / "model_prompt_policy_register.json")
        runtime_sources = self._load_json(root / "config" / "runtime_sources.yaml")
        telemetry_sources = self._load_json(root / "config" / "otel.yaml")
        fleet_policy = self._load_json(root / "config" / "fleet_policy.yaml")
        model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

        components = [
            {"name": "doktrin-8.0", "type": "doctrine-package", "version": "8.0", "bom_ref": "doctrine:8.0"},
            {"name": model_name, "type": "foundation-model", "version": "configured", "bom_ref": f"model:{model_name}"},
            {"name": "policy-engine", "type": "policy-system", "version": "local", "bom_ref": "policy:engine"},
            {"name": "telemetry-hub", "type": "telemetry-source", "version": "local", "bom_ref": "telemetry:hub"},
            {"name": "runtime-adapter", "type": "runtime-source", "version": "local", "bom_ref": "runtime:adapter"},
        ]
        for item in governance.get("items", []) if isinstance(governance.get("items"), list) else []:
            if not isinstance(item, dict):
                continue
            components.append(
                {
                    "name": str(item.get("name", "governance-item")),
                    "type": str(item.get("type", "governance-artifact")),
                    "version": str(item.get("version", "local")),
                    "bom_ref": f"governance:{item.get('name', 'item')}",
                }
            )
        feature_flags = sorted(
            [
                ("runtime_enabled", bool(runtime_sources.get("enabled", False))),
                ("otel_enabled", bool(telemetry_sources.get("enabled", False))),
                ("fleet_enabled", bool(fleet_policy.get("enabled", False))),
            ]
        )
        dependencies = [
            {"ref": "model:" + model_name, "depends_on": ["policy:engine", "doctrine:8.0"]},
            {"ref": "runtime:adapter", "depends_on": ["telemetry:hub"]},
        ]
        components = sorted(components, key=lambda item: (str(item["type"]), str(item["name"])))
        payload = {
            "format": "doktrin-aibom-1",
            "profile": profile,
            "components": components,
            "dependencies": dependencies,
            "feature_flags": feature_flags,
            "digest": hashlib.sha256(
                json.dumps({"components": components, "dependencies": dependencies, "feature_flags": feature_flags}, sort_keys=True).encode("utf-8")
            ).hexdigest(),
        }
        output_path = self.export_dir / f"{profile}-aibom.json"
        output_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        payload["path"] = str(output_path)
        return payload

    def latest(self, profile: str = "operations", *, ensure: bool = False) -> dict[str, object]:
        output_path = self.export_dir / f"{profile}-aibom.json"
        if output_path.exists():
            try:
                payload = json.loads(output_path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    payload["path"] = str(output_path)
                    return payload
            except (OSError, json.JSONDecodeError):
                pass
        return self.export(profile) if ensure else {"profile": profile, "available": False, "path": str(output_path)}

    def status(self) -> dict[str, object]:
        exports = sorted(self.export_dir.glob("*-aibom.json"))
        return {
            "enabled": bool(self._config.get("enabled", True)),
            "export_dir": str(self.export_dir),
            "available_exports": [path.name for path in exports],
        }

    def _load_json(self, path: Path) -> dict[str, object]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

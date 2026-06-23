"""
SBOM-MANAGER - Deterministic software BOM export for the local control plane.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "sbom_policy.yaml"
EXPORT_DIR = Path(__file__).parent.parent / "exports" / "sbom"


class SBOMManager:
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
        profile = profile if profile in {"minimal", "operations", "compliance", "sovereign"} else "operations"
        root = Path(__file__).parent.parent
        requirements = self._requirements(root / "requirements.txt")
        modules = sorted(path.stem for path in (root / "modules").glob("*.py") if path.name != "__init__.py")
        services = self._load_json(root / "config" / "service_allowlist.json").get("services", [])
        components: list[dict[str, object]] = [
            {
                "name": "doktrin-ai",
                "type": "application",
                "version": "8.0",
                "bom_ref": "app:doktrin-ai",
            }
        ]
        for requirement in requirements:
            components.append(
                {
                    "name": requirement["name"],
                    "type": "python-package",
                    "version": requirement["version"],
                    "bom_ref": f"pkg:{requirement['name']}",
                }
            )
        if profile in {"operations", "compliance", "sovereign"}:
            for module_name in modules:
                components.append(
                    {
                        "name": module_name,
                        "type": "python-module",
                        "version": "local",
                        "bom_ref": f"module:{module_name}",
                    }
                )
        if profile in {"compliance", "sovereign"} and isinstance(services, list):
            for service in services:
                if isinstance(service, str):
                    components.append({"name": service, "type": "service", "version": "allowlisted", "bom_ref": f"service:{service}"})
        if profile == "sovereign":
            for config_path in sorted((root / "config").glob("*")):
                components.append(
                    {
                        "name": config_path.name,
                        "type": "policy-config",
                        "version": self._file_digest(config_path)[:12],
                        "bom_ref": f"config:{config_path.name}",
                    }
                )

        components = sorted(components, key=lambda item: (str(item["type"]), str(item["name"])))
        dependencies = [{"ref": "app:doktrin-ai", "depends_on": [item["bom_ref"] for item in components if item["bom_ref"] != "app:doktrin-ai"]}]
        payload = {
            "format": "doktrin-sbom-1",
            "profile": profile,
            "components": components,
            "dependencies": dependencies,
            "digest": hashlib.sha256(json.dumps({"components": components, "dependencies": dependencies}, sort_keys=True).encode("utf-8")).hexdigest(),
        }
        output_path = self.export_dir / f"{profile}-sbom.json"
        output_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        payload["path"] = str(output_path)
        return payload

    def latest(self, profile: str = "operations", *, ensure: bool = False) -> dict[str, object]:
        profile = profile if profile in {"minimal", "operations", "compliance", "sovereign"} else "operations"
        output_path = self.export_dir / f"{profile}-sbom.json"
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
        exports = sorted(self.export_dir.glob("*-sbom.json"))
        return {
            "enabled": bool(self._config.get("enabled", True)),
            "profiles": list(self._config.get("profiles", ["minimal", "operations", "compliance", "sovereign"])),
            "export_dir": str(self.export_dir),
            "available_exports": [path.name for path in exports],
        }

    def _requirements(self, path: Path) -> list[dict[str, str]]:
        if not path.exists():
            return []
        items = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = line
            version = "unbounded"
            for marker in ("==", ">=", "<=", "~=", "!="):
                if marker in line:
                    name, version = line.split(marker, 1)
                    name = name.strip()
                    version = f"{marker}{version.strip()}"
                    break
            items.append({"name": name.strip(), "version": version})
        return sorted(items, key=lambda item: item["name"])

    def _file_digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _load_json(self, path: Path) -> dict[str, object]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

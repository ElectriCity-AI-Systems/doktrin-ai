"""
CONTROL-MAPPER - Maps internal doctrine/governance controls to exportable control records.
"""

from __future__ import annotations

import json
from pathlib import Path


CONFIG_DIR = Path(__file__).parent.parent / "config" / "control_profiles"
COMPLIANCE_MAPPING_PATH = Path(__file__).parent.parent / "governance" / "compliance_mapping.json"


class ControlMapper:
    def __init__(self, config_dir: Path | None = None, mapping_path: Path | None = None):
        self.config_dir = config_dir or CONFIG_DIR
        self.mapping_path = mapping_path or COMPLIANCE_MAPPING_PATH

    def load_profile(self, profile_name: str) -> dict[str, object]:
        path = self.config_dir / f"{profile_name}.json"
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def map_controls(self, status: dict[str, object], profile_name: str = "baseline") -> dict[str, object]:
        profile = self.load_profile(profile_name)
        try:
            mapping = json.loads(self.mapping_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            mapping = {}
        frameworks = mapping.get("frameworks", []) if isinstance(mapping.get("frameworks"), list) else []
        mapped_controls = mapping.get("mapped_controls", []) if isinstance(mapping.get("mapped_controls"), list) else []
        doctrine = status.get("doctrine", {}) if isinstance(status.get("doctrine"), dict) else {}
        governance = status.get("governance", {}) if isinstance(status.get("governance"), dict) else {}
        controls = []
        for control_id in mapped_controls:
            controls.append(
                {
                    "control_id": str(control_id),
                    "title": str(control_id).replace("_", " ").title(),
                    "frameworks": frameworks,
                    "doctrine_state": doctrine.get("state", "observe_only"),
                    "evidence_available": True,
                    "risk_class": governance.get("risk_classification", {}).get("risk_id", "R1") if isinstance(governance.get("risk_classification"), dict) else "R1",
                }
            )
        return {"profile": profile or {"profile_name": profile_name}, "controls": controls}

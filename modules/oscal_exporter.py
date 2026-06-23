"""
OSCAL-EXPORTER - Produces OSCAL-like structured evidence exports.
"""

from __future__ import annotations

import json
from pathlib import Path

from modules.control_mapper import ControlMapper


EXPORT_DIR = Path(__file__).parent.parent / "exports" / "oscal"


class OSCALExporter:
    def __init__(self, export_dir: Path | None = None, mapper: ControlMapper | None = None):
        self.export_dir = export_dir or EXPORT_DIR
        self.mapper = mapper or ControlMapper()
        self.export_dir.mkdir(parents=True, exist_ok=True)

    def export(self, status: dict[str, object], profile_name: str = "baseline") -> dict[str, object]:
        mapped = self.mapper.map_controls(status, profile_name=profile_name)
        doctrine = status.get("doctrine", {}) if isinstance(status.get("doctrine"), dict) else {}
        security = status.get("security", {}) if isinstance(status.get("security"), dict) else {}
        executor = status.get("executor", {}) if isinstance(status.get("executor"), dict) else {}
        payload = {
            "format": "doktrin-oscal-1",
            "profile": mapped.get("profile", {"profile_name": profile_name}),
            "control_catalog_fragment": {
                "controls": mapped.get("controls", []),
            },
            "component_record": {
                "name": "doktrin-ai",
                "type": "ubuntu-control-plane",
                "state": doctrine.get("state", "observe_only"),
                "security_posture": security.get("posture", "unknown"),
            },
            "assessment_evidence": {
                "approvals_required": doctrine.get("requires_human_approval", False),
                "rollback_available": bool(executor.get("timed_rollbacks_pending", 0) or executor.get("recent_executions")),
                "post_deployment_monitoring": bool(status.get("telemetry", {}).get("total_events", 0)),
                "validation_results": executor.get("recent_executions", []),
            },
        }
        output_path = self.export_dir / f"{profile_name}.json"
        output_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        payload["path"] = str(output_path)
        return payload

    def status(self) -> dict[str, object]:
        exports = sorted(self.export_dir.glob("*.json"))
        return {"export_dir": str(self.export_dir), "available_exports": [path.name for path in exports]}

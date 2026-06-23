"""
GOVERNANCE-MANAGER - Doktrin 8.0 management-system layer for the suite.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from modules.doctrine_v8 import (
    ACTION_CYCLE,
    COMPLIANCE_FRAMEWORKS,
    DOCTRINE_VERSION,
    EVIDENCE_FIELDS,
    LIFECYCLE,
    MANDATORY_ARTIFACTS,
    PRIORITY_ORDER,
    RISK_CLASSES,
    SYSTEM_STATES,
    TOOL_CLASSES,
    load_document,
)

GOVERNANCE_DIR = Path(__file__).parent.parent / "governance"

ARTIFACT_FILE_MAP = {
    "AI-Systemregistereintrag": "ai_system_register.json",
    "Risikoklassifizierung": "ai_system_register.json",
    "Impact Assessment": "impact_assessment.json",
    "Daten- und Quellregister": "data_source_register.json",
    "Modell-/Prompt-/Policy-Register": "model_prompt_policy_register.json",
    "Tool-/Connector-Matrix": "tool_connector_matrix.json",
    "Before-State": "deployment_change_record.json",
    "Eval- und Validation-Protokoll": "deployment_change_record.json",
    "Red-Team-Protokoll, wo relevant": "deployment_change_record.json",
    "Rollback-/Recovery-Plan": "rollback_recovery_plan.json",
    "Deployment-Freigabe": "deployment_change_record.json",
    "Monitoring-Definition": "monitoring_definition.json",
    "Incident- und Immunisierungsnachweise": "audit_log.jsonl",
    "Decommissioning-/Archivierungsplan": "decommissioning_plan.json",
    "Compliance-Mapping": "compliance_mapping.json",
    "Audit-Export": "audit_log.jsonl",
}


@dataclass
class GovernanceStatus:
    doctrine: dict
    system_register: dict
    risk_classification: dict
    impact_assessment: dict
    evidence_profile: dict
    tool_governance: dict
    lifecycle: dict
    mandatory_artifacts: dict
    compliance_mapping: dict
    ai_management_system: dict

    def to_dict(self) -> dict:
        return asdict(self)


class GovernanceManager:
    def __init__(self, governance_dir: Path | None = None, audit_log_path: Path | None = None):
        self.governance_dir = governance_dir or GOVERNANCE_DIR
        self.audit_log_path = audit_log_path or (Path(__file__).parent.parent / "audit_log.jsonl")

    def build(self, doctrine: dict, security: dict, fleet: dict) -> GovernanceStatus:
        document = load_document().to_dict()
        system_register = self._load_json("ai_system_register.json")
        impact_assessment = self._load_json("impact_assessment.json")
        tool_matrix = self._load_json("tool_connector_matrix.json")
        compliance_mapping = self._load_json("compliance_mapping.json")
        monitoring_definition = self._load_json("monitoring_definition.json")
        artifact_status = self._artifact_status()
        risk_classification = self._risk_classification(system_register, doctrine, fleet)
        ai_management_system = self._ai_management_system(artifact_status, doctrine, security, monitoring_definition)

        return GovernanceStatus(
            doctrine={
                **document,
                "priority_order": PRIORITY_ORDER,
                "states": SYSTEM_STATES,
                "action_cycle": ACTION_CYCLE,
                "lifecycle": LIFECYCLE,
                "tool_classes": TOOL_CLASSES,
            },
            system_register=system_register,
            risk_classification=risk_classification,
            impact_assessment=impact_assessment,
            evidence_profile={
                "fields": EVIDENCE_FIELDS,
                "doctrine_version": DOCTRINE_VERSION,
                "operational_trust_class": security.get("posture", "unknown"),
            },
            tool_governance={
                "classes": TOOL_CLASSES,
                "matrix": tool_matrix.get("tools", []),
            },
            lifecycle={
                "phases": LIFECYCLE,
                "current_phase": "monitor",
                "action_cycle": ACTION_CYCLE,
            },
            mandatory_artifacts=artifact_status,
            compliance_mapping={
                "frameworks": COMPLIANCE_FRAMEWORKS,
                "mapping": compliance_mapping.get("mapped_controls", []),
            },
            ai_management_system=ai_management_system,
        )

    def _risk_classification(self, system_register: dict, doctrine: dict, fleet: dict) -> dict:
        risk_id = str(system_register.get("risk_class", "R1"))
        summary = RISK_CLASSES.get(risk_id, RISK_CLASSES["R1"])
        fleet_size = int(fleet.get("summary", {}).get("total_devices", 0))
        write_capabilities = system_register.get("write_capabilities", [])
        external_writes = any("external" in str(item) for item in write_capabilities)
        current_state = doctrine.get("state", "observe_only")

        if external_writes or fleet_size > 25:
            risk_id = "R2"
            summary = RISK_CLASSES[risk_id]

        if current_state in {"agent_supervised_mode", "controlled_apply", "canary_mode"} and fleet_size > 50:
            risk_id = "R3"
            summary = RISK_CLASSES[risk_id]

        return {
            "risk_id": risk_id,
            "summary": summary,
            "rationale": [
                "lokale Control Plane mit Governance- und Registry-Writes",
                f"fleet_size={fleet_size}",
                f"current_state={current_state}",
            ],
        }

    def _artifact_status(self) -> dict:
        items = []
        present = 0

        for artifact_name in MANDATORY_ARTIFACTS:
            filename = ARTIFACT_FILE_MAP.get(artifact_name)
            path = self.audit_log_path if filename == "audit_log.jsonl" else self.governance_dir / str(filename)
            exists = bool(path and path.exists())
            if exists:
                present += 1
            items.append(
                {
                    "artifact": artifact_name,
                    "path": str(path),
                    "present": exists,
                }
            )

        completeness_score = round((present / max(len(MANDATORY_ARTIFACTS), 1)) * 100)
        return {
            "total": len(MANDATORY_ARTIFACTS),
            "present": present,
            "missing": len(MANDATORY_ARTIFACTS) - present,
            "completeness_score": completeness_score,
            "items": items,
        }

    def _ai_management_system(self, artifact_status: dict, doctrine: dict, security: dict, monitoring_definition: dict) -> dict:
        completeness_score = int(artifact_status["completeness_score"])
        control_posture = "managed"
        if completeness_score < 80:
            control_posture = "constrained"
        if completeness_score < 60:
            control_posture = "blocked"

        return {
            "control_posture": control_posture,
            "operator_control": doctrine.get("requires_human_approval", False),
            "security_posture": security.get("posture"),
            "artifact_completeness_score": completeness_score,
            "monitoring_signals": monitoring_definition.get("signals", []),
            "continuous_improvement_allowed": completeness_score >= 80,
        }

    def _load_json(self, filename: str) -> dict:
        path = self.governance_dir / filename
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}

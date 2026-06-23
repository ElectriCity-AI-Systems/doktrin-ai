"""
CAUSALITY-ENGINE - Writes explainable evidence chains into the local evidence graph.
"""

from __future__ import annotations

import hashlib
from typing import Iterable

from modules.evidence_graph import EvidenceGraph


class CausalityEngine:
    def __init__(self, graph: EvidenceGraph | None = None):
        self.graph = graph or EvidenceGraph()

    def record_snapshot(
        self,
        *,
        system: dict[str, object],
        anomaly: dict[str, object],
        security: dict[str, object],
        doctrine: dict[str, object],
        actions: dict[str, object],
        incidents: list[dict[str, object]],
        runtime: dict[str, object] | None = None,
        gpu: dict[str, object] | None = None,
        predictive_risk: dict[str, object] | None = None,
        doctrine_brain: dict[str, object] | None = None,
    ) -> dict[str, object]:
        timestamp = str(system.get("timestamp") or doctrine.get("uptime_since") or "snapshot")
        snapshot_id = f"snapshot:{timestamp}"
        self.graph.upsert_entity(snapshot_id, "snapshot", "Control plane snapshot", {"system": system, "doctrine": doctrine})

        self.graph.upsert_entity("system:current", "system", "Current system snapshot", system)
        self.graph.link(snapshot_id, "observed", "system:current")

        self.graph.upsert_entity("anomaly:current", "anomaly", "Current anomaly assessment", anomaly)
        self.graph.link(snapshot_id, "observed", "anomaly:current")

        self.graph.upsert_entity("security:current", "security", "Current security assessment", security)
        self.graph.link(snapshot_id, "observed", "security:current")

        self.graph.upsert_entity("doctrine:current", "doctrine", "Current doctrine state", doctrine)
        self.graph.link(snapshot_id, "governed_by", "doctrine:current")

        if predictive_risk:
            self.graph.upsert_entity("predictive:risk", "predictive_risk", "Predictive risk assessment", predictive_risk)
            self.graph.link(snapshot_id, "predicted_by", "predictive:risk")

        if doctrine_brain:
            self.graph.upsert_entity("doctrine_brain:current", "doctrine_brain", "Current doctrine brain verdict", doctrine_brain)
            self.graph.link(snapshot_id, "arbitrated_by", "doctrine_brain:current")

        if runtime:
            self.graph.upsert_entity("runtime:current", "runtime", "Runtime security summary", runtime)
            self.graph.link(snapshot_id, "observed", "runtime:current")

        if gpu:
            self.graph.upsert_entity("gpu:current", "gpu", "GPU status summary", gpu)
            self.graph.link(snapshot_id, "observed", "gpu:current")

        self._record_findings(snapshot_id, security.get("findings", []))
        self._record_incidents(snapshot_id, incidents)
        self._record_actions(snapshot_id, actions.get("items", []), security.get("findings", []), incidents)
        return {"snapshot_id": snapshot_id}

    def record_simulation(self, action_id: str, result: dict[str, object]) -> dict[str, object]:
        simulation_id = f"simulation:{action_id}"
        self.graph.upsert_entity(simulation_id, "simulation", f"Simulation {action_id}", result)
        self.graph.link(action_id, "simulated_as", simulation_id)
        return {"simulation_id": simulation_id}

    def record_execution(self, action_id: str, execution: dict[str, object]) -> dict[str, object]:
        execution_id = str(execution.get("execution_id") or execution.get("change_id") or f"execution:{action_id}")
        entity_id = f"execution:{execution_id}"
        self.graph.upsert_entity(entity_id, "execution", f"Execution {action_id}", execution)
        self.graph.link(action_id, "executed_as", entity_id)

        validation = execution.get("validation")
        if isinstance(validation, dict):
            validation_id = f"validation:{execution_id}"
            self.graph.upsert_entity(validation_id, "validation", f"Validation {action_id}", validation)
            self.graph.link(entity_id, "validated_by", validation_id)

        if not bool(execution.get("success", False)):
            rollback_id = f"rollback:{execution_id}"
            self.graph.upsert_entity(rollback_id, "rollback", f"Rollback path {action_id}", {"message": execution.get("message", "")})
            self.graph.link(entity_id, "rolled_back_by", rollback_id)
        return {"execution_id": entity_id}

    def record_state_transition(self, execution: dict[str, object]) -> dict[str, object]:
        entity_id = "state:transition:latest"
        self.graph.upsert_entity(entity_id, "state_transition", "Latest state transition", execution)
        return {"entity_id": entity_id}

    def why_action(self, action_id: str) -> dict[str, object]:
        return self.graph.why_action(action_id)

    def entity(self, entity_id: str) -> dict[str, object]:
        return self.graph.get_entity(entity_id)

    def _record_findings(self, snapshot_id: str, findings: Iterable[dict[str, object]]):
        for finding in findings:
            code = str(finding.get("code", "finding"))
            entity_id = f"finding:{code}"
            self.graph.upsert_entity(entity_id, "finding", str(finding.get("title", code)), finding)
            self.graph.link(snapshot_id, "found", entity_id)

    def _record_incidents(self, snapshot_id: str, incidents: list[dict[str, object]]):
        for incident in incidents:
            incident_id = self._stable_entity_id("incident", incident)
            self.graph.upsert_entity(incident_id, "incident", str(incident.get("title", incident_id)), incident)
            self.graph.link(snapshot_id, "correlated", incident_id)

    def _record_actions(
        self,
        snapshot_id: str,
        actions: list[dict[str, object]],
        findings: list[dict[str, object]],
        incidents: list[dict[str, object]],
    ):
        recommended_map: dict[str, list[str]] = {}
        for finding in findings:
            source_id = f"finding:{finding.get('code', 'finding')}"
            for recommended in finding.get("recommended_actions", []):
                if not isinstance(recommended, dict):
                    continue
                target = str(recommended.get("action_id", ""))
                if target:
                    recommended_map.setdefault(target, []).append(source_id)

        incident_map: dict[str, list[str]] = {}
        for incident in incidents:
            action_id = str(incident.get("action_id", ""))
            if not action_id:
                continue
            incident_id = self._stable_entity_id("incident", incident)
            incident_map.setdefault(action_id, []).append(incident_id)

        for action in actions:
            action_id = str(action.get("executor_action") or action.get("action_id") or "")
            if not action_id:
                continue
            self.graph.upsert_entity(action_id, "action", str(action.get("title", action_id)), action)
            self.graph.link(snapshot_id, "proposes", action_id)
            for source_id in recommended_map.get(action_id, []):
                self.graph.link(source_id, "recommends", action_id)
            for incident_id in incident_map.get(action_id, []):
                self.graph.link(incident_id, "proposes", action_id)

    def _stable_entity_id(self, prefix: str, payload: dict[str, object]) -> str:
        stable = hashlib.sha256(str(sorted(payload.items())).encode("utf-8")).hexdigest()[:16]
        return f"{prefix}:{stable}"

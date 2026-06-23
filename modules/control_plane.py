"""
CONTROL-PLANE - Orchestrates telemetry, doctrine, security and fleet readiness.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

from doktrin_engine import DocktrinState
from modules.action_planner import ActionPlanner
from modules.advisory_intake import AdvisoryIntake
from modules.aibom_manager import AIBOMManager
from modules.artifact_trust import ArtifactTrust
from modules.anomaly_detector import AnomalyDetector
from modules.causality_engine import CausalityEngine
from modules.doctrine_brain import DoctrineBrain
from modules.doctrine_memory import DoctrineMemory
from modules.fleet_intelligence import FleetIntelligence
from modules.gpu_guard import GPUGuard
from modules.health_score import HealthScoreEngine
from modules.incident_orchestrator import IncidentOrchestrator
from modules.governance_manager import GovernanceManager
from modules.fleet_manager import FleetManager
from modules.landscape_bridge import LandscapeBridge
from modules.oscal_exporter import OSCALExporter
from modules.policy_engine import PolicyEngine
from modules.policy_package_manager import DoctrinePackageManager, PolicyPackageManager
from modules.predictive_risk import PredictiveRiskEngine
from modules.privileged_executor import PrivilegedExecutor
from modules.provenance_engine import ProvenanceEngine
from modules.release_builder import ReleaseBuilder
from modules.release_gate import ReleaseGate
from modules.behavioral_baseline import BehavioralBaseline
from modules.runtime_adapter import RuntimeSecurityAdapter
from modules.sbom_manager import SBOMManager
from modules.security_guard import SecurityFinding, SecurityGuard
from modules.threat_sentinel import ThreatSentinel
from modules.system_observer import SystemObserver
from modules.telemetry_hub import TelemetryHub
from modules.vex_manager import VEXManager


@dataclass
class ControlPlaneStatus:
    system: dict
    anomaly: dict
    security: dict
    health: dict
    doctrine: dict
    governance: dict
    policy: dict
    telemetry: dict
    runtime: dict
    evidence: dict
    gpu: dict
    predictive_risk: dict
    fleet_intelligence: dict
    landscape: dict
    doctrine_brain: dict
    doctrine_memory: dict
    trust: dict
    provenance: dict
    sbom: dict
    aibom: dict
    advisories: dict
    compliance: dict
    release: dict
    install_doctor: dict
    reproducibility: dict
    release_gate: dict
    packages: dict
    incidents: list[dict]
    executor: dict
    actions: dict
    fleet: dict
    management: dict
    sentinel: dict

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "anomaly": self.anomaly,
            "security": self.security,
            "health": self.health,
            "doctrine": self.doctrine,
            "governance": self.governance,
            "policy": self.policy,
            "telemetry": self.telemetry,
            "runtime": self.runtime,
            "evidence": self.evidence,
            "gpu": self.gpu,
            "predictive_risk": self.predictive_risk,
            "fleet_intelligence": self.fleet_intelligence,
            "landscape": self.landscape,
            "doctrine_brain": self.doctrine_brain,
            "doctrine_memory": self.doctrine_memory,
            "trust": self.trust,
            "provenance": self.provenance,
            "sbom": self.sbom,
            "aibom": self.aibom,
            "advisories": self.advisories,
            "compliance": self.compliance,
            "release": self.release,
            "install_doctor": self.install_doctor,
            "reproducibility": self.reproducibility,
            "release_gate": self.release_gate,
            "packages": self.packages,
            "incidents": self.incidents,
            "executor": self.executor,
            "actions": self.actions,
            "fleet": self.fleet,
            "management": self.management,
            "sentinel": self.sentinel,
        }


class UbuntuControlPlane:
    """
    Central coordination layer for doctrine-aware Ubuntu optimisation and protection.
    """

    def __init__(
        self,
        engine,
        observer: SystemObserver,
        detector: AnomalyDetector,
        guard: SecurityGuard,
        planner: ActionPlanner,
        fleet: FleetManager,
        governance: GovernanceManager,
        policy_engine: PolicyEngine | None = None,
        incident_orchestrator: IncidentOrchestrator | None = None,
        executor: PrivilegedExecutor | None = None,
        telemetry_hub: TelemetryHub | None = None,
        runtime_adapter: RuntimeSecurityAdapter | None = None,
        causality_engine: CausalityEngine | None = None,
        gpu_guard: GPUGuard | None = None,
        predictive_risk_engine: PredictiveRiskEngine | None = None,
        fleet_intelligence: FleetIntelligence | None = None,
        landscape_bridge: LandscapeBridge | None = None,
        doctrine_brain: DoctrineBrain | None = None,
        doctrine_memory: DoctrineMemory | None = None,
        artifact_trust: ArtifactTrust | None = None,
        provenance_engine: ProvenanceEngine | None = None,
        sbom_manager: SBOMManager | None = None,
        aibom_manager: AIBOMManager | None = None,
        advisory_intake: AdvisoryIntake | None = None,
        vex_manager: VEXManager | None = None,
        oscal_exporter: OSCALExporter | None = None,
        release_builder: ReleaseBuilder | None = None,
        release_gate: ReleaseGate | None = None,
        policy_packages: PolicyPackageManager | None = None,
        doctrine_packages: DoctrinePackageManager | None = None,
        threat_sentinel: ThreatSentinel | None = None,
        behavioral_baseline: BehavioralBaseline | None = None,
        health_engine: HealthScoreEngine | None = None,
    ):
        self.engine = engine
        self.observer = observer
        self.detector = detector
        self.guard = guard
        self.planner = planner
        self.fleet = fleet
        self.governance = governance
        self.policy_engine = policy_engine
        self.incident_orchestrator = incident_orchestrator
        self.executor = executor
        self.telemetry_hub = telemetry_hub
        self.runtime_adapter = runtime_adapter
        self.causality_engine = causality_engine
        self.gpu_guard = gpu_guard
        self.predictive_risk_engine = predictive_risk_engine
        self.fleet_intelligence = fleet_intelligence
        self.landscape_bridge = landscape_bridge
        self.doctrine_brain = doctrine_brain
        self.doctrine_memory = doctrine_memory
        self.artifact_trust = artifact_trust
        self.provenance_engine = provenance_engine
        self.sbom_manager = sbom_manager
        self.aibom_manager = aibom_manager
        self.advisory_intake = advisory_intake
        self.vex_manager = vex_manager
        self.oscal_exporter = oscal_exporter
        self.release_builder = release_builder
        self.release_gate = release_gate
        self.policy_packages = policy_packages
        self.doctrine_packages = doctrine_packages
        self.threat_sentinel = threat_sentinel
        self.behavioral_baseline = behavioral_baseline
        self.health_engine = health_engine or HealthScoreEngine()
        self._snapshot_lock = threading.Lock()

    def snapshot(self) -> ControlPlaneStatus:
        # Serialisiert den mutierenden Snapshot-Pfad (Resonanz/State) gegen parallele
        # Aufrufe aus Dashboard-Polling und Sentinel-Daemon.
        with self._snapshot_lock:
            return self._build_snapshot()

    def _build_snapshot(self) -> ControlPlaneStatus:
        timed_rollbacks = self.executor.tick_timed_rollbacks("system") if self.executor is not None else []
        observation_results = self.executor.tick_observation_windows("system") if self.executor is not None else []
        system_snapshot = self.observer.snapshot()
        anomaly = self.detector.analyze(system_snapshot)
        security = self.guard.assess(system_snapshot, anomaly)
        runtime = self.runtime_adapter.rescan() if self.runtime_adapter is not None else {"status": "disabled", "events": [], "high_severity_events": 0}
        gpu = self.gpu_guard.snapshot(system_snapshot.to_dict()) if self.gpu_guard is not None else {"status": "disabled", "risk_score": 0.0, "devices": [], "findings": []}

        system_dict = system_snapshot.to_dict()
        baseline_eval = self.behavioral_baseline.evaluate(system_dict, security.controls) if self.behavioral_baseline is not None else {}
        sentinel = (
            self.threat_sentinel.evaluate(system_dict, security.to_dict(), baseline_eval, doctrine_state=self.engine.state.value)
            if self.threat_sentinel is not None
            else {"status": "disabled", "enabled": False, "threat_score": 0.0, "threat_level": "LOW", "signals": []}
        )
        # Sentinel-Befunde werden als Security-Findings injiziert und durchlaufen damit
        # den bestehenden Incident-/Action-/Self-Healing-Pfad ohne Sonderbehandlung.
        if self.threat_sentinel is not None:
            for finding_dict in self.threat_sentinel.as_security_findings(sentinel):
                security.findings.append(SecurityFinding(**finding_dict))
        threat_score = float(sentinel.get("threat_score", 0.0) or 0.0)

        combined_score = min(1.0, max(anomaly.score, security.score, threat_score))
        self.engine.update_resonance(combined_score)
        self._align_doctrine_state(security.recommended_state)
        if threat_score >= 0.75 or sentinel.get("threat_level") == "CRITICAL":
            self._align_doctrine_state("containment_mode")
        elif threat_score >= 0.45 or sentinel.get("threat_level") == "HIGH":
            self._align_doctrine_state("safe_mode")

        # Selbstlernen mit Poisoning-Schutz: nur lernen, wenn ruhig und nicht in
        # Eskalation - sonst wuerde ein laufender Angriff das Normalprofil verschieben.
        if self.behavioral_baseline is not None:
            learn_ok = (
                str(sentinel.get("threat_level", "LOW")) in {"LOW", "MEDIUM"}
                and self.engine.state.value in {"observe_only", "safe_mode"}
            )
            baseline_summary = self.behavioral_baseline.observe(system_dict, security.controls, learn=learn_ok)
            sentinel["baseline"] = baseline_summary
            sentinel["learning"] = learn_ok
        else:
            sentinel.setdefault("baseline", {"status": "disabled"})

        doctrine = self.engine.to_dict()
        fleet = self.fleet.sync_local_node(system_snapshot, anomaly, security, doctrine)
        governance = self.governance.build(doctrine, security.to_dict(), fleet).to_dict()
        policy = self.policy_engine.snapshot() if self.policy_engine is not None else {}
        predictive_risk = (
            self.predictive_risk_engine.evaluate(
                anomaly=anomaly.to_dict(),
                security=security.to_dict(),
                doctrine=doctrine,
                runtime=runtime,
                gpu=gpu,
            )
            if self.predictive_risk_engine is not None
            else {"status": "disabled", "risk_score": 0.0, "confidence_score": 0.0, "drivers": []}
        )
        self._align_doctrine_state(str(predictive_risk.get("suggested_doctrine_state", doctrine.get("state", "observe_only"))))
        doctrine = self.engine.to_dict()
        incidents = (
            [
                item.to_dict()
                for item in self.incident_orchestrator.collect(
                    system_snapshot.to_dict(),
                    anomaly.to_dict(),
                    security.to_dict(),
                    doctrine,
                    policy,
                    runtime=runtime,
                    gpu=gpu,
                    predictive_risk=predictive_risk,
                )
            ]
            if self.incident_orchestrator is not None
            else []
        )
        try:
            actions = self.planner.build(
                system_snapshot,
                anomaly,
                security,
                doctrine,
                fleet,
                governance,
                incidents=incidents,
                policy=policy,
                runtime=runtime,
                gpu=gpu,
                predictive_risk=predictive_risk,
            ).to_dict()
        except TypeError:
            actions = self.planner.build(
                system_snapshot,
                anomaly,
                security,
                doctrine,
                fleet,
                governance,
            ).to_dict()
        landscape = self.landscape_bridge.snapshot() if self.landscape_bridge is not None else {"enabled": False, "available": False}
        fleet_intelligence = (
            self.fleet_intelligence.snapshot(fleet, doctrine, security.to_dict(), predictive_risk, policy)
            if self.fleet_intelligence is not None
            else {"enabled": False}
        )
        sbom = self.sbom_manager.latest("minimal", ensure=True) if self.sbom_manager is not None else {"enabled": False, "components": []}
        aibom = self.aibom_manager.latest("operations", ensure=True) if self.aibom_manager is not None else {"enabled": False, "components": []}
        advisories = self._advisories(sbom)
        packages = self._package_summary()
        trust = self._trust_status(policy, doctrine, packages)
        provenance = self.provenance_engine.status() if self.provenance_engine is not None else {"status": "disabled", "recent": []}
        compliance = self.oscal_exporter.status() if self.oscal_exporter is not None else {"status": "disabled", "available_exports": []}
        release = self.release_builder.status() if self.release_builder is not None else {"enabled": False, "latest": None, "reproducibility": {"status": "disabled"}}
        install_doctor = self._install_doctor_status(release)
        reproducibility = release.get("reproducibility", {}) if isinstance(release, dict) else {"status": "disabled"}
        release_gate = self._release_gate(doctrine, trust, provenance, packages, release)
        doctrine_brain = self._doctrine_brain(doctrine, security.to_dict(), runtime, gpu, predictive_risk, trust, release_gate, advisories, governance)
        actions = (
            self.doctrine_brain.arbitrate_actions(actions, doctrine_brain, doctrine_state=str(doctrine.get("state", "observe_only")))
            if self.doctrine_brain is not None
            else actions
        )
        telemetry_event = self._emit_snapshot_telemetry(system_snapshot.to_dict(), doctrine, security.to_dict(), actions, runtime, predictive_risk, gpu, doctrine_brain)
        evidence = self._record_causality(system_snapshot.to_dict(), anomaly.to_dict(), security.to_dict(), doctrine, actions, incidents, runtime, gpu, predictive_risk, doctrine_brain)
        telemetry = self.telemetry_hub.summary() if self.telemetry_hub is not None else {"status": "disabled", "recent": []}
        if telemetry_event:
            telemetry["latest_event"] = telemetry_event
        executor = self.executor.executor_health() if self.executor is not None else {"status": "unconfigured"}
        if timed_rollbacks:
            executor["timed_rollback_results"] = timed_rollbacks
        if observation_results:
            executor["observation_results"] = observation_results
        doctrine_memory = self._remember_doctrine(doctrine, doctrine_brain)
        management = self._management_summary(
            doctrine,
            security.to_dict(),
            fleet,
            governance,
            actions,
            executor,
            incidents,
            predictive_risk,
            runtime,
            gpu,
            telemetry,
            doctrine_brain,
            doctrine_memory,
            trust,
            release_gate,
            advisories,
            release,
            install_doctor,
            reproducibility,
        )

        health = self.health_engine.evaluate(
            system=system_dict,
            anomaly=anomaly.to_dict(),
            security=security.to_dict(),
            predictive_risk=predictive_risk,
        )

        return ControlPlaneStatus(
            system=system_snapshot.to_dict(),
            anomaly=anomaly.to_dict(),
            security=security.to_dict(),
            health=health,
            doctrine=doctrine,
            governance=governance,
            policy=policy,
            telemetry=telemetry,
            runtime=runtime,
            evidence=evidence,
            gpu=gpu,
            predictive_risk=predictive_risk,
            fleet_intelligence=fleet_intelligence,
            landscape=landscape,
            doctrine_brain=doctrine_brain,
            doctrine_memory=doctrine_memory,
            trust=trust,
            provenance=provenance,
            sbom=sbom,
            aibom=aibom,
            advisories=advisories,
            compliance=compliance,
            release=release,
            install_doctor=install_doctor,
            reproducibility=reproducibility,
            release_gate=release_gate,
            packages=packages,
            incidents=incidents,
            executor=executor,
            actions=actions,
            fleet=fleet,
            management=management,
            sentinel=sentinel,
        )

    def _align_doctrine_state(self, recommended_state: str):
        state_map = {
            "observe_only": DocktrinState.OBSERVE_ONLY,
            "safe_mode": DocktrinState.SAFE_MODE,
            "containment_mode": DocktrinState.CONTAINMENT_MODE,
        }
        target_state = state_map.get(recommended_state)
        if target_state is None:
            return

        current_rank = self._state_rank(self.engine.state)
        target_rank = self._state_rank(target_state)
        if target_rank <= current_rank:
            return

        if target_state == DocktrinState.CONTAINMENT_MODE:
            reason = "Security posture oder Observability kritisch. Control plane schaltet in containment_mode."
        elif target_state == DocktrinState.SAFE_MODE:
            reason = "Security posture oder Observability unsicher. Control plane schaltet fail-closed in safe_mode."
        else:
            reason = "Control plane richtet den Zustand an der Security-Empfehlung aus."

        self.engine.transition_state(target_state, reason)

    def _state_rank(self, state: DocktrinState) -> int:
        return self.engine.state_rank(state)

    def _management_summary(
        self,
        doctrine: dict,
        security: dict,
        fleet: dict,
        governance: dict,
        actions: dict,
        executor: dict,
        incidents: list[dict],
        predictive_risk: dict,
        runtime: dict,
        gpu: dict,
        telemetry: dict,
        doctrine_brain: dict,
        doctrine_memory: dict,
        trust: dict,
        release_gate: dict,
        advisories: dict,
        release: dict,
        install_doctor: dict,
        reproducibility: dict,
    ) -> dict:
        plan_tiers = [plan["tier"] for plan in fleet.get("plans", [])]
        tenant = next(iter(fleet.get("tenants", [])), {})
        summary = fleet.get("summary", {})
        return {
            "autonomy_mode": actions.get("autonomy_mode", "human_gated"),
            "control_plane_stage": fleet.get("server_mode"),
            "subscription_ready": fleet.get("subscription_ready", False),
            "current_tenant": tenant.get("tenant_id", "local-lab"),
            "current_plan": tenant.get("plan_tier", "pro"),
            "plan_tiers": plan_tiers,
            "fleet_size": summary.get("total_devices", 0),
            "security_posture": security.get("posture"),
            "hardening_score": security.get("hardening_score"),
            "doctrine_state": doctrine.get("state"),
            "doctrine_version": doctrine.get("doctrine_version", "8.0"),
            "risk_class": governance.get("risk_classification", {}).get("risk_id", "R1"),
            "artifact_completeness_score": governance.get("mandatory_artifacts", {}).get("completeness_score", 0),
            "next_stage": fleet.get("next_stage"),
            "incident_count": len(incidents),
            "executor_status": executor.get("status", "unknown"),
            "timed_rollbacks_pending": executor.get("timed_rollbacks_pending", 0),
            "observation_windows_pending": executor.get("observation_windows_pending", 0),
            "predictive_risk_score": predictive_risk.get("risk_score", 0.0),
            "runtime_event_count": runtime.get("event_count", 0),
            "gpu_risk_score": gpu.get("risk_score", 0.0),
            "telemetry_events": telemetry.get("total_events", 0),
            "doctrine_cognitive_mode": doctrine_brain.get("cognitive_mode", "observe_brain"),
            "doctrine_memory_entries": doctrine_memory.get("entries", 0),
            "trust_status": trust.get("status", "unknown"),
            "release_gate_passed": bool(release_gate.get("latest", {}).get("passed", False)) if isinstance(release_gate.get("latest"), dict) else False,
            "release_profile": str((release.get("latest") or {}).get("profile", "")) if isinstance(release, dict) else "",
            "release_count": int(release.get("release_count", 0)) if isinstance(release, dict) else 0,
            "install_doctor_status": install_doctor.get("status", "unknown"),
            "reproducibility_status": reproducibility.get("status", "unknown"),
            "advisory_count": len(advisories.get("items", [])),
        }

    def _emit_snapshot_telemetry(
        self,
        system: dict,
        doctrine: dict,
        security: dict,
        actions: dict,
        runtime: dict,
        predictive_risk: dict,
        gpu: dict,
        doctrine_brain: dict,
    ) -> dict | None:
        if self.telemetry_hub is None:
            return None
        dedupe_key = "|".join(
            [
                str(doctrine.get("state", "")),
                str(doctrine.get("resonance", "")),
                str(round(float(security.get("score", 0.0) or 0.0), 2)),
                str(round(float(predictive_risk.get("risk_score", 0.0) or 0.0), 2)),
                str(runtime.get("high_severity_events", 0)),
                str(round(float(gpu.get("risk_score", 0.0) or 0.0), 2)),
            ]
        )
        result = self.telemetry_hub.emit(
            doctrine_state=str(doctrine.get("state", "observe_only")),
            severity="INFO",
            subsystem="control_plane.snapshot",
            message=f"Snapshot fuer {system.get('hostname', 'ubuntu')} verarbeitet.",
            correlation_id=str(system.get("timestamp", "snapshot")),
            risk_score=max(
                float(security.get("score", 0.0) or 0.0),
                float(predictive_risk.get("risk_score", 0.0) or 0.0),
            ),
            rollback_available=bool(actions.get("items")),
            payload={
                "hostname": system.get("hostname", "ubuntu"),
                "action_count": len(actions.get("items", [])),
                "runtime_events": runtime.get("event_count", 0),
                "gpu_devices": len(gpu.get("devices", [])),
                "doctrine_cognitive_mode": doctrine_brain.get("cognitive_mode", "observe_brain"),
            },
            dedupe_key=dedupe_key,
            ttl_seconds=20,
        )
        return result

    def _record_causality(
        self,
        system: dict,
        anomaly: dict,
        security: dict,
        doctrine: dict,
        actions: dict,
        incidents: list[dict],
        runtime: dict,
        gpu: dict,
        predictive_risk: dict,
        doctrine_brain: dict,
    ) -> dict:
        if self.causality_engine is None:
            return {"status": "disabled", "recent_entities": []}
        record = self.causality_engine.record_snapshot(
            system=system,
            anomaly=anomaly,
            security=security,
            doctrine=doctrine,
            actions=actions,
            incidents=incidents,
            runtime=runtime,
            gpu=gpu,
            predictive_risk=predictive_risk,
            doctrine_brain=doctrine_brain,
        )
        recent = self.causality_engine.graph.recent_entities(limit=10)
        return {
            "status": "ok",
            "snapshot_id": record.get("snapshot_id"),
            "recent_entities": recent,
        }

    def _doctrine_brain(
        self,
        doctrine: dict,
        security: dict,
        runtime: dict,
        gpu: dict,
        predictive_risk: dict,
        trust: dict,
        release_gate: dict,
        advisories: dict,
        governance: dict,
    ) -> dict:
        if self.doctrine_brain is None:
            return {"status": "disabled", "blocked_domains": [], "recommended_state": doctrine.get("state", "observe_only")}
        return self.doctrine_brain.evaluate(
            doctrine=doctrine,
            security=security,
            runtime=runtime,
            gpu=gpu,
            predictive_risk=predictive_risk,
            trust=trust,
            release_gate=release_gate,
            advisories=advisories,
            governance=governance,
        )

    def _remember_doctrine(self, doctrine: dict, doctrine_brain: dict) -> dict:
        if self.doctrine_memory is None:
            return {"entries": 0, "recent": [], "recurring_blockers": []}
        self.doctrine_memory.remember(doctrine=doctrine, verdict=doctrine_brain)
        return self.doctrine_memory.summary(12)

    def _trust_status(self, policy: dict, doctrine: dict, packages: dict) -> dict:
        if self.artifact_trust is None:
            return {"status": "disabled", "artifacts": []}
        tracked = [
            {
                "artifact_id": "config:policies",
                "artifact_type": "policy_snapshot",
                "path": str(Path(__file__).parent.parent / "config" / "policies.json"),
            },
            {
                "artifact_id": "config:otel",
                "artifact_type": "telemetry_config",
                "path": str(Path(__file__).parent.parent / "config" / "otel.yaml"),
            },
            {
                "artifact_id": "doctrine:current",
                "artifact_type": "doctrine_snapshot",
                "payload": doctrine,
            },
            {
                "artifact_id": "policy:current",
                "artifact_type": "policy_snapshot",
                "payload": policy,
            },
        ]
        latest_policy = next(iter(packages.get("policy_packages", [])), None)
        if isinstance(latest_policy, dict):
            package = latest_policy.get("package", latest_policy)
            if isinstance(package, dict):
                tracked.append(
                    {
                        "artifact_id": f"policy_package:{package.get('package_name', 'package')}:{package.get('version', '')}",
                        "artifact_type": "policy_package",
                        "package": package,
                    }
                )
        latest_doctrine = next(iter(packages.get("doctrine_packages", [])), None)
        if isinstance(latest_doctrine, dict):
            package = latest_doctrine.get("package", latest_doctrine)
            if isinstance(package, dict):
                tracked.append(
                    {
                        "artifact_id": f"doctrine_package:{package.get('package_name', 'package')}:{package.get('version', '')}",
                        "artifact_type": "doctrine_package",
                        "package": package,
                    }
                )
        return self.artifact_trust.status(tracked)

    def _advisories(self, sbom: dict[str, object]) -> dict[str, object]:
        if self.advisory_intake is None or self.vex_manager is None:
            return {"items": [], "counts": {}, "status": "disabled"}
        advisories = self.advisory_intake.advisories()
        components = sbom.get("components", []) if isinstance(sbom, dict) else []
        relevance = self.vex_manager.evaluate(advisories, components if isinstance(components, list) else [])
        return {
            "status": "ok",
            "sources": self.advisory_intake.summary(),
            "items": relevance.get("items", []),
            "counts": relevance.get("counts", {}),
        }

    def _package_summary(self) -> dict[str, object]:
        return {
            "policy_packages": self.policy_packages.list_packages(12) if self.policy_packages is not None else [],
            "doctrine_packages": self.doctrine_packages.list_packages(12) if self.doctrine_packages is not None else [],
            "policy_status": self.policy_packages.latest_status() if self.policy_packages is not None else {"verified": False},
            "doctrine_status": self.doctrine_packages.latest_status() if self.doctrine_packages is not None else {"verified": False},
            "policy_rollback_target": self.policy_packages.rollback_target() if self.policy_packages is not None else {"available": False},
            "doctrine_rollback_target": self.doctrine_packages.rollback_target() if self.doctrine_packages is not None else {"available": False},
        }

    def _release_gate(self, doctrine: dict, trust: dict, provenance: dict, packages: dict, release: dict | None = None) -> dict:
        if self.release_gate is None:
            return {"enabled": False, "latest": None}
        latest_release = (release or {}).get("latest", {}) if isinstance(release, dict) else {}
        if isinstance(latest_release, dict) and isinstance(latest_release.get("release_gate"), dict):
            status = self.release_gate.status({})
            status["latest"] = latest_release["release_gate"]
            status["source"] = "release_builder"
            return status
        latest_policy = next(iter(packages.get("policy_packages", [])), {})
        latest_policy_package = latest_policy.get("package", latest_policy) if isinstance(latest_policy, dict) else {}
        artifact_id = (
            f"policy_package:{latest_policy_package.get('package_name', 'package')}:{latest_policy_package.get('version', '')}"
            if isinstance(latest_policy_package, dict) and latest_policy_package
            else ""
        )
        provenance_present = bool(artifact_id and self.provenance_engine is not None and self.provenance_engine.get_artifact(artifact_id).get("found"))
        signature_valid = not any(item.get("fail_closed", False) for item in trust.get("artifacts", [])) and bool(latest_policy_package)
        candidate = {
            "tests_passed": True,
            "provenance_present": provenance_present,
            "signature_valid": signature_valid,
            "sbom_export_succeeded": True,
            "required_approvals_present": bool(latest_policy),
            "policy_compatibility_passed": True,
            "rollback_plan_available": True,
            "doctrine_state": doctrine.get("state", "observe_only"),
        }
        return self.release_gate.status(candidate)

    def _install_doctor_status(self, release: dict | None) -> dict[str, object]:
        latest = (release or {}).get("latest", {}) if isinstance(release, dict) else {}
        if isinstance(latest, dict) and isinstance(latest.get("install_doctor"), dict):
            return latest["install_doctor"]
        if self.release_builder is None:
            return {"status": "disabled", "checks": []}
        return self.release_builder.install_doctor.run(target_dir=Path(__file__).parent.parent)

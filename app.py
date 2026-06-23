"""
DOKTRIN-AI - Flask web application entry point.
Provides local Ubuntu control-plane APIs for telemetry, security and fleet readiness.
"""

from __future__ import annotations

import atexit
import os
import sys
import hashlib
import json
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).parent))

from doktrin_engine import DocktrinEngine, DocktrinState
from modules.action_planner import ActionPlanner
from modules.advisory_intake import AdvisoryIntake
from modules.ai_assistant import AIAssistant
from modules.aibom_manager import AIBOMManager
from modules.anomaly_detector import AnomalyDetector
from modules.artifact_trust import ArtifactTrust
from modules.behavioral_baseline import BehavioralBaseline
from modules.causality_engine import CausalityEngine
from modules.change_executor import ChangeExecutor, ChangeRequest, ValidationResult
from modules.commercial_catalog import CommercialCatalog
from modules.control_plane import UbuntuControlPlane
from modules.control_mapper import ControlMapper
from modules.doctrine_brain import DoctrineBrain
from modules.doctrine_memory import DoctrineMemory
from modules.doctrine_package_manager import DoctrinePackageManager
from modules.evidence_graph import EvidenceGraph
from modules.executor_socket import ExecutorSocketClient
from modules.fleet_manager import FleetManager
from modules.fleet_intelligence import FleetIntelligence
from modules.autonomy_manager import AutonomyManager
from modules.capacity_planner import CapacityPlanner
from modules.enrollment_manager import EnrollmentManager
from modules.executive_report import ExecutiveReport
from modules.subscription_manager import SubscriptionManager
from modules.governance_manager import GovernanceManager
from modules.gpu_guard import GPUGuard
from modules.hardening_orchestrator import HardeningOrchestrator
from modules.health_score import HealthScoreEngine
from modules.license_manager import LicenseManager, PRO_FEATURES, PRO_DONATE_URL, PRO_PRICE
from modules.health_validator import HealthValidator
from modules.incident_orchestrator import IncidentOrchestrator
from modules.install_doctor import InstallDoctor
from modules.landscape_bridge import LandscapeBridge
from modules.oscal_exporter import OSCALExporter
from modules.otel_bridge import OTelBridge
from modules.operator_auth import OperatorAuth
from modules.policy_engine import PolicyEngine
from modules.policy_package_manager import PolicyPackageManager
from modules.predictive_risk import PredictiveRiskEngine
from modules.privileged_executor import PrivilegedExecutor
from modules.provenance_engine import ProvenanceEngine
from modules.release_builder import ReleaseBuilder
from modules.release_gate import ReleaseGate
from modules.release_provenance import ReleaseProvenance
from modules.rollback_manager import RollbackManager
from modules.runtime_adapter import RuntimeSecurityAdapter
from modules.sbom_manager import SBOMManager
from modules.security_guard import SecurityGuard
from modules.system_observer import SystemObserver
from modules.telemetry_hub import TelemetryHub
from modules.threat_sentinel import ThreatSentinel
from modules.vex_manager import VEXManager

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("DOKTRIN_SECRET_KEY", os.urandom(24))

engine = DocktrinEngine()
observer = SystemObserver()
detector = AnomalyDetector()
guard = SecurityGuard()
planner = ActionPlanner()
fleet = FleetManager()
governance = GovernanceManager()
rollback = RollbackManager()
assistant = AIAssistant(api_key=os.environ.get("GEMINI_API_KEY"))
operator_auth = OperatorAuth.from_env()
change_executor = ChangeExecutor(engine=engine, rollback_manager=rollback)
policy_engine = PolicyEngine()
health_validator = HealthValidator(observer=observer)
incident_orchestrator = IncidentOrchestrator()
otel_bridge = OTelBridge()
telemetry_hub = TelemetryHub(host_id=observer.snapshot().hostname or "ubuntu", otel_bridge=otel_bridge)
evidence_graph = EvidenceGraph()
causality_engine = CausalityEngine(graph=evidence_graph)
runtime_adapter = RuntimeSecurityAdapter()
gpu_guard = GPUGuard()
predictive_risk_engine = PredictiveRiskEngine(telemetry_hub=telemetry_hub, rollback_manager=rollback)
fleet_intelligence = FleetIntelligence()
landscape_bridge = LandscapeBridge()
doctrine_brain = DoctrineBrain()
doctrine_memory = DoctrineMemory()
threat_sentinel = ThreatSentinel()
behavioral_baseline = BehavioralBaseline(
    host_id=telemetry_hub.host_id,
    config=threat_sentinel.config.get("learning") if isinstance(threat_sentinel.config.get("learning"), dict) else None,
)
atexit.register(behavioral_baseline.flush)
artifact_trust = ArtifactTrust()
provenance_engine = ProvenanceEngine()
sbom_manager = SBOMManager()
aibom_manager = AIBOMManager()
advisory_intake = AdvisoryIntake()
vex_manager = VEXManager()
control_mapper = ControlMapper()
oscal_exporter = OSCALExporter(mapper=control_mapper)
release_gate = ReleaseGate()
install_doctor = InstallDoctor()
release_provenance = ReleaseProvenance(provenance_engine=provenance_engine)
policy_package_manager = PolicyPackageManager(
    trust=artifact_trust,
    provenance=provenance_engine,
    release_gate=release_gate,
)
doctrine_package_manager = DoctrinePackageManager(
    trust=artifact_trust,
    provenance=provenance_engine,
    release_gate=release_gate,
)
release_builder = ReleaseBuilder(
    artifact_trust=artifact_trust,
    release_gate=release_gate,
    sbom_manager=sbom_manager,
    aibom_manager=aibom_manager,
    policy_packages=policy_package_manager,
    doctrine_packages=doctrine_package_manager,
    policy_engine=policy_engine,
    install_doctor=install_doctor,
    release_provenance=release_provenance,
)
executor_socket_client = ExecutorSocketClient()
privileged_executor = PrivilegedExecutor(
    engine=engine,
    change_executor=change_executor,
    rollback_manager=rollback,
    policy_engine=policy_engine,
    health_validator=health_validator,
    telemetry_hub=telemetry_hub,
    causality_engine=causality_engine,
)
commercial_catalog = CommercialCatalog()
health_engine = HealthScoreEngine()
hardening_orchestrator = HardeningOrchestrator(executor=privileged_executor)
autonomy_manager = AutonomyManager()
executive_report = ExecutiveReport()
subscription_manager = SubscriptionManager()
enrollment_manager = EnrollmentManager(subscription_manager)
capacity_planner = CapacityPlanner()
license_manager = LicenseManager()
SERVER_MODE = os.environ.get("DOKTRIN_SERVER_MODE", "0") == "1"
control_plane = UbuntuControlPlane(
    engine=engine,
    observer=observer,
    detector=detector,
    guard=guard,
    planner=planner,
    fleet=fleet,
    governance=governance,
    policy_engine=policy_engine,
    incident_orchestrator=incident_orchestrator,
    executor=privileged_executor,
    telemetry_hub=telemetry_hub,
    runtime_adapter=runtime_adapter,
    causality_engine=causality_engine,
    gpu_guard=gpu_guard,
    predictive_risk_engine=predictive_risk_engine,
    fleet_intelligence=fleet_intelligence,
    landscape_bridge=landscape_bridge,
    doctrine_brain=doctrine_brain,
    doctrine_memory=doctrine_memory,
    artifact_trust=artifact_trust,
    provenance_engine=provenance_engine,
    sbom_manager=sbom_manager,
    aibom_manager=aibom_manager,
    advisory_intake=advisory_intake,
    vex_manager=vex_manager,
    oscal_exporter=oscal_exporter,
    release_builder=release_builder,
    release_gate=release_gate,
    policy_packages=policy_package_manager,
    doctrine_packages=doctrine_package_manager,
    threat_sentinel=threat_sentinel,
    behavioral_baseline=behavioral_baseline,
    health_engine=health_engine,
)

rollback.record(
    action_type="observe",
    description="DOKTRIN-AI gestartet. Control plane initialisiert auf Doktrin 8.0 im observe_only-Modus.",
    approved_by="system",
    risk_level="LOW",
    doctrine_state="observe_only",
    metadata={"doctrine_version": "8.0"},
)
telemetry_hub.emit(
    doctrine_state="observe_only",
    severity="INFO",
    subsystem="app.lifecycle",
    message="DOKTRIN-AI gestartet.",
    correlation_id="startup",
    payload={"doctrine_version": "8.0"},
    dedupe_key="startup",
    ttl_seconds=60,
)


def current_status() -> dict:
    return control_plane.snapshot().to_dict()


def current_host_role() -> str:
    return str(policy_engine.snapshot().get("default_host_role", "ubuntu_control_plane"))


def current_release_status() -> dict[str, object]:
    status = release_builder.status()
    return status if isinstance(status, dict) else {"latest": None, "release_count": 0}


def latest_release_bundle_dir() -> Path | None:
    latest = current_release_status().get("latest", {})
    bundle_dir = latest.get("bundle_dir") if isinstance(latest, dict) else ""
    if not bundle_dir:
        return None
    path = Path(str(bundle_dir)).resolve()
    try:
        path.relative_to(release_builder.export_dir.resolve())
    except ValueError:
        return None
    return path


def resolve_release_bundle_dir(raw_value: object | None) -> Path | None:
    if raw_value in {None, ""}:
        return latest_release_bundle_dir()
    candidate = Path(str(raw_value)).expanduser().resolve()
    try:
        candidate.relative_to(release_builder.export_dir.resolve())
    except ValueError:
        return None
    return candidate if candidate.exists() and candidate.is_dir() else None


def release_candidate_from_status(status: dict) -> dict[str, object]:
    latest_policy = next(iter(status.get("packages", {}).get("policy_packages", [])), {})
    latest_package = latest_policy.get("package", latest_policy) if isinstance(latest_policy, dict) else {}
    artifact_id = (
        f"policy_package:{latest_package.get('package_name', 'package')}:{latest_package.get('version', '')}"
        if isinstance(latest_package, dict) and latest_package
        else ""
    )
    provenance_present = bool(artifact_id and provenance_engine.get_artifact(artifact_id).get("found"))
    trust_failures = [item for item in status.get("trust", {}).get("artifacts", []) if item.get("fail_closed", False)]
    return {
        "tests_passed": True,
        "provenance_present": provenance_present,
        "signature_valid": bool(latest_package) and not trust_failures,
        "sbom_export_succeeded": bool(status.get("sbom", {}).get("path", "")),
        "required_approvals_present": bool(latest_policy),
        "policy_compatibility_passed": True,
        "rollback_plan_available": True,
        "doctrine_state": status.get("doctrine", {}).get("state", "observe_only"),
    }


def require_local_request():
    remote_addr = request.remote_addr or request.environ.get("REMOTE_ADDR") or "127.0.0.1"
    if remote_addr not in {"127.0.0.1", "::1", "localhost"}:
        return jsonify({"error": "Diese Route ist nur lokal verfuegbar."}), 403
    return None


def authorize_operator(scope: str):
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    auth = operator_auth.authorize_request(request, scope=scope)
    if not auth.allowed:
        return jsonify({"error": auth.message}), auth.status_code
    return auth


def require_server_mode():
    if not SERVER_MODE:
        return jsonify({"error": "Server-Modus ist deaktiviert (DOKTRIN_SERVER_MODE=1 erforderlich). Fail-closed."}), 503
    return None


def require_pro(feature: str):
    """Gate a PRO-only feature. Returns 402 with upgrade info if no valid PRO license."""
    if license_manager.has_feature(feature):
        return None
    return jsonify({
        "error": "pro_required",
        "feature": feature,
        "feature_label": PRO_FEATURES.get(feature, feature),
        "message": "Dies ist eine DOKTRIN-AI PRO-Funktion. Mit einer Spende (pay what you want) "
                   "schaltest du PRO frei – du erhältst automatisch einen Lizenzschlüssel per E-Mail.",
        "edition": "free",
        "donate_url": PRO_DONATE_URL,
        "price": PRO_PRICE,
    }), 402


def dispatch_executor_request(op: str, *, action_id: str = "", payload: dict[str, object] | None = None) -> dict:
    payload = payload or {}
    socket_status = executor_socket_client.config.snapshot()
    if socket_status["enabled"] and socket_status["socket_exists"]:
        request_payload = {"op": op, "action_id": action_id, **payload}
        return executor_socket_client.request(request_payload)
    if socket_status["enabled"] and socket_status["required"] and not socket_status["allow_local_fallback"]:
        return {
            "success": False,
            "message": "Socket-Executor ist gefordert, aber nicht verfuegbar. Fail-closed.",
            "socket": socket_status,
        }
    if op == "simulate":
        return privileged_executor.simulate(action_id, parameters=dict(payload.get("parameters", {})))
    if op == "apply":
        return privileged_executor.apply(
            action_id,
            approved_by=str(payload.get("approved_by", "operator")),
            doctrine_state=str(payload.get("doctrine_state", "observe_only")),
            resonance=str(payload.get("resonance", "LOW")),
            host_role=str(payload.get("host_role", current_host_role())),
            parameters=dict(payload.get("parameters", {})),
            breakglass=bool(payload.get("breakglass", False)),
            self_healing=bool(payload.get("self_healing", False)),
        )
    if op == "rollback":
        return privileged_executor.rollback(action_id, approved_by=str(payload.get("approved_by", "operator")))
    if op == "health":
        return privileged_executor.executor_health()
    if op == "catalog":
        return {"success": True, "catalog": privileged_executor.catalog()}
    return {"success": False, "message": "Unbekannte Executor-Operation. Fail-closed."}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify(current_status())


@app.route("/api/state", methods=["GET"])
def api_state():
    return jsonify(engine.to_dict())


@app.route("/api/audit", methods=["GET"])
def api_audit():
    limit = request.args.get("limit", 30, type=int)
    return jsonify(
        {
            "entries": rollback.get_recent(limit),
            "stats": rollback.get_stats(),
            "engine_log": engine.get_audit_log(20),
        }
    )


@app.route("/api/fleet", methods=["GET"])
def api_fleet():
    status = current_status()
    return jsonify(
        {
            "fleet": status["fleet"],
            "management": status["management"],
        }
    )


@app.route("/api/offers", methods=["GET"])
def api_offers():
    return jsonify(commercial_catalog.summary())


@app.route("/api/doctrine", methods=["GET"])
def api_doctrine():
    status = current_status()
    return jsonify(
        {
            "doctrine": status["governance"]["doctrine"],
            "lifecycle": status["governance"]["lifecycle"],
            "ai_management_system": status["governance"]["ai_management_system"],
            "brain": status["doctrine_brain"],
        }
    )


@app.route("/api/doctrine/brain", methods=["GET"])
def api_doctrine_brain():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"doctrine_brain": status["doctrine_brain"]})


@app.route("/api/doctrine/memory", methods=["GET"])
def api_doctrine_memory():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"doctrine_memory": status["doctrine_memory"]})


@app.route("/api/governance", methods=["GET"])
def api_governance():
    status = current_status()
    return jsonify({"governance": status["governance"]})


@app.route("/api/policies", methods=["GET"])
def api_policies():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"policies": policy_engine.snapshot()})


@app.route("/api/policies/reload", methods=["POST"])
def api_policies_reload():
    auth = authorize_operator("policy_reload")
    if not hasattr(auth, "allowed"):
        return auth
    return jsonify({"policies": policy_engine.reload()})


@app.route("/api/actions", methods=["GET"])
def api_actions():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify(
        {
            "actions": status["actions"],
            "catalog": dispatch_executor_request("catalog").get("catalog", privileged_executor.catalog()),
            "recent_executions": privileged_executor.recent_executions(10),
            "executor": status["executor"],
        }
    )


@app.route("/api/actions/plan", methods=["POST"])
def api_actions_plan():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"actions": status["actions"], "incidents": status["incidents"]})


@app.route("/api/actions/simulate/<action_id>", methods=["POST"])
def api_actions_simulate(action_id: str):
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    data = request.json or {}
    parameters = data.get("parameters", {})
    return jsonify(dispatch_executor_request("simulate", action_id=action_id, payload={"parameters": parameters}))


@app.route("/api/actions/apply/<action_id>", methods=["POST"])
def api_actions_apply(action_id: str):
    auth = authorize_operator("apply")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    status = current_status()
    result = dispatch_executor_request(
        "apply",
        action_id=action_id,
        payload={
            "approved_by": auth.identity.operator_id if auth.identity else "operator",
            "doctrine_state": status["doctrine"]["state"],
            "resonance": status["doctrine"]["resonance"],
            "host_role": current_host_role(),
            "parameters": data.get("parameters", {}),
            "breakglass": bool(data.get("breakglass", False)),
        },
    )
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/actions/rollback/<action_id>", methods=["POST"])
def api_actions_rollback(action_id: str):
    auth = authorize_operator("rollback")
    if not hasattr(auth, "allowed"):
        return auth
    result = dispatch_executor_request(
        "rollback",
        action_id=action_id,
        payload={"approved_by": auth.identity.operator_id if auth.identity else "operator"},
    )
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/executor/health", methods=["GET"])
def api_executor_health():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(dispatch_executor_request("health"))


@app.route("/api/executor/socket", methods=["GET"])
def api_executor_socket():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"socket": executor_socket_client.config.snapshot()})


@app.route("/api/telemetry/summary", methods=["GET"])
def api_telemetry_summary():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"telemetry": telemetry_hub.summary()})


@app.route("/api/telemetry/stream", methods=["GET"])
def api_telemetry_stream():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    limit = request.args.get("limit", 50, type=int)
    return jsonify({"events": telemetry_hub.stream(limit)})


@app.route("/api/trust/status", methods=["GET"])
def api_trust_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"trust": current_status()["trust"]})


@app.route("/api/trust/artifacts", methods=["GET"])
def api_trust_artifacts():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"artifacts": status["trust"].get("artifacts", []), "registry": status["trust"].get("registry", {})})


@app.route("/api/trust/verify", methods=["POST"])
def api_trust_verify():
    auth = authorize_operator("trust_verify")
    if not hasattr(auth, "allowed"):
        return auth
    payload = request.json or {}
    artifact_id = str(payload.get("artifact_id", "artifact"))
    artifact_type = str(payload.get("artifact_type", "generic"))
    package = payload.get("package") if isinstance(payload.get("package"), dict) else None
    body = payload.get("payload") if isinstance(payload.get("payload"), dict) else None
    bundle = payload.get("bundle") if isinstance(payload.get("bundle"), dict) else None
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    result = artifact_trust.verify_artifact(
        artifact_id=artifact_id,
        artifact_type=artifact_type,
        path=payload.get("path"),
        payload=body,
        bundle=bundle,
        package=package,
        metadata=metadata,
        persist=True,
    )
    return jsonify({"trust": result}), (200 if result.get("verified") else 409)


@app.route("/api/runtime/events", methods=["GET"])
def api_runtime_events():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    limit = request.args.get("limit", 30, type=int)
    return jsonify({"runtime": runtime_adapter.summary(), "events": runtime_adapter.events(limit)})


@app.route("/api/sentinel", methods=["GET"])
def api_sentinel():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(current_status()["sentinel"])


@app.route("/api/baseline", methods=["GET"])
def api_baseline():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(behavioral_baseline.summary())


@app.route("/api/evidence/<entity_id>", methods=["GET"])
def api_evidence_entity(entity_id: str):
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(causality_engine.entity(entity_id))


@app.route("/api/evidence/why/<action_id>", methods=["GET"])
def api_evidence_why(action_id: str):
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(causality_engine.why_action(action_id))


@app.route("/api/provenance/<artifact_id>", methods=["GET"])
def api_provenance(artifact_id: str):
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(provenance_engine.what_produced(artifact_id))


@app.route("/api/gpu/status", methods=["GET"])
def api_gpu_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"gpu": gpu_guard.snapshot(observer.snapshot().to_dict())})


@app.route("/api/predictive-risk", methods=["GET"])
def api_predictive_risk():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"predictive_risk": status["predictive_risk"]})


@app.route("/api/sbom/export", methods=["GET"])
def api_sbom_export():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    profile = request.args.get("profile", "operations")
    export = sbom_manager.export(profile)
    provenance_engine.record_artifact(
        artifact_id=f"sbom:{profile}",
        artifact_type="sbom_export",
        artifact_digest=str(export.get("digest", "")),
        builder_identity="sbom-manager",
        doctrine_version="8.0",
        metadata={"path": export.get("path", ""), "profile": profile},
    )
    return jsonify({"sbom": export})


@app.route("/api/aibom/export", methods=["GET"])
def api_aibom_export():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    profile = request.args.get("profile", "operations")
    export = aibom_manager.export(profile)
    provenance_engine.record_artifact(
        artifact_id=f"aibom:{profile}",
        artifact_type="aibom_export",
        artifact_digest=str(export.get("digest", "")),
        builder_identity="aibom-manager",
        doctrine_version="8.0",
        metadata={"path": export.get("path", ""), "profile": profile},
    )
    return jsonify({"aibom": export})


@app.route("/api/advisories", methods=["GET"])
def api_advisories():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"advisories": advisory_intake.summary()})


@app.route("/api/advisories/relevance", methods=["GET"])
def api_advisories_relevance():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"advisories": current_status()["advisories"]})


@app.route("/api/compliance/oscal/export", methods=["GET"])
def api_oscal_export():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    pro_error = require_pro("executive_report")
    if pro_error is not None:
        return pro_error
    profile = request.args.get("profile", "baseline")
    export = oscal_exporter.export(current_status(), profile_name=profile)
    digest = hashlib.sha256(json.dumps(export, sort_keys=True).encode("utf-8")).hexdigest()
    provenance_engine.record_artifact(
        artifact_id=f"oscal:{profile}",
        artifact_type="oscal_export",
        artifact_digest=digest,
        builder_identity="oscal-exporter",
        doctrine_version="8.0",
        metadata={"path": export.get("path", ""), "profile": profile},
    )
    return jsonify({"oscal": export})


@app.route("/api/release/status", methods=["GET"])
def api_release_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify(
        {
            "release": status["release"],
            "release_gate": status["release_gate"],
            "packages": status["packages"],
            "install_doctor": status["install_doctor"],
            "reproducibility": status["reproducibility"],
        }
    )


@app.route("/api/release/manifest", methods=["GET"])
def api_release_manifest():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"manifest": release_builder.manifest()})


@app.route("/api/release/hygiene", methods=["GET"])
def api_release_hygiene():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    latest = current_release_status().get("latest", {})
    hygiene = latest.get("hygiene") if isinstance(latest, dict) else None
    secret_report = latest.get("secret_report") if isinstance(latest, dict) else None
    return jsonify({"hygiene": hygiene or release_builder.hygiene(), "secret_report": secret_report or {}})


@app.route("/api/release/provenance", methods=["GET"])
def api_release_provenance():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    latest = current_release_status().get("latest", {})
    provenance = latest.get("provenance") if isinstance(latest, dict) else None
    return jsonify({"provenance": provenance or release_builder.provenance()})


@app.route("/api/release/attestation", methods=["GET"])
def api_release_attestation():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    latest = current_release_status().get("latest", {})
    attestation = latest.get("attestation") if isinstance(latest, dict) else None
    return jsonify({"attestation": attestation or release_builder.attestation()})


@app.route("/api/release/build", methods=["POST"])
def api_release_build():
    auth = authorize_operator("release_build")
    if not hasattr(auth, "allowed"):
        return auth
    payload = request.json or {}
    profile_summary = release_builder.profiles.summary()
    profile = str(payload.get("profile", profile_summary.get("default_profile", "dev")))
    available_profiles = set(profile_summary.get("profiles", []))
    if profile not in available_profiles:
        return jsonify({"error": f"Unbekanntes Release-Profil: {profile}"}), 400
    status = current_status()
    if status["doctrine"]["state"] == "emergency_freeze":
        return jsonify({"error": "Emergency freeze blockiert Release-Builds."}), 409
    execution = change_executor.execute(
        ChangeRequest(
            change_id=f"release-build-{profile}",
            action_type="apply",
            category="release",
            description=f"Release-Bundle bauen: Profil {profile}",
            risk_level="LOW",
            requires_approval=True,
            doctrine_state=status["doctrine"]["state"],
            mutate=lambda: release_builder.build(profile),
            validate=lambda result: ValidationResult(
                ok=bool(result.get("release_id")),
                message="Release-Bundle erzeugt." if result.get("release_id") else "Release-Build fehlgeschlagen.",
                details={"profile": profile, "gate_status": result.get("release_gate", {}).get("reason", "")},
            ),
            before_state_capture=lambda: {"release": current_release_status()},
            metadata={"profile": profile},
            bypass_apply_guard=True,
        ),
        approved_by=auth.identity.operator_id if auth.identity else "operator",
    )
    telemetry_hub.emit(
        doctrine_state=status["doctrine"]["state"],
        severity="INFO" if execution.get("success") else "HIGH",
        subsystem="release.build",
        action_id=f"release_build:{profile}",
        message=str(execution.get("message") or execution.get("validation", {}).get("message", "Release-Build verarbeitet.")),
        rollback_available=False,
        payload=execution,
    )
    return jsonify(execution), (200 if execution.get("success") else 409)


@app.route("/api/release/verify", methods=["POST"])
def api_release_verify():
    auth = authorize_operator("release_verify")
    if not hasattr(auth, "allowed"):
        return auth
    payload = request.json or {}
    bundle_dir = resolve_release_bundle_dir(payload.get("bundle_dir"))
    if bundle_dir is None:
        return jsonify({"error": "Kein gueltiges lokales Release-Bundle gefunden."}), 404
    result = release_builder.verify(bundle_dir)
    rollback.record(
        action_type="observe",
        description=f"Release verifiziert: {bundle_dir.name}",
        approved_by=auth.identity.operator_id if auth.identity else "operator",
        risk_level="LOW",
        doctrine_state=engine.state.value,
    )
    telemetry_hub.emit(
        doctrine_state=engine.state.value,
        severity="INFO" if result.get("success") else "HIGH",
        subsystem="release.verify",
        action_id=f"release_verify:{bundle_dir.name}",
        message=result.get("reason", "Release-Verifikation verarbeitet."),
        rollback_available=False,
        payload=result,
    )
    return jsonify({"verification": result}), (200 if result.get("success") else 409)


@app.route("/api/install/doctor", methods=["GET"])
def api_install_doctor():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    requested_bundle = request.args.get("bundle_dir")
    bundle_dir = resolve_release_bundle_dir(requested_bundle)
    if requested_bundle and bundle_dir is None:
        return jsonify({"error": "Kein gueltiges lokales Release-Bundle gefunden."}), 404
    target_dir = Path.cwd()
    return jsonify({"install_doctor": install_doctor.run(bundle_dir=bundle_dir, target_dir=target_dir)})


@app.route("/api/packages/policy/status", methods=["GET"])
def api_policy_package_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"policy_package": status["packages"].get("policy_status", {})})


@app.route("/api/packages/doctrine/status", methods=["GET"])
def api_doctrine_package_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"doctrine_package": status["packages"].get("doctrine_status", {})})


@app.route("/api/reproducibility/status", methods=["GET"])
def api_reproducibility_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"reproducibility": status["reproducibility"]})


@app.route("/api/release-gate/status", methods=["GET"])
def api_release_gate_status():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"release_gate": current_status()["release_gate"]})


@app.route("/api/fleet/intelligence", methods=["GET"])
def api_fleet_intelligence():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify(
        {
            "fleet_intelligence": status["fleet_intelligence"],
            "landscape": status["landscape"],
        }
    )


@app.route("/api/fleet/package/export", methods=["GET"])
def api_fleet_package_export():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    package = fleet_intelligence.federation.export_package(
        "doktrin-fleet-package",
        {
            "fleet_intelligence": status["fleet_intelligence"],
            "policy": status["policy"],
            "doctrine": status["doctrine"],
        },
        version=str(status["fleet_intelligence"].get("policy_version", "unknown")),
    )
    return jsonify({"package": package})


@app.route("/api/fleet/package/verify", methods=["POST"])
def api_fleet_package_verify():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    payload = request.json or {}
    package = payload.get("package", {})
    if not isinstance(package, dict):
        return jsonify({"error": "Ungueltiges Paketformat."}), 400
    return jsonify({"verification": fleet_intelligence.federation.verify_package(package)})


@app.route("/api/policy-package/import", methods=["POST"])
def api_policy_package_import():
    auth = authorize_operator("policy_import")
    if not hasattr(auth, "allowed"):
        return auth
    payload = request.json or {}
    package = payload.get("package", {})
    if not isinstance(package, dict):
        return jsonify({"error": "Ungueltiges Paketformat."}), 400
    status = current_status()
    execution = change_executor.execute(
        ChangeRequest(
            change_id=f"policy-package-import-{package.get('package_name', 'package')}-{package.get('version', 'latest')}",
            action_type="apply",
            category="policy",
            description=f"Policy-Paket importieren: {package.get('package_name', 'package')} {package.get('version', 'latest')}",
            risk_level="LOW",
            requires_approval=True,
            doctrine_state=status["doctrine"]["state"],
            mutate=lambda: policy_package_manager.import_package(
                package,
                doctrine_state=status["doctrine"]["state"],
                doctrine_version=str(status["doctrine"].get("doctrine_version", "8.0")),
                tests_passed=True,
                approvals_present=True,
                rollback_plan_available=True,
            ),
            validate=lambda result: ValidationResult(
                ok=bool(result.get("accepted", False)),
                message="Policy-Paket importiert." if result.get("accepted", False) else "Policy-Paket wurde blockiert.",
                details=result,
            ),
            before_state_capture=lambda: {"packages": policy_package_manager.list_packages(20)},
            metadata={"package_name": package.get("package_name", ""), "version": package.get("version", "")},
        ),
        approved_by=auth.identity.operator_id if auth.identity else "operator",
    )
    if execution.get("success"):
        imported = execution.get("result", {})
        provenance_engine.record_artifact(
            artifact_id=f"policy_package:{package.get('package_name', 'package')}:{package.get('version', '')}",
            artifact_type="policy_package",
            artifact_digest=str(package.get("digest", "")),
            builder_identity="policy-package-import",
            doctrine_version=str(status["doctrine"].get("doctrine_version", "8.0")),
            signer_identity=str(package.get("signer_id", "")),
            metadata={"import_result": imported},
        )
    return jsonify(execution), (200 if execution.get("success") else 409)


@app.route("/api/policy-package/list", methods=["GET"])
def api_policy_package_list():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(
        {
            "policy_packages": policy_package_manager.list_packages(20),
            "doctrine_packages": doctrine_package_manager.list_packages(20),
        }
    )


@app.route("/api/otel/reload", methods=["POST"])
def api_otel_reload():
    auth = authorize_operator("telemetry_admin")
    if not hasattr(auth, "allowed"):
        return auth
    return jsonify({"otel": otel_bridge.reload()})


@app.route("/api/runtime/rescan", methods=["POST"])
def api_runtime_rescan():
    auth = authorize_operator("runtime_rescan")
    if not hasattr(auth, "allowed"):
        return auth
    result = runtime_adapter.rescan()
    telemetry_hub.emit(
        doctrine_state=engine.state.value,
        severity="INFO",
        subsystem="runtime.rescan",
        message="Runtime-Quellen neu gescannt.",
        correlation_id="runtime_rescan",
        payload=result,
    )
    return jsonify({"runtime": result})


@app.route("/api/incidents", methods=["GET"])
def api_incidents():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    status = current_status()
    return jsonify({"incidents": status["incidents"]})


@app.route("/api/containment/activate", methods=["POST"])
def api_containment_activate():
    auth = authorize_operator("emergency")
    if not hasattr(auth, "allowed"):
        return auth
    status = current_status()
    result = dispatch_executor_request(
        "apply",
        action_id="containment.activate",
        payload={
            "approved_by": auth.identity.operator_id if auth.identity else "operator",
            "doctrine_state": status["doctrine"]["state"],
            "resonance": status["doctrine"]["resonance"],
            "host_role": current_host_role(),
            "parameters": {},
            "breakglass": bool((request.json or {}).get("breakglass", False)),
        },
    )
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/self-healing/tick", methods=["POST"])
def api_self_healing_tick():
    auth = authorize_operator("apply")
    if not hasattr(auth, "allowed"):
        return auth
    status = current_status()
    results = privileged_executor.self_healing_tick(
        status["incidents"],
        doctrine_state=status["doctrine"]["state"],
        resonance=status["doctrine"]["resonance"],
        host_role=current_host_role(),
    )
    return jsonify({"results": results})


@app.route("/api/state/transition", methods=["POST"])
def api_state_transition():
    auth = authorize_operator("state_transition")
    if not hasattr(auth, "allowed"):
        return auth

    data = request.json or {}
    new_state_str = data.get("state", "")
    reason = str(data.get("reason", "Operator-Override")).strip()
    breakglass = bool(data.get("breakglass", False))

    try:
        new_state = DocktrinState(new_state_str)
    except ValueError:
        return jsonify({"error": f"Unbekannter Zustand: {new_state_str}"}), 400

    if len(reason) < 12:
        return jsonify({"error": "Begruendung zu kurz. Mindestens 12 Zeichen erforderlich."}), 400

    if engine.requires_breakglass(new_state) and not breakglass:
        return jsonify(
            {
                "error": (
                    "Der angeforderte Zustandswechsel senkt die Defensivitaet unter hoher Resonanz. "
                    "Explizites breakglass=true erforderlich."
                )
            }
        ), 409

    previous_state = engine.state.value
    risk_level = "HIGH" if breakglass else "LOW"
    execution = change_executor.execute(
        ChangeRequest(
            change_id=f"state-transition-{previous_state}-to-{new_state.value}",
            action_type="apply",
            category="state",
            description=f"Operator-Override: Zustandswechsel -> {new_state_str}. Grund: {reason}",
            risk_level=risk_level,
            requires_approval=True,
            doctrine_state=previous_state,
            mutate=lambda: engine.transition_state(new_state, reason),
            validate=lambda result: ValidationResult(
                ok=result.get("new_state") == new_state.value,
                message="Zustandswechsel validiert." if result.get("new_state") == new_state.value else "Zustandswechsel nicht bestaetigt.",
                details={"requested_state": new_state.value},
            ),
            bypass_apply_guard=True,
        ),
        approved_by=auth.identity.operator_id if auth.identity else "operator",
        breakglass=breakglass,
    )
    status_code = 200 if execution.get("success") else 409
    execution["approved_by"] = auth.identity.to_dict() if auth.identity else None
    execution["breakglass"] = breakglass
    causality_engine.record_state_transition(execution)
    telemetry_hub.emit(
        doctrine_state=engine.state.value,
        severity="INFO" if execution.get("success") else "HIGH",
        subsystem="app.state_transition",
        action_id=f"state_transition:{new_state.value}",
        message=str(execution.get("message") or execution.get("validation", {}).get("message", "Zustandswechsel verarbeitet.")),
        risk_score=0.2 if execution.get("success") else 0.5,
        rollback_available=bool(execution.get("snapshots")),
        payload=execution,
    )
    return jsonify(execution), status_code


@app.route("/api/chat", methods=["POST"])
def api_chat():
    pro_error = require_pro("assistant")
    if pro_error is not None:
        return pro_error
    data = request.json or {}
    user_message = data.get("message", "").strip()

    if not user_message:
        return jsonify({"error": "Leere Nachricht."}), 400

    status = current_status()
    system = status["system"]
    anomaly = status["anomaly"]
    security = status["security"]
    doctrine = status["doctrine"]
    governance_status = status["governance"]
    actions = status["actions"]
    fleet_status = status["fleet"]

    system_context = {
        "cpu_percent": system.get("cpu_percent"),
        "ram_percent": system.get("ram_percent"),
        "hostname": system.get("hostname"),
        "anomalies": anomaly.get("anomalies", []),
        "doctrine_state": doctrine.get("state"),
        "resonance": doctrine.get("resonance"),
        "security_posture": security.get("posture"),
        "hardening_score": security.get("hardening_score"),
        "pending_updates": security.get("controls", {}).get("pending_updates"),
        "unexpected_public_ports": security.get("controls", {}).get("unexpected_public_ports"),
        "security_findings": [finding["title"] for finding in security.get("findings", [])[:3]],
        "next_actions": [item["title"] for item in actions.get("items", [])[:3]],
        "fleet_devices": fleet_status.get("summary", {}).get("total_devices"),
        "fleet_stage": fleet_status.get("server_mode"),
        "risk_class": governance_status.get("risk_classification", {}).get("risk_id"),
        "artifact_score": governance_status.get("mandatory_artifacts", {}).get("completeness_score"),
    }

    engine.log_action("decide", f"Chat-Anfrage empfangen: {user_message[:80]}...")
    engine.next_cycle_step()

    response = assistant.ask(
        user_message=user_message,
        system_context=system_context,
        doctrine_state=doctrine.get("state", "observe_only"),
        resonance=doctrine.get("resonance", "LOW"),
    )

    rollback.record(
        action_type="observe",
        description=f"Chat: {user_message[:60]}",
        approved_by="user",
        risk_level="LOW",
        doctrine_state=doctrine.get("state", "observe_only"),
        resonance=doctrine.get("resonance", "LOW"),
    )

    engine.log_action(
        "document",
        f"Antwort generiert via {response.get('source', 'unknown')}.",
    )
    return jsonify(response)


# ───────────────────────── Fleet-HQ / Server-Modus ─────────────────────────
# Lokale Steuer- und Read-Routen (Operator-gegated bzw. local-only) sowie die
# netzfaehigen, token-authentifizierten Enrollment-/Heartbeat-Routen (nur aktiv,
# wenn DOKTRIN_SERVER_MODE=1 - sonst fail-closed).

@app.route("/api/fleet/hq", methods=["GET"])
def api_fleet_hq():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    return jsonify(
        {
            "server_mode": SERVER_MODE,
            "subscription": subscription_manager.summary(),
            "enrollment": enrollment_manager.summary(),
            "capacity": capacity_planner.reference_table(),
        }
    )


@app.route("/api/fleet/capacity", methods=["GET"])
def api_fleet_capacity():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    vcpu = request.args.get("vcpu", type=float)
    ram_gb = request.args.get("ram_gb", type=float)
    link_mbps = request.args.get("link_mbps", default=1000.0, type=float)
    if vcpu and ram_gb:
        return jsonify({"capacity": capacity_planner.compute(vcpu, ram_gb, link_mbps), "reference": capacity_planner.reference_table()})
    return jsonify({"reference": capacity_planner.reference_table()})


@app.route("/api/fleet/subscription", methods=["GET"])
def api_fleet_subscription():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(subscription_manager.summary())


@app.route("/api/fleet/subscription/trial", methods=["POST"])
def api_fleet_trial():
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("fleet_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    tenant_id = str(data.get("tenant_id", "")).strip()
    if not tenant_id:
        return jsonify({"error": "tenant_id erforderlich."}), 400
    return jsonify(subscription_manager.start_trial(tenant_id, str(data.get("plan", "standard"))))


@app.route("/api/fleet/subscription/activate", methods=["POST"])
def api_fleet_activate():
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("fleet_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    tenant_id = str(data.get("tenant_id", "")).strip()
    if not tenant_id:
        return jsonify({"error": "tenant_id erforderlich."}), 400
    return jsonify(subscription_manager.activate(tenant_id, str(data.get("plan", "standard"))))


@app.route("/api/fleet/coupling", methods=["POST"])
def api_fleet_coupling():
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("fleet_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    tenant_id = str(data.get("tenant_id", "")).strip()
    if not tenant_id:
        return jsonify({"error": "tenant_id erforderlich."}), 400
    server_url = str(data.get("server_url") or request.host_url).rstrip("/")
    result = enrollment_manager.coupling_program(tenant_id, server_url)
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/fleet/command", methods=["POST"])
def api_fleet_command():
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("fleet_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    result = enrollment_manager.enqueue_command(
        str(data.get("device_id", "")),
        str(data.get("action_id", "")),
        data.get("parameters") if isinstance(data.get("parameters"), dict) else {},
        issued_by=auth.identity.operator_id if auth.identity else "central",
    )
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/fleet/device/revoke", methods=["POST"])
def api_fleet_revoke():
    pro_error = require_pro("fleet_hq")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("fleet_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    result = enrollment_manager.revoke_device(str(data.get("device_id", "")))
    return jsonify(result), (200 if result.get("success") else 404)


# ── Free/PRO Lizenzierung (pay what you want) ──────────────────────────────────
@app.route("/api/license", methods=["GET"])
def api_license_get():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(license_manager.status())


@app.route("/api/license", methods=["POST"])
def api_license_activate():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    data = request.json or {}
    result = license_manager.activate(str(data.get("license_key", "")))
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/license", methods=["DELETE"])
def api_license_deactivate():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(license_manager.deactivate())


# ── Netzfaehige Server-Routen (DOKTRIN_SERVER_MODE=1, token-/HMAC-authentifiziert) ──
@app.route("/api/fleet/agent/install", methods=["GET"])
def api_fleet_agent_install():
    mode_error = require_server_mode()
    if mode_error is not None:
        return mode_error
    server_url = request.host_url.rstrip("/")
    # Generisches Skript: Token kommt zur Laufzeit aus der Env (Kopplungs-Oneliner).
    from modules.enrollment_manager import _AGENT_INSTALL_TEMPLATE
    script = _AGENT_INSTALL_TEMPLATE.format(server_url=server_url, token="")
    return Response(script, mimetype="text/x-shellscript")


@app.route("/api/fleet/enroll", methods=["POST"])
def api_fleet_enroll():
    mode_error = require_server_mode()
    if mode_error is not None:
        return mode_error
    data = request.json or {}
    result = enrollment_manager.enroll_device(str(data.get("token", "")), data.get("device_info") if isinstance(data.get("device_info"), dict) else {})
    return jsonify(result), (200 if result.get("success") else 403)


@app.route("/api/fleet/heartbeat", methods=["POST"])
def api_fleet_heartbeat():
    mode_error = require_server_mode()
    if mode_error is not None:
        return mode_error
    data = request.json or {}
    result = enrollment_manager.device_heartbeat(
        str(data.get("device_id", "")),
        data.get("payload") if isinstance(data.get("payload"), dict) else {},
        str(data.get("signature", "")),
    )
    return jsonify(result), (200 if result.get("success") else 403)


@app.route("/api/fleet/command/ack", methods=["POST"])
def api_fleet_command_ack():
    mode_error = require_server_mode()
    if mode_error is not None:
        return mode_error
    data = request.json or {}
    result = enrollment_manager.ack_command(
        str(data.get("device_id", "")),
        str(data.get("command_id", "")),
        data.get("result") if isinstance(data.get("result"), dict) else {},
        signature=data.get("signature"),
    )
    return jsonify(result), (200 if result.get("success") else 403)


@app.route("/api/health/score", methods=["GET"])
def api_health_score():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify({"health": current_status()["health"]})


@app.route("/api/harden/profiles", methods=["GET"])
def api_harden_profiles():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(hardening_orchestrator.profiles())


@app.route("/api/harden/one-click", methods=["POST"])
def api_harden_one_click():
    data = request.json or {}
    profile = str(data.get("profile", "b2c_default"))
    if not hardening_orchestrator.has_profile(profile):
        return jsonify({"error": f"Unbekanntes Haertungsprofil: {profile}"}), 400

    apply_requested = str(data.get("mode", "simulate")) == "apply" or bool(data.get("confirm", False))
    if not apply_requested:
        # Simulation ist beobachtend: lokal, ohne Operator-Scope - wie die uebrigen Simulate-Routen.
        local_error = require_local_request()
        if local_error is not None:
            return local_error
        return jsonify(hardening_orchestrator.simulate(profile))

    # PRO-Funktion: One-Click-Haertung anwenden.
    pro_error = require_pro("one_click_harden")
    if pro_error is not None:
        return pro_error
    # Anwenden laeuft durch den regulaeren, operator-gegateten Mutationspfad.
    auth = authorize_operator("apply")
    if not hasattr(auth, "allowed"):
        return auth
    status = current_status()
    if status["doctrine"]["state"] == "emergency_freeze":
        return jsonify({"error": "Emergency freeze blockiert Haertungslaeufe."}), 409
    result = hardening_orchestrator.apply(
        profile,
        approved_by=auth.identity.operator_id if auth.identity else "operator",
        doctrine_state=status["doctrine"]["state"],
        resonance=status["doctrine"]["resonance"],
        host_role=current_host_role(),
        breakglass=bool(data.get("breakglass", False)),
    )
    telemetry_hub.emit(
        doctrine_state=status["doctrine"]["state"],
        severity="INFO" if result.get("success") else "MEDIUM",
        subsystem="harden.one_click",
        action_id=f"harden:{profile}",
        message=str(result.get("message", "One-Click-Haertung verarbeitet.")),
        rollback_available=True,
        payload=result,
    )
    return jsonify(result), (200 if result.get("success") else 409)


@app.route("/api/autonomy", methods=["GET"])
def api_autonomy_get():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    return jsonify(autonomy_manager.status())


@app.route("/api/autonomy", methods=["POST"])
def api_autonomy_post():
    pro_error = require_pro("autonomy")
    if pro_error is not None:
        return pro_error
    auth = authorize_operator("autonomy_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    changes = data.get("switches") if isinstance(data.get("switches"), dict) else data
    result = autonomy_manager.update(changes, policy_engine=policy_engine, threat_sentinel=threat_sentinel)
    if result.get("success"):
        rollback.record(
            action_type="policy",
            description=f"Autonomie-Konfiguration geaendert: {result.get('changed', {})}",
            approved_by=auth.identity.operator_id if auth.identity else "operator",
            risk_level="MEDIUM",
            doctrine_state=engine.state.value,
        )
        telemetry_hub.emit(
            doctrine_state=engine.state.value,
            severity="MEDIUM",
            subsystem="autonomy.update",
            message=f"Autonomie-Stufe: {result.get('autonomy_label', '')}.",
            correlation_id="autonomy_update",
            payload=result,
        )
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/sentinel/config", methods=["GET"])
def api_sentinel_config_get():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    autonomy = autonomy_manager.status()
    return jsonify({"sentinel_config": threat_sentinel.config, "autonomy": autonomy})


@app.route("/api/sentinel/config", methods=["POST"])
def api_sentinel_config_post():
    auth = authorize_operator("autonomy_admin")
    if not hasattr(auth, "allowed"):
        return auth
    data = request.json or {}
    changes = data.get("switches") if isinstance(data.get("switches"), dict) else data
    result = autonomy_manager.update(changes, policy_engine=policy_engine, threat_sentinel=threat_sentinel)
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/compliance/report", methods=["GET"])
def api_compliance_report():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    pro_error = require_pro("executive_report")
    if pro_error is not None:
        return pro_error
    return jsonify({"report": executive_report.summary(current_status(), autonomy_manager.status())})


@app.route("/api/report/executive", methods=["GET"])
def api_report_executive():
    local_error = require_local_request()
    if local_error is not None:
        return local_error
    pro_error = require_pro("executive_report")
    if pro_error is not None:
        return pro_error
    html_doc = executive_report.render_html(current_status(), autonomy_manager.status())
    return Response(html_doc, mimetype="text/html")


@app.route("/api/health", methods=["GET"])
def api_health():
    status = current_status()
    return jsonify(
        {
            "status": "ok",
            "doctrine_state": status["doctrine"]["state"],
            "security_posture": status["security"]["posture"],
            "hardening_score": status["security"]["hardening_score"],
            "health_score": status["health"].get("score", 0),
            "health_grade": status["health"].get("grade", ""),
            "fleet_devices": status["fleet"]["summary"]["total_devices"],
            "subscription_ready": status["fleet"]["subscription_ready"],
            "operator_control_configured": operator_auth.is_configured(),
            "doctrine_version": status["doctrine"]["doctrine_version"],
            "risk_class": status["governance"]["risk_classification"]["risk_id"],
            "artifact_completeness_score": status["governance"]["mandatory_artifacts"]["completeness_score"],
            "executor_status": status["executor"]["status"],
            "timed_rollbacks_pending": status["executor"].get("timed_rollbacks_pending", 0),
            "observation_windows_pending": status["executor"].get("observation_windows_pending", 0),
            "socket_executor_enabled": status["executor"].get("socket_executor", {}).get("enabled", False),
            "telemetry_events": status["telemetry"].get("total_events", 0),
            "runtime_event_count": status["runtime"].get("event_count", 0),
            "gpu_available": status["gpu"].get("available", False),
            "predictive_risk_score": status["predictive_risk"].get("risk_score", 0.0),
            "sentinel_threat_level": status["sentinel"].get("threat_level", "LOW"),
            "sentinel_threat_score": status["sentinel"].get("threat_score", 0.0),
            "sentinel_signals": status["sentinel"].get("signal_count", 0),
            "baseline_maturity": status["sentinel"].get("baseline", {}).get("maturity", 0.0),
            "release_status": (status["release"].get("latest") or {}).get("status", "unbuilt"),
            "release_profile": (status["release"].get("latest") or {}).get("profile", ""),
            "install_doctor_status": status["install_doctor"].get("status", "unknown"),
            "reproducibility_status": status["reproducibility"].get("status", "unknown"),
            "release_gate_status": status["release_gate"].get("latest", {}).get("reason", "unavailable") if isinstance(status["release_gate"].get("latest"), dict) else "unavailable",
        }
    )


if __name__ == "__main__":
    host = os.environ.get("DOKTRIN_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    print(f"\nDOKTRIN-AI gestartet -> http://{host}:{port}")
    print("Doktrin-Version : 8.0")
    print(f"Doktrin-Zustand : {engine.state.value}")
    print(f"Gemini aktiv    : {assistant.available} ({assistant.provider})")
    print("CTRL+C beendet den lokalen Control Plane.")
    app.run(host=host, port=port, debug=False, use_reloader=False)

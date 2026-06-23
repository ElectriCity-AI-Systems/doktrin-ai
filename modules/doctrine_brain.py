"""
DOCTRINE-BRAIN - Doctrine-first synthesis, arbitration and control intent generation.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from modules.doctrine_v8 import DOCTRINE_VERSION, PRIORITY_ORDER


CONFIG_PATH = Path(__file__).parent.parent / "config" / "doctrine_brain.yaml"

STATE_ORDER = {
    "observe_only": 0,
    "safe_mode": 1,
    "controlled_apply": 2,
    "canary_mode": 2,
    "agent_supervised_mode": 2,
    "centaur_mode": 3,
    "self_healing_active": 3,
    "containment_mode": 4,
    "rollback_mode": 5,
    "emergency_freeze": 6,
}


@dataclass
class DoctrineTension:
    tension_id: str
    priority_axis: str
    severity: str
    source: str
    blocked_domain: str
    summary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class DoctrineIntent:
    intent_id: str
    title: str
    source: str
    priority_axis: str
    target_domain: str
    recommended_state: str
    summary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class DoctrineVerdict:
    status: str
    doctrine_version: str
    cognitive_mode: str
    arbitration_mode: str
    recommended_state: str
    blocked_domains: list[str]
    sovereign_lane_open: bool
    tensions: list[DoctrineTension] = field(default_factory=list)
    intents: list[DoctrineIntent] = field(default_factory=list)
    explanation: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "doctrine_version": self.doctrine_version,
            "cognitive_mode": self.cognitive_mode,
            "arbitration_mode": self.arbitration_mode,
            "recommended_state": self.recommended_state,
            "blocked_domains": self.blocked_domains,
            "sovereign_lane_open": self.sovereign_lane_open,
            "tensions": [item.to_dict() for item in self.tensions],
            "intents": [item.to_dict() for item in self.intents],
            "explanation": self.explanation,
            "summary": self.summary,
            "priority_order": PRIORITY_ORDER,
        }


class DoctrineBrain:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.config()

    def config(self) -> dict[str, object]:
        return {
            "enabled": bool(self._config.get("enabled", True)),
            "config_path": str(self.config_path),
            "feature_flags": dict(self._config.get("feature_flags", {})) if isinstance(self._config.get("feature_flags"), dict) else {},
            "priority_bias": dict(self._config.get("priority_bias", {})) if isinstance(self._config.get("priority_bias"), dict) else {},
        }

    def evaluate(
        self,
        *,
        doctrine: dict[str, object],
        security: dict[str, object],
        runtime: dict[str, object],
        gpu: dict[str, object],
        predictive_risk: dict[str, object],
        trust: dict[str, object],
        release_gate: dict[str, object],
        advisories: dict[str, object],
        governance: dict[str, object] | None = None,
    ) -> dict[str, object]:
        governance = governance or {}
        tensions: list[DoctrineTension] = []
        intents: list[DoctrineIntent] = []
        blocked_domains: set[str] = set()

        current_state = str(doctrine.get("state", "observe_only"))
        resonance = str(doctrine.get("resonance", "LOW"))
        security_score = float(security.get("score", 0.0) or 0.0)
        predictive_score = float(predictive_risk.get("risk_score", 0.0) or 0.0)
        runtime_high = int(runtime.get("high_severity_events", 0) or 0)
        gpu_score = float(gpu.get("risk_score", 0.0) or 0.0)
        trust_status = str(trust.get("status", "unknown"))
        advisory_counts = advisories.get("counts", {}) if isinstance(advisories.get("counts"), dict) else {}
        affected_advisories = int(advisory_counts.get("affected", 0) or 0)
        release_latest = release_gate.get("latest", {}) if isinstance(release_gate.get("latest"), dict) else {}
        release_blocked = bool(release_latest) and not bool(release_latest.get("passed", False))

        recommended_state = current_state

        if current_state == "observe_only":
            blocked_domains.add("live_mutation")
            tensions.append(
                DoctrineTension(
                    tension_id="observe_only_guard",
                    priority_axis=PRIORITY_ORDER[5],
                    severity="LOW",
                    source="doctrine_state",
                    blocked_domain="live_mutation",
                    summary="observe_only blockiert jede Live-Mutation und laesst nur Beobachtung, Simulation und Dokumentation zu.",
                )
            )

        if current_state == "emergency_freeze":
            blocked_domains.update({"live_mutation", "release", "optimization", "self_healing"})
            recommended_state = "emergency_freeze"
            tensions.append(
                DoctrineTension(
                    tension_id="emergency_freeze_guard",
                    priority_axis=PRIORITY_ORDER[4],
                    severity="CRITICAL",
                    source="doctrine_state",
                    blocked_domain="release",
                    summary="emergency_freeze stoppt alle nicht essenziellen Aenderungen und Freigabepfade.",
                )
            )

        if trust_status == "blocked":
            blocked_domains.update({"release", "policy_import", "doctrine_import"})
            recommended_state = self._recommend_state(recommended_state, "safe_mode")
            tensions.append(
                DoctrineTension(
                    tension_id="trust_hold",
                    priority_axis=PRIORITY_ORDER[3],
                    severity="HIGH",
                    source="trust_fabric",
                    blocked_domain="release",
                    summary="Unverifizierte oder nicht vertrauenswuerdige Artefakte blockieren Release- und Paketpfade fail-closed.",
                )
            )
            intents.append(
                DoctrineIntent(
                    intent_id="rebuild_trust_chain",
                    title="Trust-Kette vor jeder Freigabe schliessen",
                    source="trust_fabric",
                    priority_axis=PRIORITY_ORDER[6],
                    target_domain="release",
                    recommended_state="safe_mode",
                    summary="Required artifacts muessen signiert, verifiziert und lokal plausibilisiert sein.",
                )
            )

        if release_blocked:
            blocked_domains.add("release")
            recommended_state = self._recommend_state(recommended_state, "safe_mode")
            tensions.append(
                DoctrineTension(
                    tension_id="release_gate_hold",
                    priority_axis=PRIORITY_ORDER[6],
                    severity="HIGH",
                    source="release_gate",
                    blocked_domain="release",
                    summary="Das Release Gate blockiert, weil Nachweise, Provenance oder Kompatibilitaet fehlen.",
                )
            )

        if affected_advisories > 0:
            blocked_domains.add("release")
            tensions.append(
                DoctrineTension(
                    tension_id="advisory_pressure",
                    priority_axis=PRIORITY_ORDER[1],
                    severity="MEDIUM",
                    source="advisory_vex",
                    blocked_domain="release",
                    summary=f"{affected_advisories} Advisory-Matches betreffen lokale Komponenten und erhoehen den Freigabedruck.",
                )
            )

        if security_score >= 0.75 or predictive_score >= 0.75 or runtime_high >= 2:
            blocked_domains.update({"optimization", "release"})
            recommended_state = self._recommend_state(recommended_state, "containment_mode")
            intents.append(
                DoctrineIntent(
                    intent_id="containment_first",
                    title="Containment vor Wachstum",
                    source="security_runtime_predictive",
                    priority_axis=PRIORITY_ORDER[4],
                    target_domain="live_mutation",
                    recommended_state="containment_mode",
                    summary="Hoher Sicherheits- oder Trenddruck verlangt containment-nahe Schutzpfade vor Optimierung.",
                )
            )
        elif security_score >= 0.45 or predictive_score >= 0.5 or resonance in {"HIGH", "CRITICAL"} or gpu_score >= 0.45:
            blocked_domains.add("optimization")
            recommended_state = self._recommend_state(recommended_state, "safe_mode")
            intents.append(
                DoctrineIntent(
                    intent_id="guarded_stabilization",
                    title="Stabilisierung vor Optimierung",
                    source="security_predictive_gpu",
                    priority_axis=PRIORITY_ORDER[3],
                    target_domain="optimization",
                    recommended_state="safe_mode",
                    summary="Schutz-, Verifikations- und Beobachtbarkeitspflichten gehen vor Performance-Tuning.",
                )
            )

        if governance.get("mandatory_artifacts", {}).get("completeness_score", 100) < 100:
            blocked_domains.add("sovereign_promotion")
            intents.append(
                DoctrineIntent(
                    intent_id="complete_governance_artifacts",
                    title="Governance-Artefakte vervollstaendigen",
                    source="governance",
                    priority_axis=PRIORITY_ORDER[8],
                    target_domain="sovereign_promotion",
                    recommended_state=recommended_state,
                    summary="Unvollstaendige Governance-Artefakte verhindern eine voll belastbare Vertrauenskette.",
                )
            )

        if "optimization" in blocked_domains:
            tensions.append(
                DoctrineTension(
                    tension_id="optimization_vs_protection",
                    priority_axis=PRIORITY_ORDER[1],
                    severity="MEDIUM" if recommended_state != "containment_mode" else "HIGH",
                    source="doctrine_brain",
                    blocked_domain="optimization",
                    summary="Optimierung wird zugunsten von Sicherheit, Integritaet und Verifizierbarkeit nachrangig behandelt.",
                )
            )

        tensions.sort(key=lambda item: (self._severity_rank(item.severity), item.tension_id), reverse=True)
        intents.sort(key=lambda item: item.intent_id)
        cognitive_mode = self._cognitive_mode(recommended_state, blocked_domains, trust_status, release_blocked)
        arbitration_mode = "sovereign_hold" if "release" in blocked_domains or "policy_import" in blocked_domains else "priority_guarded"
        sovereign_lane_open = not any(domain in blocked_domains for domain in {"release", "policy_import", "doctrine_import", "sovereign_promotion"})
        summary = (
            f"Doctrine Brain priorisiert {PRIORITY_ORDER[1]} vor Optimierung; "
            f"empfohlener Zustand: {recommended_state}; blockierte Domaenen: {', '.join(sorted(blocked_domains)) or 'keine'}."
        )
        explanation = " | ".join(item.summary for item in tensions[:3]) or "Keine dominanten Doktrinspannungen erkannt."

        return DoctrineVerdict(
            status="ok",
            doctrine_version=DOCTRINE_VERSION,
            cognitive_mode=cognitive_mode,
            arbitration_mode=arbitration_mode,
            recommended_state=recommended_state,
            blocked_domains=sorted(blocked_domains),
            sovereign_lane_open=sovereign_lane_open,
            tensions=tensions[:8],
            intents=intents[:8],
            explanation=explanation,
            summary=summary,
        ).to_dict()

    def arbitrate_actions(
        self,
        actions: dict[str, object],
        verdict: dict[str, object],
        *,
        doctrine_state: str,
    ) -> dict[str, object]:
        blocked_domains = {str(item) for item in verdict.get("blocked_domains", [])}
        items = actions.get("items", [])
        if not isinstance(items, list):
            return actions

        prioritized: list[dict[str, object]] = []
        blocked_count = 0
        favored_count = 0
        for raw_item in items:
            if not isinstance(raw_item, dict):
                continue
            item = dict(raw_item)
            domain = self._action_domain(item)
            doctrine_decision = "allow"
            doctrine_reason = "Aktion bleibt innerhalb der aktuellen Doktrinprioritaeten."
            priority_delta = 0

            if domain in blocked_domains:
                doctrine_decision = "blocked"
                doctrine_reason = f"Doktrin blockiert aktuell die Domaene '{domain}'."
                item["status"] = "doctrine_blocked"
                item["readiness"] = "blocked_by_doctrine"
                blocked_count += 1
                if domain == "optimization":
                    item["simulation_available"] = False
            elif domain in {"protection", "containment"} and verdict.get("recommended_state") in {"safe_mode", "containment_mode"}:
                doctrine_decision = "favored"
                doctrine_reason = "Schutz- oder Containment-Aktion wird doktrinseitig vorgezogen."
                priority_delta = 8 if domain == "containment" else 5
                favored_count += 1
            elif domain == "observe" and doctrine_state == "observe_only":
                doctrine_decision = "favored"
                doctrine_reason = "Beobachtende Massnahmen sind im observe_only-Modus primaer zulaessig."
                priority_delta = 3
                favored_count += 1

            item["priority"] = int(item.get("priority", 0) or 0) + priority_delta
            item["doctrine_brain_decision"] = doctrine_decision
            item["doctrine_brain_reason"] = doctrine_reason
            item["doctrine_domain"] = domain
            if doctrine_decision == "blocked":
                item["explain_why"] = f"{doctrine_reason} {item.get('explain_why', '')}".strip()
            prioritized.append(item)

        prioritized.sort(key=lambda item: (-int(item.get("priority", 0) or 0), str(item.get("title", ""))))
        updated = dict(actions)
        updated["items"] = prioritized[:8]
        updated["summary"] = (
            f"{actions.get('summary', '')} Doctrine Brain: {favored_count} bevorzugt, {blocked_count} blockiert."
        ).strip()
        updated["doctrine_brain"] = {
            "recommended_state": verdict.get("recommended_state", doctrine_state),
            "blocked_domains": sorted(blocked_domains),
            "favored_count": favored_count,
            "blocked_count": blocked_count,
            "arbitration_mode": verdict.get("arbitration_mode", "priority_guarded"),
        }
        return updated

    def _cognitive_mode(self, recommended_state: str, blocked_domains: set[str], trust_status: str, release_blocked: bool) -> str:
        if recommended_state == "containment_mode":
            return "containment_brain"
        if trust_status == "blocked" or release_blocked:
            return "sovereign_guard_brain"
        if "optimization" in blocked_domains:
            return "stabilization_brain"
        return "observe_brain"

    def _action_domain(self, item: dict[str, object]) -> str:
        category = str(item.get("category", "")).lower()
        executor_action = str(item.get("executor_action", "")).lower()
        action_id = str(item.get("action_id", "")).lower()
        if category in {"protect", "runtime"} or any(token in executor_action for token in {"firewall", "fail2ban", "patch", "ssh_guard"}):
            return "protection"
        if category == "incident" or "containment" in executor_action or "containment" in action_id:
            return "containment"
        if category == "optimize" or executor_action.startswith("resource."):
            return "optimization"
        if category in {"governance", "fleet"}:
            return "sovereign_promotion"
        if category == "observe":
            return "observe"
        return "live_mutation" if executor_action else "observe"

    def _recommend_state(self, current: str, target: str) -> str:
        if current in {"emergency_freeze", "rollback_mode"}:
            return current
        if target == "containment_mode":
            return current if current == "containment_mode" else "containment_mode"
        if target == "safe_mode":
            return current if current in {"containment_mode"} else "safe_mode"
        return current

    def _severity_rank(self, severity: str) -> int:
        return {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(str(severity).upper(), 0)

"""
DOKTRIN-ENGINE - System-Doktrin 8.0 state machine.
"""

from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass
from enum import Enum

from modules.doctrine_v8 import ACTION_CYCLE, PRIORITY_ORDER


class DocktrinState(str, Enum):
    OBSERVE_ONLY = "observe_only"
    SAFE_MODE = "safe_mode"
    CONTROLLED_APPLY = "controlled_apply"
    CANARY_MODE = "canary_mode"
    CONTAINMENT_MODE = "containment_mode"
    ROLLBACK_MODE = "rollback_mode"
    SELF_HEALING_ACTIVE = "self_healing_active"
    CENTAUR_MODE = "centaur_mode"
    AGENT_SUPERVISED_MODE = "agent_supervised_mode"
    EMERGENCY_FREEZE = "emergency_freeze"


STATE_DESCRIPTIONS = {
    DocktrinState.OBSERVE_ONLY: "Nur lesen, messen, vergleichen, simulieren und dokumentieren.",
    DocktrinState.SAFE_MODE: "Nur eng begrenzte, lokal validierbare Aktionen.",
    DocktrinState.CONTROLLED_APPLY: "Freigegebene Mutation mit Guardrails.",
    DocktrinState.CANARY_MODE: "Begrenzte Teilanwendung mit Echtzeitbeobachtung.",
    DocktrinState.CONTAINMENT_MODE: "Isolation, Scope-Reduktion und kein Wachstumspfad.",
    DocktrinState.ROLLBACK_MODE: "Rueckfuehrung auf letzte valide Baseline.",
    DocktrinState.SELF_HEALING_ACTIVE: "Nur vorbereitete Recovery-Pfade aktiv.",
    DocktrinState.CENTAUR_MODE: "Mensch und System entscheiden sequentiell koordiniert.",
    DocktrinState.AGENT_SUPERVISED_MODE: "Agentenwirkung unter Supervisor- und Policy-Kontrolle.",
    DocktrinState.EMERGENCY_FREEZE: "Sofortiger Stopp aller nicht essenziellen Aenderungen.",
}

STATE_COLORS = {
    DocktrinState.OBSERVE_ONLY: "#4fc3f7",
    DocktrinState.SAFE_MODE: "#81c784",
    DocktrinState.CONTROLLED_APPLY: "#aed581",
    DocktrinState.CANARY_MODE: "#26c6da",
    DocktrinState.CONTAINMENT_MODE: "#ffb74d",
    DocktrinState.ROLLBACK_MODE: "#ff8a65",
    DocktrinState.SELF_HEALING_ACTIVE: "#ce93d8",
    DocktrinState.CENTAUR_MODE: "#f06292",
    DocktrinState.AGENT_SUPERVISED_MODE: "#7e57c2",
    DocktrinState.EMERGENCY_FREEZE: "#ef5350",
}


class ResonanceLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class AuditEvent:
    timestamp: str
    state: str
    cycle_step: str
    message: str
    resonance: str
    approved: bool = True
    risk_level: str = "LOW"

    def to_dict(self) -> dict:
        return asdict(self)


class DocktrinEngine:
    MAX_AUDIT_EVENTS = 200

    def __init__(self):
        self.state: DocktrinState = DocktrinState.OBSERVE_ONLY
        self.resonance: ResonanceLevel = ResonanceLevel.LOW
        self.audit_log: list[AuditEvent] = []
        self.action_cycle_step: int = 0
        self.created_at: str = datetime.datetime.now().isoformat()
        self._log("ENGINE_INIT", "DOKTRIN-Engine v8.0 initialisiert. Startzustand: observe_only.")

    def transition_state(self, new_state: DocktrinState, reason: str) -> dict:
        old = self.state
        if old == new_state:
            return {"old_state": old.value, "new_state": new_state.value, "reason": reason, "unchanged": True}
        self.state = new_state
        self._log("STATE_TRANSITION", f"Zustandswechsel: {old.value} -> {new_state.value} | Grund: {reason}")
        return {"old_state": old.value, "new_state": new_state.value, "reason": reason}

    def update_resonance(self, score: float) -> ResonanceLevel:
        previous = self.resonance
        if score < 0.25:
            self.resonance = ResonanceLevel.LOW
        elif score < 0.50:
            self.resonance = ResonanceLevel.MEDIUM
        elif score < 0.75:
            self.resonance = ResonanceLevel.HIGH
        else:
            self.resonance = ResonanceLevel.CRITICAL

        if self.resonance == ResonanceLevel.CRITICAL and self.state not in {
            DocktrinState.EMERGENCY_FREEZE,
            DocktrinState.CONTAINMENT_MODE,
        }:
            self.transition_state(DocktrinState.CONTAINMENT_MODE, "Kritische Resonanz erkannt (Score >= 0.75).")
        elif self.resonance == ResonanceLevel.HIGH and self.state == DocktrinState.OBSERVE_ONLY:
            self.transition_state(DocktrinState.SAFE_MODE, "Hohe Resonanz - fail-closed Upgrade auf safe_mode.")

        if previous != self.resonance:
            self._log("RESONANCE_CHANGE", f"Resonanz: {previous.value} -> {self.resonance.value} (Score={score:.2f})")
        return self.resonance

    def state_rank(self, state: DocktrinState) -> int:
        ranks = {
            DocktrinState.OBSERVE_ONLY: 0,
            DocktrinState.SAFE_MODE: 1,
            DocktrinState.CONTROLLED_APPLY: 2,
            DocktrinState.CANARY_MODE: 2,
            DocktrinState.AGENT_SUPERVISED_MODE: 2,
            DocktrinState.CENTAUR_MODE: 3,
            DocktrinState.SELF_HEALING_ACTIVE: 3,
            DocktrinState.CONTAINMENT_MODE: 4,
            DocktrinState.ROLLBACK_MODE: 5,
            DocktrinState.EMERGENCY_FREEZE: 6,
        }
        return ranks.get(state, 0)

    def requires_breakglass(self, new_state: DocktrinState) -> bool:
        return (
            self.resonance in {ResonanceLevel.HIGH, ResonanceLevel.CRITICAL}
            and self.state_rank(new_state) < self.state_rank(DocktrinState.SAFE_MODE)
        )

    def can_apply_change(
        self,
        action_type: str | None = None,
        risk_level: str = "LOW",
        category: str | None = None,
        requires_approval: bool = False,
        self_healing: bool = False,
        breakglass: bool = False,
    ) -> tuple[bool, str]:
        risk = str(risk_level).upper()
        action_type = (action_type or "generic").lower()
        category = (category or action_type).lower()
        blocked_states = {
            DocktrinState.OBSERVE_ONLY: "System ist im observe_only-Modus. Keine Aenderungen erlaubt.",
            DocktrinState.EMERGENCY_FREEZE: "Emergency freeze aktiv. Alle nicht essenziellen Aenderungen gestoppt.",
        }
        if self.state in blocked_states:
            return False, blocked_states[self.state]

        if self.state == DocktrinState.ROLLBACK_MODE and category != "rollback":
            return False, "Rollback-Modus aktiv. Nur Rollback-Aktionen erlaubt."

        if self.state == DocktrinState.CONTAINMENT_MODE and category not in {"containment", "rollback"}:
            return False, "Containment aktiv. Nur containment-nahe oder Rollback-Aktionen erlaubt."

        if self.state == DocktrinState.SAFE_MODE:
            if risk != "LOW":
                return False, "safe_mode erlaubt nur Low-Risk-Mutationen."
            if category not in {"containment", "service", "rollback", "protect"}:
                return False, "safe_mode blockiert diese Aktionsklasse."

        if self.state == DocktrinState.SELF_HEALING_ACTIVE:
            if not self_healing:
                return False, "self_healing_active erlaubt nur explizit markierte Self-Healing-Aktionen."
            if risk not in {"LOW", "MEDIUM"} or requires_approval:
                return False, "self_healing_active blockiert riskante oder freigabepflichtige Aktionen."

        if self.state in {
            DocktrinState.CONTROLLED_APPLY,
            DocktrinState.CANARY_MODE,
            DocktrinState.CENTAUR_MODE,
            DocktrinState.AGENT_SUPERVISED_MODE,
        } and risk not in {"LOW", "MEDIUM"}:
            if not breakglass:
                return False, "Dieser Zustand erlaubt ohne Breakglass nur Low-/Medium-Risk-Aktionen."

        if self.resonance == ResonanceLevel.CRITICAL and category not in {"containment", "rollback"}:
            return False, "Bei kritischer Resonanz sind nur containment-nahe oder Rollback-Aktionen zulaessig."

        if self.resonance == ResonanceLevel.HIGH and risk == "MEDIUM" and self.state not in {
            DocktrinState.CONTROLLED_APPLY,
            DocktrinState.CANARY_MODE,
            DocktrinState.CENTAUR_MODE,
        }:
            return False, "Bei hoher Resonanz sind Medium-Risk-Aktionen nur in explizit kontrollierten Modi zulaessig."

        return True, "Aenderung innerhalb aktueller Grenzen zulaessig."

    def require_human_approval(self) -> bool:
        return self.state in {
            DocktrinState.CONTROLLED_APPLY,
            DocktrinState.CANARY_MODE,
            DocktrinState.SELF_HEALING_ACTIVE,
            DocktrinState.CENTAUR_MODE,
            DocktrinState.AGENT_SUPERVISED_MODE,
        } or self.resonance in {ResonanceLevel.HIGH, ResonanceLevel.CRITICAL}

    def next_cycle_step(self) -> str:
        step = ACTION_CYCLE[self.action_cycle_step % len(ACTION_CYCLE)]
        self.action_cycle_step += 1
        return step

    def full_cycle_status(self) -> list[dict]:
        current = self.action_cycle_step % len(ACTION_CYCLE)
        return [{"step": step, "active": index == current, "done": index < current} for index, step in enumerate(ACTION_CYCLE)]

    def _log(self, step: str, message: str, approved: bool = True, risk: str = "LOW"):
        event = AuditEvent(
            timestamp=datetime.datetime.now().isoformat(),
            state=self.state.value,
            cycle_step=step,
            message=message,
            resonance=self.resonance.value,
            approved=approved,
            risk_level=risk,
        )
        self.audit_log.append(event)
        if len(self.audit_log) > self.MAX_AUDIT_EVENTS:
            self.audit_log.pop(0)

    def log_action(self, step: str, message: str, approved: bool = True, risk: str = "LOW"):
        self._log(step, message, approved, risk)

    def get_audit_log(self, limit: int = 50) -> list[dict]:
        return [event.to_dict() for event in reversed(self.audit_log[-limit:])]

    def to_dict(self) -> dict:
        can_apply, apply_message = self.can_apply_change()
        requires_human_approval = self.require_human_approval()
        return {
            "state": self.state.value,
            "state_description": STATE_DESCRIPTIONS[self.state],
            "state_color": STATE_COLORS[self.state],
            "resonance": self.resonance.value,
            "action_cycle_step": ACTION_CYCLE[self.action_cycle_step % len(ACTION_CYCLE)],
            "can_apply": can_apply,
            "apply_guard": apply_message,
            "requires_human_approval": requires_human_approval,
            "autonomy_profile": "human_gated" if requires_human_approval or not can_apply else "guarded_autonomy",
            "priority_order": PRIORITY_ORDER,
            "uptime_since": self.created_at,
            "doctrine_version": "8.0",
            "active_guardrails": {
                "fail_closed": True,
                "self_healing_limited": True,
                "resonance": self.resonance.value,
            },
        }

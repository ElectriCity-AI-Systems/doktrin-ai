"""
POLICY-ENGINE - Fail-closed doctrine policy evaluation for active local actions.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "policies.json"


@dataclass(frozen=True)
class PolicyContext:
    action_id: str
    action_type: str
    category: str
    risk_level: str
    doctrine_state: str
    resonance: str
    requires_approval: bool
    approval_present: bool
    host_role: str
    breakglass: bool = False
    self_healing: bool = False
    now: dt.datetime | None = None


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    requires_approval: bool
    simulation_only: bool
    within_maintenance_window: bool
    matched_policy: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class PolicyEngine:
    """
    Central allowlist and doctrine gatekeeper.
    Unknown states or actions are denied by default.
    """

    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.snapshot()

    def snapshot(self) -> dict[str, object]:
        return {
            "config_path": str(self.config_path),
            "loaded": bool(self._config),
            "default_host_role": self._config.get("default_host_role", "ubuntu_control_plane"),
            "self_healing_enabled": bool(self._config.get("self_healing_enabled", False)),
            "states": self._config.get("states", {}),
            "actions": self._config.get("actions", {}),
            "maintenance_windows": self._config.get("maintenance_windows", []),
        }

    def default_host_role(self) -> str:
        return str(self._config.get("default_host_role", "ubuntu_control_plane"))

    def is_self_healing_enabled(self) -> bool:
        return bool(self._config.get("self_healing_enabled", False))

    def get_action_policy(self, action_id: str) -> dict[str, object]:
        actions = self._config.get("actions", {})
        if not isinstance(actions, dict):
            return {}
        value = actions.get(action_id, {})
        return value if isinstance(value, dict) else {}

    def get_health_checks(self, host_role: str) -> list[str]:
        health_checks = self._config.get("health_checks", {})
        if not isinstance(health_checks, dict):
            return []
        checks = health_checks.get(host_role) or health_checks.get(self.default_host_role()) or []
        return [str(item) for item in checks] if isinstance(checks, list) else []

    def maintenance_window_active(self, now: dt.datetime | None = None) -> bool:
        now = now or dt.datetime.now()
        windows = self._config.get("maintenance_windows", [])
        if not isinstance(windows, list) or not windows:
            return False

        weekday = now.strftime("%a").lower()[:3]
        current = now.time()
        for window in windows:
            if not isinstance(window, dict):
                continue
            days = [str(day).lower()[:3] for day in window.get("days", []) if isinstance(day, str)]
            if days and weekday not in days:
                continue
            start = self._parse_time(str(window.get("start", "00:00")))
            end = self._parse_time(str(window.get("end", "23:59")))
            if start is None or end is None:
                continue
            if start <= end:
                if start <= current <= end:
                    return True
            else:
                if current >= start or current <= end:
                    return True
        return False

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        states = self._config.get("states", {})
        actions = self._config.get("actions", {})
        if not isinstance(states, dict) or not isinstance(actions, dict):
            return PolicyDecision(
                allowed=False,
                reason="Policy-Datei fehlt oder ist ungueltig. Fail-closed.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
            )

        state_policy = states.get(context.doctrine_state)
        action_policy = actions.get(context.action_id)
        if not isinstance(state_policy, dict):
            return PolicyDecision(
                allowed=False,
                reason=f"Unbekannter Doctrine-State in Policy: {context.doctrine_state}.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
            )
        if not isinstance(action_policy, dict):
            return PolicyDecision(
                allowed=False,
                reason=f"Aktion {context.action_id} ist nicht allowlistet.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
            )

        allowed_actions = state_policy.get("allowed_actions", [])
        allowed_risks = {str(item).upper() for item in state_policy.get("allowed_risks", []) if isinstance(item, str)}
        if context.action_id not in allowed_actions:
            return PolicyDecision(
                allowed=False,
                reason=f"Aktion {context.action_id} ist im Zustand {context.doctrine_state} nicht erlaubt.",
                requires_approval=bool(action_policy.get("requires_approval", True)),
                simulation_only=True,
                within_maintenance_window=False,
                matched_policy=action_policy,
            )

        if str(context.risk_level).upper() not in allowed_risks:
            return PolicyDecision(
                allowed=False,
                reason=f"Risikostufe {context.risk_level} ist im Zustand {context.doctrine_state} blockiert.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
                matched_policy=action_policy,
            )

        if context.doctrine_state == "emergency_freeze" and context.action_id != "rollback.execute":
            return PolicyDecision(
                allowed=False,
                reason="Emergency freeze blockiert alle nicht essenziellen Mutationen.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
                matched_policy=action_policy,
            )

        category = str(action_policy.get("category", context.category))
        if state_policy.get("containment_only") and category not in {"containment", "rollback"}:
            return PolicyDecision(
                allowed=False,
                reason="Containment-Mode erlaubt nur containment-nahe oder Rollback-Aktionen.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
                matched_policy=action_policy,
            )

        within_window = self.maintenance_window_active(context.now)
        if action_policy.get("maintenance_window_required") and not within_window:
            return PolicyDecision(
                allowed=False,
                reason="Aktion ist nur im Wartungsfenster erlaubt.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=False,
                matched_policy=action_policy,
            )

        if context.self_healing:
            if not self.is_self_healing_enabled():
                return PolicyDecision(
                    allowed=False,
                    reason="Self-healing ist policy-seitig deaktiviert.",
                    requires_approval=True,
                    simulation_only=True,
                    within_maintenance_window=within_window,
                    matched_policy=action_policy,
                )
            if not bool(action_policy.get("allow_self_healing", False)):
                return PolicyDecision(
                    allowed=False,
                    reason="Aktion ist nicht fuer self-healing freigegeben.",
                    requires_approval=True,
                    simulation_only=True,
                    within_maintenance_window=within_window,
                    matched_policy=action_policy,
                )

        requires_approval = bool(action_policy.get("requires_approval", True) or context.requires_approval)
        if requires_approval and not context.approval_present:
            return PolicyDecision(
                allowed=False,
                reason="Explizite Operator-Freigabe erforderlich.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=within_window,
                matched_policy=action_policy,
            )

        if context.resonance in {"HIGH", "CRITICAL"} and str(context.risk_level).upper() == "MEDIUM":
            if context.doctrine_state not in {"controlled_apply", "canary_mode", "centaur_mode"}:
                return PolicyDecision(
                    allowed=False,
                    reason="Bei hoher Resonanz sind Medium-Risk-Aktionen nur in explizit kontrollierten Modi erlaubt.",
                    requires_approval=True,
                    simulation_only=True,
                    within_maintenance_window=within_window,
                    matched_policy=action_policy,
                )

        if context.resonance in {"HIGH", "CRITICAL"} and context.breakglass and context.doctrine_state == "observe_only":
            return PolicyDecision(
                allowed=False,
                reason="Breakglass hebt observe_only nicht auf. Zuerst Zustand anheben.",
                requires_approval=True,
                simulation_only=True,
                within_maintenance_window=within_window,
                matched_policy=action_policy,
            )

        return PolicyDecision(
            allowed=True,
            reason="Policy erlaubt die Aktion.",
            requires_approval=requires_approval,
            simulation_only=False,
            within_maintenance_window=within_window,
            matched_policy=action_policy,
        )

    def _parse_time(self, value: str) -> dt.time | None:
        try:
            hour, minute = value.split(":", 1)
            return dt.time(hour=int(hour), minute=int(minute))
        except (TypeError, ValueError):
            return None

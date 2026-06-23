"""
OBSERVATION-WINDOW - Post-change health observation with optional rollback on regression.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "observation_policy.json"
STATE_PATH = Path(__file__).parent.parent / "storage" / "observation_windows.json"


@dataclass
class ObservationWindow:
    execution_id: str
    action_id: str
    approved_by: str
    created_at: str
    due_at: str
    checks: list[str]
    baseline: dict[str, object]
    metadata: dict[str, object] = field(default_factory=dict)
    status: str = "pending"
    last_evaluated_at: str | None = None
    failure_reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ObservationWindowManager:
    def __init__(self, config_path: Path | None = None, state_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self.state_path = state_path or STATE_PATH
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self._config: dict[str, object] = {}
        self._windows: list[ObservationWindow] = []
        self.reload()
        self._load_state()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.summary()

    def summary(self) -> dict[str, object]:
        pending = [item.to_dict() for item in self._windows if item.status == "pending"]
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "config_path": str(self.config_path),
            "pending": pending,
            "pending_count": len(pending),
        }

    def window_policy(self, action_id: str) -> dict[str, object]:
        actions = self._config.get("actions", {})
        if not isinstance(actions, dict):
            actions = {}
        action_policy = actions.get(action_id, {})
        if not isinstance(action_policy, dict):
            action_policy = {}
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "window_seconds": int(action_policy.get("window_seconds", self._config.get("default_window_seconds", 0)) or 0),
            "checks": [str(item) for item in action_policy.get("checks", self._config.get("default_checks", [])) if str(item).strip()],
        }

    def schedule(
        self,
        *,
        execution_id: str,
        action_id: str,
        approved_by: str,
        baseline: dict[str, object],
        window_seconds: int,
        checks: list[str],
        metadata: dict[str, object] | None = None,
    ) -> dict[str, object]:
        now = dt.datetime.now()
        window = ObservationWindow(
            execution_id=execution_id,
            action_id=action_id,
            approved_by=approved_by,
            created_at=now.isoformat(),
            due_at=(now + dt.timedelta(seconds=max(int(window_seconds), 0))).isoformat(),
            checks=list(checks),
            baseline=baseline,
            metadata=metadata or {},
        )
        self._windows.append(window)
        self._persist()
        return window.to_dict()

    def cancel(self, execution_or_action_id: str) -> int:
        changed = 0
        for window in self._windows:
            if window.status != "pending":
                continue
            if execution_or_action_id in {window.execution_id, window.action_id}:
                window.status = "cancelled"
                changed += 1
        if changed:
            self._persist()
        return changed

    def evaluate_all(self, evaluator) -> list[dict[str, object]]:
        now = dt.datetime.now()
        results: list[dict[str, object]] = []
        dirty = False
        for window in self._windows:
            if window.status != "pending":
                continue
            current = evaluator(window)
            window.last_evaluated_at = now.isoformat()
            dirty = True
            if not bool(current.get("ok", False)):
                window.status = "regressed"
                window.failure_reason = str(current.get("message", "Observation-Regress erkannt."))
            elif now >= dt.datetime.fromisoformat(window.due_at):
                window.status = "passed"
            results.append(
                {
                    "execution_id": window.execution_id,
                    "action_id": window.action_id,
                    "status": window.status,
                    "message": window.failure_reason if window.status == "regressed" else str(current.get("message", "Observation fortgesetzt.")),
                    "health": current,
                }
            )
        if dirty:
            self._persist()
        return results

    def _load_state(self):
        if not self.state_path.exists():
            return
        try:
            payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        items = payload.get("windows", [])
        if not isinstance(items, list):
            return
        self._windows = []
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                self._windows.append(ObservationWindow(**item))
            except TypeError:
                continue

    def _persist(self):
        payload = {"windows": [item.to_dict() for item in self._windows]}
        self.state_path.write_text(json.dumps(payload, indent=2, ensure_ascii=True), encoding="utf-8")

"""
CHANGE-EXECUTOR - Central mutation path with doctrine guards, validation and rollback.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from doktrin_engine import DocktrinState


@dataclass
class ValidationResult:
    ok: bool
    message: str
    details: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ChangeRequest:
    change_id: str
    action_type: str
    description: str
    risk_level: str
    requires_approval: bool
    doctrine_state: str
    mutate: Callable[[], dict]
    category: str = "change"
    simulate: Callable[[], dict] | None = None
    before_state_capture: Callable[[], dict] | None = None
    validate: Callable[[dict], ValidationResult] | None = None
    validators: list[Callable[[dict], ValidationResult]] = field(default_factory=list)
    rollback: Callable[[dict, list[dict]], None] | None = None
    snapshot_targets: list[str] = field(default_factory=list)
    bypass_apply_guard: bool = False
    strict_snapshot: bool = False
    timed_rollback_seconds: int | None = None
    self_healing: bool = False
    metadata: dict[str, object] = field(default_factory=dict)


class ChangeExecutor:
    """
    Executes mutating operations through one guarded path.
    """

    def __init__(self, engine, rollback_manager):
        self.engine = engine
        self.rollback_manager = rollback_manager

    def simulate(self, change: ChangeRequest, approved_by: str = "system") -> dict:
        self.engine.log_action("simulate", f"Simulation fuer {change.change_id} gestartet.", risk=change.risk_level)
        if change.simulate is None:
            return {
                "success": False,
                "change_id": change.change_id,
                "message": "Fuer diese Aktion ist keine Simulation hinterlegt.",
            }
        try:
            result = change.simulate()
            return {
                "success": True,
                "change_id": change.change_id,
                "simulation": result,
                "approved_by": approved_by,
            }
        except Exception as exc:
            return {
                "success": False,
                "change_id": change.change_id,
                "message": f"Simulation fehlgeschlagen: {exc!r}",
            }

    def execute(self, change: ChangeRequest, approved_by: str, breakglass: bool = False) -> dict:
        stages: list[str] = ["observe", "analyze", "decide", "approve_if_required", "snapshot", "apply", "validate"]
        if change.requires_approval and not approved_by:
            return self._denied(change, "Freigabe fehlt.")

        if not change.bypass_apply_guard:
            can_apply, reason = self.engine.can_apply_change(
                action_type=change.action_type,
                risk_level=change.risk_level,
                category=change.category,
                requires_approval=change.requires_approval,
                self_healing=change.self_healing,
                breakglass=breakglass,
            )
            if not can_apply:
                return self._denied(change, reason)

        structured_snapshot_path = None
        structured_before_state: dict[str, object] = {}
        if change.before_state_capture is not None:
            try:
                structured_before_state = change.before_state_capture()
                structured_snapshot_path = self.rollback_manager.snapshot_structured_state(
                    change.change_id,
                    structured_before_state,
                )
            except Exception:
                structured_before_state = {}

        snapshots: list[dict] = []
        for target in change.snapshot_targets:
            snapshot_path = self.rollback_manager.snapshot_file(target)
            if snapshot_path:
                snapshots.append(
                    {
                        "target_path": str(Path(target)),
                        "snapshot_path": snapshot_path,
                    }
                )
                continue

            if change.strict_snapshot:
                self.engine.transition_state(
                    DocktrinState.ROLLBACK_MODE,
                    f"Snapshot fehlt fuer {target}. Mutation fail-closed abgebrochen.",
                )
                self.rollback_manager.record(
                    action_type="rollback",
                    description=f"Mutation {change.change_id} blockiert: Snapshot fuer {target} nicht verfuegbar.",
                    rollback_available=False,
                    approved_by=approved_by,
                    risk_level=change.risk_level,
                    doctrine_state=self.engine.state.value,
                    resonance=self.engine.resonance.value,
                    metadata={
                        "change_id": change.change_id,
                        "target_path": str(Path(target)),
                    },
                )
                return {
                    "success": False,
                    "change_id": change.change_id,
                    "message": f"Snapshot fuer {target} nicht verfuegbar.",
                    "snapshots": snapshots,
                }

        before_state = self.engine.state.value
        try:
            result = change.mutate()
        except Exception as exc:
            self._invoke_rollback(change, {}, snapshots, approved_by, f"Mutation warf Ausnahme: {exc!r}")
            return {
                "success": False,
                "change_id": change.change_id,
                "message": f"Mutation fehlgeschlagen: {exc!r}",
                "snapshots": snapshots,
                "structured_snapshot": structured_snapshot_path,
            }

        validations = []
        primary_validation = (
            change.validate(result)
            if change.validate is not None
            else ValidationResult(ok=True, message="Keine zusaetzliche Validation konfiguriert.")
        )
        validations.append(primary_validation)
        for validator in change.validators:
            validations.append(validator(result))

        validation = ValidationResult(
            ok=all(item.ok for item in validations),
            message="; ".join(item.message for item in validations if item.message),
            details={"results": [item.to_dict() for item in validations]},
        )

        if not validation.ok:
            self._invoke_rollback(change, result, snapshots, approved_by, validation.message)
            return {
                "success": False,
                "change_id": change.change_id,
                "message": validation.message,
                "validation": validation.to_dict(),
                "snapshots": snapshots,
                "structured_snapshot": structured_snapshot_path,
            }

        timed_rollback = None
        if change.timed_rollback_seconds is not None and (snapshots or change.rollback):
            timed_rollback = self.rollback_manager.schedule_timed_rollback(
                execution_id=change.change_id,
                action_id=change.change_id,
                delay_seconds=change.timed_rollback_seconds,
                description=f"Timed rollback fuer {change.change_id}",
                metadata={"approved_by": approved_by},
            )

        record = self.rollback_manager.record(
            action_type=change.action_type,
            description=change.description,
            before_state=before_state,
            after_state=self.engine.state.value,
            rollback_available=bool(snapshots or change.rollback),
            approved_by=approved_by,
            risk_level=change.risk_level,
            doctrine_state=change.doctrine_state,
            resonance=self.engine.resonance.value,
            metadata={
                "change_id": change.change_id,
                "validation": validation.to_dict(),
                "snapshots": snapshots,
                "structured_snapshot": structured_snapshot_path,
                "structured_before_state": structured_before_state,
                "timed_rollback": timed_rollback,
                "stages": stages,
                **change.metadata,
            },
        )
        return {
            "success": True,
            "change_id": change.change_id,
            "execution_id": record.action_id,
            "result": result,
            "validation": validation.to_dict(),
            "snapshots": snapshots,
            "structured_snapshot": structured_snapshot_path,
            "timed_rollback": timed_rollback,
            "stages": stages + ["learn_if_validated", "document"],
        }

    def _denied(self, change: ChangeRequest, reason: str) -> dict:
        self.engine.log_action("approve_if_required", f"Mutation {change.change_id} blockiert: {reason}", approved=False, risk=change.risk_level)
        return {
            "success": False,
            "change_id": change.change_id,
            "message": reason,
        }

    def _invoke_rollback(
        self,
        change: ChangeRequest,
        result: dict,
        snapshots: list[dict],
        approved_by: str,
        reason: str,
    ):
        self.engine.transition_state(DocktrinState.ROLLBACK_MODE, f"Validation/Muation fehlgeschlagen: {reason}")

        if change.rollback is not None:
            try:
                change.rollback(result, snapshots)
            except Exception:
                pass
        else:
            for snapshot in snapshots:
                self.rollback_manager.restore_snapshot(snapshot["snapshot_path"], snapshot["target_path"])

        self.rollback_manager.record(
            action_type="rollback",
            description=f"Rollback fuer {change.change_id}: {reason}",
            before_state=change.doctrine_state,
            after_state=self.engine.state.value,
            rollback_available=False,
            approved_by=approved_by,
            risk_level=change.risk_level,
            doctrine_state=self.engine.state.value,
            resonance=self.engine.resonance.value,
            metadata={
                "change_id": change.change_id,
                "snapshots": snapshots,
                "reason": reason,
            },
        )

"""
PRIVILEGED-EXECUTOR - Local-only action registry for guarded Ubuntu mutations.
"""

from __future__ import annotations

import datetime
import os
from dataclasses import asdict, dataclass, field
from typing import Callable

from doktrin_engine import DocktrinState
from modules.change_executor import ChangeExecutor, ChangeRequest, ValidationResult
from modules.causality_engine import CausalityEngine
from modules.executor_socket import ExecutorSocketConfig
from modules.fail2ban_manager import Fail2BanManager
from modules.firewall_manager import FirewallManager
from modules.health_validator import HealthValidator
from modules.observation_window import ObservationWindowManager
from modules.patch_manager import PatchManager
from modules.policy_engine import PolicyContext, PolicyDecision, PolicyEngine
from modules.resource_optimizer import ResourceOptimizer
from modules.rollback_manager import RollbackManager
from modules.service_guard import ServiceGuard
from modules.ssh_guard import SSHGuard
from modules.telemetry_hub import TelemetryHub


@dataclass
class RegisteredAction:
    action_id: str
    title: str
    action_type: str
    category: str
    risk_level: str
    requires_approval: bool
    simulate: Callable[[dict[str, object]], dict[str, object]]
    apply: Callable[[dict[str, object]], dict[str, object]]
    validate: Callable[[dict[str, object], dict[str, object]], ValidationResult]
    rollback: Callable[[dict[str, object], list[dict]], dict[str, object]] | None = None
    before_state_capture: Callable[[dict[str, object]], dict[str, object]] | None = None
    snapshot_targets: list[str] = field(default_factory=list)
    default_parameters: dict[str, object] = field(default_factory=dict)
    timed_rollback_seconds: int | None = None
    self_healing_allowed: bool = False

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload.pop("simulate", None)
        payload.pop("apply", None)
        payload.pop("validate", None)
        payload.pop("rollback", None)
        payload.pop("before_state_capture", None)
        return payload


@dataclass
class ExecutionRecord:
    execution_id: str
    action_id: str
    approved_by: str
    started_at: str
    success: bool
    result: dict[str, object]
    snapshots: list[dict[str, object]]
    structured_snapshot: str | None
    timed_rollback: dict[str, object] | None
    rollback_handler: Callable[[dict[str, object], list[dict]], dict[str, object]] | None

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload.pop("rollback_handler", None)
        return payload


class PrivilegedExecutor:
    """
    Local-only, action-allowlisted mutation orchestrator.
    No free command execution is exposed.
    """

    def __init__(
        self,
        engine,
        change_executor: ChangeExecutor,
        rollback_manager: RollbackManager,
        policy_engine: PolicyEngine,
        health_validator: HealthValidator | None = None,
        telemetry_hub: TelemetryHub | None = None,
        causality_engine: CausalityEngine | None = None,
    ):
        self.engine = engine
        self.change_executor = change_executor
        self.rollback_manager = rollback_manager
        self.policy_engine = policy_engine
        self.health_validator = health_validator or HealthValidator()
        self.telemetry_hub = telemetry_hub
        self.causality_engine = causality_engine
        self.observation_windows = ObservationWindowManager()
        self.socket_config = ExecutorSocketConfig()
        self.use_sudo = os.environ.get("DOKTRIN_USE_SUDO", "0") == "1"
        self.firewall = FirewallManager(health_validator=self.health_validator, use_sudo=self.use_sudo)
        self.fail2ban = Fail2BanManager(use_sudo=self.use_sudo)
        self.ssh_guard = SSHGuard(health_validator=self.health_validator, use_sudo=self.use_sudo)
        self.patch_manager = PatchManager(use_sudo=self.use_sudo)
        self.service_guard = ServiceGuard(health_validator=self.health_validator, use_sudo=self.use_sudo)
        self.resource_optimizer = ResourceOptimizer(use_sudo=self.use_sudo)
        self._actions: dict[str, RegisteredAction] = {}
        self._history: list[ExecutionRecord] = []
        self._register_builtin_actions()

    def catalog(self) -> list[dict[str, object]]:
        items = []
        for action in self._actions.values():
            item = action.to_dict()
            item["policy"] = self.policy_engine.get_action_policy(action.action_id)
            items.append(item)
        return sorted(items, key=lambda item: str(item["action_id"]))

    def executor_health(self) -> dict[str, object]:
        return {
            "status": "ok",
            "mode": "in_process_local_only",
            "use_sudo": self.use_sudo,
            "registered_actions": len(self._actions),
            "timed_rollbacks_pending": len(self.rollback_manager.list_timed_rollbacks()),
            "observation_windows_pending": self.observation_windows.summary().get("pending_count", 0),
            "socket_executor": self.socket_config.snapshot(),
            "recent_executions": [item.to_dict() for item in self._history[-5:]],
        }

    def recent_executions(self, limit: int = 10) -> list[dict[str, object]]:
        return [item.to_dict() for item in self._history[-limit:]][::-1]

    def simulate(self, action_id: str, parameters: dict[str, object] | None = None) -> dict[str, object]:
        action = self._actions.get(action_id)
        if action is None:
            return {"success": False, "action_id": action_id, "message": "Unbekannte Aktion. Fail-closed."}
        merged = {**action.default_parameters, **(parameters or {})}
        request = ChangeRequest(
            change_id=f"simulate-{action_id}",
            action_type=action.action_type,
            category=action.category,
            description=f"Simulation fuer {action_id}",
            risk_level=action.risk_level,
            requires_approval=False,
            doctrine_state=self.engine.state.value,
            mutate=lambda: {"noop": True},
            simulate=lambda: action.simulate(merged),
        )
        result = self.change_executor.simulate(request)
        result["parameters"] = merged
        self._emit_telemetry(
            doctrine_state=self.engine.state.value,
            severity="INFO" if result.get("success") else "MEDIUM",
            subsystem="executor.simulation",
            action_id=action_id,
            message=str(result.get("message") or result.get("simulation", {}).get("summary") or "Simulation ausgefuehrt."),
            risk_score=0.0,
            rollback_available=False,
            payload=result,
        )
        if self.causality_engine is not None:
            self.causality_engine.record_simulation(action_id, result)
        return result

    def apply(
        self,
        action_id: str,
        *,
        approved_by: str,
        doctrine_state: str,
        resonance: str,
        host_role: str,
        parameters: dict[str, object] | None = None,
        breakglass: bool = False,
        self_healing: bool = False,
    ) -> dict[str, object]:
        action = self._actions.get(action_id)
        if action is None:
            return {"success": False, "action_id": action_id, "message": "Unbekannte Aktion. Fail-closed."}

        merged = {**action.default_parameters, **(parameters or {})}
        decision = self._decision_for(
            action=action,
            doctrine_state=doctrine_state,
            resonance=resonance,
            host_role=host_role,
            approved_by=approved_by,
            breakglass=breakglass,
            self_healing=self_healing,
        )
        if not decision.allowed:
            self._emit_telemetry(
                doctrine_state=doctrine_state,
                severity="MEDIUM",
                subsystem="executor.policy",
                action_id=action_id,
                message=decision.reason,
                risk_score=0.0,
                rollback_available=False,
                payload={"policy": decision.to_dict(), "parameters": merged},
            )
            return {
                "success": False,
                "action_id": action_id,
                "message": decision.reason,
                "policy": decision.to_dict(),
            }

        request = ChangeRequest(
            change_id=action_id,
            action_type=action.action_type,
            category=action.category,
            description=f"{action.title} ({action_id})",
            risk_level=action.risk_level,
            requires_approval=action.requires_approval,
            doctrine_state=doctrine_state,
            mutate=lambda: action.apply(merged),
            simulate=lambda: action.simulate(merged),
            validate=lambda result: action.validate(result, merged),
            rollback=(lambda result, snapshots: action.rollback(result, snapshots)) if action.rollback else None,
            before_state_capture=(lambda: action.before_state_capture(merged)) if action.before_state_capture else None,
            snapshot_targets=action.snapshot_targets,
            timed_rollback_seconds=action.timed_rollback_seconds,
            self_healing=self_healing,
            metadata={"parameters": merged, "policy": decision.to_dict()},
        )
        execution = self.change_executor.execute(request, approved_by=approved_by, breakglass=breakglass)
        if execution.get("success"):
            observation = self._schedule_observation_window(
                action=action,
                execution=execution,
                merged_parameters=merged,
                approved_by=approved_by,
            )
            self._history.append(
                ExecutionRecord(
                    execution_id=str(execution.get("execution_id", action_id)),
                    action_id=action_id,
                    approved_by=approved_by,
                    started_at=datetime.datetime.now().isoformat(),
                    success=True,
                    result=dict(execution),
                    snapshots=list(execution.get("snapshots", [])),
                    structured_snapshot=execution.get("structured_snapshot"),
                    timed_rollback=execution.get("timed_rollback"),
                    rollback_handler=action.rollback,
                )
            )
            if observation is not None:
                execution["observation_window"] = observation
        self._emit_telemetry(
            doctrine_state=doctrine_state,
            severity="INFO" if execution.get("success") else "HIGH",
            subsystem="executor.apply",
            action_id=action_id,
            message=str(execution.get("message") or execution.get("validation", {}).get("message", "Aktion ausgefuehrt.")),
            risk_score=self._risk_score(action.risk_level, execution.get("success", False)),
            rollback_available=bool(execution.get("timed_rollback") or execution.get("snapshots")),
            payload={"execution": execution, "parameters": merged, "policy": decision.to_dict()},
        )
        if self.causality_engine is not None:
            self.causality_engine.record_execution(action_id, execution)
        execution["policy"] = decision.to_dict()
        execution["parameters"] = merged
        return execution

    def rollback(self, execution_or_action_id: str, approved_by: str) -> dict[str, object]:
        record = self._find_execution(execution_or_action_id)
        if record is None:
            return {
                "success": False,
                "message": f"Keine bekannte Ausfuehrung fuer {execution_or_action_id}.",
            }

        request = ChangeRequest(
            change_id=f"rollback-{record.action_id}",
            action_type="rollback",
            category="rollback",
            description=f"Rollback fuer {record.action_id}",
            risk_level="LOW",
            requires_approval=True,
            doctrine_state=self.engine.state.value,
            mutate=lambda: self._perform_rollback(record),
            validate=lambda result: ValidationResult(
                ok=bool(result.get("ok")),
                message=str(result.get("message", "Rollback ausgefuehrt.")),
                details=result,
            ),
            bypass_apply_guard=False,
        )
        result = self.change_executor.execute(request, approved_by=approved_by)
        self._emit_telemetry(
            doctrine_state=self.engine.state.value,
            severity="INFO" if result.get("success") else "HIGH",
            subsystem="executor.rollback",
            action_id=record.action_id,
            message=str(result.get("message") or result.get("validation", {}).get("message", "Rollback ausgefuehrt.")),
            risk_score=0.05,
            rollback_available=False,
            payload=result,
        )
        if self.causality_engine is not None:
            self.causality_engine.record_execution(record.action_id, result)
        return result

    def tick_timed_rollbacks(self, approved_by: str = "system") -> list[dict[str, object]]:
        results = []
        for pending in self.rollback_manager.consume_due_rollbacks():
            action_id = str(pending.get("action_id", ""))
            record = self._find_execution(action_id)
            if record is None:
                continue
            results.append(self.rollback(action_id, approved_by=approved_by))
        if results:
            self._emit_telemetry(
                doctrine_state=self.engine.state.value,
                severity="MEDIUM",
                subsystem="executor.timed_rollback",
                message=f"{len(results)} faellige Timed-Rollbacks verarbeitet.",
                risk_score=0.12,
                rollback_available=False,
                payload={"results": results},
                correlation_id="timed_rollback",
            )
        return results

    def tick_observation_windows(self, approved_by: str = "system") -> list[dict[str, object]]:
        results = self.observation_windows.evaluate_all(self._evaluate_window)
        actions: list[dict[str, object]] = []
        for item in results:
            if item["status"] == "regressed":
                rollback_result = self.rollback(str(item["execution_id"]), approved_by=approved_by)
                rollback_result["observation"] = item
                actions.append(rollback_result)
                cancelled = self.rollback_manager.cancel_timed_rollback(str(item["execution_id"]))
                if not cancelled:
                    self.rollback_manager.cancel_timed_rollback(str(item["action_id"]))
            elif item["status"] == "passed":
                cancelled = self.rollback_manager.cancel_timed_rollback(str(item["execution_id"]))
                if not cancelled:
                    cancelled = self.rollback_manager.cancel_timed_rollback(str(item["action_id"]))
                actions.append(
                    {
                        "success": True,
                        "message": "Observation Window erfolgreich abgeschlossen.",
                        "execution_id": item["execution_id"],
                        "action_id": item["action_id"],
                        "observation": item,
                        "cancelled_timed_rollbacks": cancelled,
                    }
                )

        if actions:
            self._emit_telemetry(
                doctrine_state=self.engine.state.value,
                severity="MEDIUM",
                subsystem="executor.observation",
                message=f"{len(actions)} Observation-Window-Ereignisse verarbeitet.",
                risk_score=0.14,
                rollback_available=False,
                payload={"results": actions},
                correlation_id="observation_window",
            )
        return actions

    def self_healing_tick(
        self,
        incidents: list[dict[str, object]],
        *,
        doctrine_state: str,
        resonance: str,
        host_role: str,
    ) -> list[dict[str, object]]:
        results = []
        if not self.policy_engine.is_self_healing_enabled():
            return [{
                "success": False,
                "message": "Self-healing ist policy-seitig deaktiviert.",
            }]

        for incident in incidents:
            if not incident.get("auto_eligible"):
                continue
            action_id = str(incident.get("action_id", ""))
            results.append(
                self.apply(
                    action_id,
                    approved_by="self-healing",
                    doctrine_state=doctrine_state,
                    resonance=resonance,
                    host_role=host_role,
                    parameters=dict(incident.get("parameters", {})),
                    self_healing=True,
                )
            )
        if results:
            self._emit_telemetry(
                doctrine_state=doctrine_state,
                severity="MEDIUM",
                subsystem="executor.self_healing",
                message=f"Self-healing Tick mit {len(results)} Aktionen ausgefuehrt.",
                risk_score=0.18,
                rollback_available=any(bool(item.get("timed_rollback")) for item in results),
                payload={"results": results},
                correlation_id="self_healing",
            )
        return results

    def _register_builtin_actions(self):
        self._actions = {
            "firewall.apply_baseline": RegisteredAction(
                action_id="firewall.apply_baseline",
                title="Firewall-Basislinie aktivieren",
                action_type="protect",
                category="containment",
                risk_level="MEDIUM",
                requires_approval=True,
                simulate=lambda _params: self.firewall.simulate_apply_baseline(),
                apply=lambda _params: self.firewall.apply_baseline(),
                validate=lambda _result, _params: self._validation_from_payload(self.firewall.validate_baseline()),
                rollback=self.firewall.rollback_baseline,
                before_state_capture=lambda _params: self.firewall.capture_state(),
                snapshot_targets=["/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/default/ufw"],
                timed_rollback_seconds=600,
            ),
            "firewall.block_source": RegisteredAction(
                action_id="firewall.block_source",
                title="Quelle defensiv blockieren",
                action_type="protect",
                category="containment",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda params: self.firewall.simulate_block_source(str(params.get("source", ""))),
                apply=lambda params: self.firewall.block_source(str(params.get("source", ""))),
                validate=lambda _result, _params: self._validation_from_payload(self.firewall.validate_block()),
                rollback=lambda result, _snapshots: self.firewall.unblock_source(str(result.get("source", ""))),
                before_state_capture=lambda _params: self.firewall.capture_state(),
                snapshot_targets=["/etc/ufw/user.rules", "/etc/ufw/user6.rules"],
                default_parameters={"source": "127.0.0.1"},
                timed_rollback_seconds=300,
                self_healing_allowed=True,
            ),
            "fail2ban.enable_sshd": RegisteredAction(
                action_id="fail2ban.enable_sshd",
                title="Fail2ban fuer SSH aktivieren",
                action_type="protect",
                category="containment",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda params: self.fail2ban.simulate_enable_jail(str(params.get("jail_name", "sshd"))),
                apply=lambda params: self.fail2ban.enable_jail(str(params.get("jail_name", "sshd"))),
                validate=lambda _result, params: self._validation_from_payload(self.fail2ban.validate(str(params.get("jail_name", "sshd")))),
                rollback=self.fail2ban.rollback,
                before_state_capture=lambda _params: self.fail2ban.capture_state(),
                snapshot_targets=[self.fail2ban.jail_dropin],
                default_parameters={"jail_name": "sshd"},
                self_healing_allowed=True,
            ),
            "fail2ban.ban_ip": RegisteredAction(
                action_id="fail2ban.ban_ip",
                title="IP ueber fail2ban bannen",
                action_type="protect",
                category="containment",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda params: {
                    "ok": bool(params.get("ip")),
                    "summary": f"IP {params.get('ip', '')} wuerde ueber fail2ban gebannt.",
                },
                apply=lambda params: self.fail2ban.ban_ip(str(params.get("ip", "")), str(params.get("jail_name", "sshd"))),
                validate=lambda _result, params: self._validation_from_payload(self.fail2ban.validate(str(params.get("jail_name", "sshd")))),
                rollback=lambda result, _snapshots: self.fail2ban.unban_ip(str(result.get("ip", "")), "sshd"),
                before_state_capture=lambda _params: self.fail2ban.capture_state(),
                default_parameters={"jail_name": "sshd", "ip": "127.0.0.1"},
                timed_rollback_seconds=300,
                self_healing_allowed=True,
            ),
            "ssh.apply_baseline": RegisteredAction(
                action_id="ssh.apply_baseline",
                title="SSH-Haertung anwenden",
                action_type="protect",
                category="protect",
                risk_level="MEDIUM",
                requires_approval=True,
                simulate=lambda _params: self.ssh_guard.simulate_apply_baseline(),
                apply=lambda _params: self.ssh_guard.apply_baseline(),
                validate=lambda _result, _params: self._validation_from_payload(self.ssh_guard.validate_config()),
                rollback=self.ssh_guard.rollback,
                before_state_capture=lambda _params: self.ssh_guard.capture_state(),
                snapshot_targets=[
                    str(self.ssh_guard.config.get("config_path", "/etc/ssh/sshd_config")),
                    str(self.ssh_guard.config.get("managed_dropin_path", "/etc/ssh/sshd_config.d/50-doktrin-ai.conf")),
                ],
            ),
            "patch.refresh_index": RegisteredAction(
                action_id="patch.refresh_index",
                title="APT-Index aktualisieren",
                action_type="maintenance",
                category="protect",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda _params: {"ok": True, "summary": "apt-get update wuerde ausgefuehrt."},
                apply=lambda _params: self.patch_manager.refresh_index(),
                validate=lambda _result, _params: ValidationResult(ok=True, message="APT-Index-Refresh abgeschlossen."),
                before_state_capture=lambda _params: self.patch_manager.capture_state(),
                self_healing_allowed=False,
            ),
            "patch.apply_security_updates": RegisteredAction(
                action_id="patch.apply_security_updates",
                title="Security-Updates anwenden",
                action_type="maintenance",
                category="protect",
                risk_level="MEDIUM",
                requires_approval=True,
                simulate=lambda _params: self.patch_manager.simulate_security_updates(),
                apply=lambda _params: self.patch_manager.apply_security_updates(),
                validate=lambda _result, _params: self._validation_from_payload(self.patch_manager.validate()),
                rollback=self.patch_manager.rollback,
                before_state_capture=lambda _params: self.patch_manager.capture_state(),
            ),
            "service.restart_allowed": RegisteredAction(
                action_id="service.restart_allowed",
                title="Allowlist-Service neu starten",
                action_type="availability",
                category="service",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda params: self.service_guard.simulate_restart(str(params.get("service_name", ""))),
                apply=lambda params: self.service_guard.restart(str(params.get("service_name", ""))),
                validate=lambda _result, params: self._validation_from_payload(self.service_guard.validate(str(params.get("service_name", "")))),
                rollback=self.service_guard.rollback,
                before_state_capture=lambda params: self.service_guard.capture_state(str(params.get("service_name", ""))),
                default_parameters={"service_name": "ssh"},
                self_healing_allowed=True,
            ),
            "service.stop_allowed": RegisteredAction(
                action_id="service.stop_allowed",
                title="Allowlist-Service stoppen",
                action_type="containment",
                category="containment",
                risk_level="MEDIUM",
                requires_approval=True,
                simulate=lambda params: {"ok": True, "summary": f"Service {params.get('service_name', '')} wuerde gestoppt."},
                apply=lambda params: self.service_guard.stop(str(params.get("service_name", ""))),
                validate=lambda _result, params: ValidationResult(
                    ok=True,
                    message=f"Stop fuer {params.get('service_name', '')} ausgefuehrt.",
                ),
                rollback=self.service_guard.rollback,
                before_state_capture=lambda params: self.service_guard.capture_state(str(params.get("service_name", ""))),
                default_parameters={"service_name": "nginx"},
            ),
            "resource.journald_vacuum": RegisteredAction(
                action_id="resource.journald_vacuum",
                title="Journald-Vakuum ausfuehren",
                action_type="optimize",
                category="optimize",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda params: self.resource_optimizer.simulate_journald_vacuum(str(params.get("vacuum_size", "500M"))),
                apply=lambda params: self.resource_optimizer.journald_vacuum(str(params.get("vacuum_size", "500M"))),
                validate=lambda result, _params: ValidationResult(
                    ok=bool(result.get("ok")),
                    message="Journald-Vakuum abgeschlossen." if result.get("ok") else str(result.get("stderr", "Journald-Vakuum fehlgeschlagen.")),
                ),
                before_state_capture=lambda _params: self.resource_optimizer.capture_state(),
                default_parameters={"vacuum_size": "500M"},
            ),
            "resource.tune_swappiness": RegisteredAction(
                action_id="resource.tune_swappiness",
                title="Swappiness kontrolliert anpassen",
                action_type="optimize",
                category="optimize",
                risk_level="MEDIUM",
                requires_approval=True,
                simulate=lambda params: self.resource_optimizer.simulate_swappiness(int(params.get("swappiness", 20))),
                apply=lambda params: self.resource_optimizer.tune_swappiness(int(params.get("swappiness", 20))),
                validate=lambda _result, params: self._validation_from_payload(self.resource_optimizer.validate_swappiness(int(params.get("swappiness", 20)))),
                rollback=self.resource_optimizer.rollback,
                before_state_capture=lambda _params: self.resource_optimizer.capture_state(),
                snapshot_targets=[self.resource_optimizer.sysctl_path],
                default_parameters={"swappiness": 20},
            ),
            "containment.activate": RegisteredAction(
                action_id="containment.activate",
                title="Containment-Mode aktivieren",
                action_type="containment",
                category="containment",
                risk_level="LOW",
                requires_approval=True,
                simulate=lambda _params: {"ok": True, "summary": "Containment-Mode wuerde aktiviert."},
                apply=lambda _params: self.engine.transition_state(DocktrinState.CONTAINMENT_MODE, "Containment ueber Executor aktiviert."),
                validate=lambda _result, _params: ValidationResult(
                    ok=self.engine.state == DocktrinState.CONTAINMENT_MODE,
                    message="Containment-Mode aktiv." if self.engine.state == DocktrinState.CONTAINMENT_MODE else "Containment-Mode nicht aktiv.",
                ),
            ),
        }

    def _perform_rollback(self, record: ExecutionRecord) -> dict[str, object]:
        restored = 0
        for snapshot in record.snapshots:
            target_path = str(snapshot.get("target_path", ""))
            snapshot_path = str(snapshot.get("snapshot_path", ""))
            if snapshot_path and target_path and self.rollback_manager.restore_snapshot(snapshot_path, target_path):
                restored += 1

        if record.rollback_handler is not None:
            payload = record.rollback_handler(record.result.get("result", record.result), record.snapshots)
            payload["message"] = payload.get("message", "Rollback ausgefuehrt.")
            payload["restored_snapshots"] = restored
            return payload

        return {
            "ok": restored > 0,
            "message": f"{restored} Snapshot(s) wiederhergestellt.",
        }

    def _find_execution(self, execution_or_action_id: str) -> ExecutionRecord | None:
        for item in reversed(self._history):
            if item.execution_id == execution_or_action_id or item.action_id == execution_or_action_id:
                return item
        return None

    def _decision_for(
        self,
        *,
        action: RegisteredAction,
        doctrine_state: str,
        resonance: str,
        host_role: str,
        approved_by: str,
        breakglass: bool,
        self_healing: bool,
    ) -> PolicyDecision:
        return self.policy_engine.evaluate(
            PolicyContext(
                action_id=action.action_id,
                action_type=action.action_type,
                category=action.category,
                risk_level=action.risk_level,
                doctrine_state=doctrine_state,
                resonance=resonance,
                requires_approval=action.requires_approval,
                approval_present=bool(approved_by),
                host_role=host_role,
                breakglass=breakglass,
                self_healing=self_healing,
            )
        )

    def _validation_from_payload(self, payload: dict[str, object]) -> ValidationResult:
        return ValidationResult(
            ok=bool(payload.get("ok")),
            message=str(payload.get("message", "Validation abgeschlossen.")),
            details=payload,
        )

    def _schedule_observation_window(
        self,
        *,
        action: RegisteredAction,
        execution: dict[str, object],
        merged_parameters: dict[str, object],
        approved_by: str,
    ) -> dict[str, object] | None:
        policy = self.observation_windows.window_policy(action.action_id)
        if not policy.get("enabled"):
            return None
        checks = [str(item) for item in policy.get("checks", []) if str(item).strip()]
        window_seconds = int(policy.get("window_seconds", 0) or 0)
        if not checks or window_seconds < 0:
            return None
        baseline = self._run_health_checks(action, merged_parameters, checks)
        return self.observation_windows.schedule(
            execution_id=str(execution.get("execution_id", action.action_id)),
            action_id=action.action_id,
            approved_by=approved_by,
            baseline=baseline,
            window_seconds=window_seconds,
            checks=checks,
            metadata={"parameters": merged_parameters},
        )

    def _evaluate_window(self, window) -> dict[str, object]:
        action = self._actions.get(window.action_id)
        params = dict(window.metadata.get("parameters", {})) if isinstance(window.metadata, dict) else {}
        current = self._run_health_checks(action, params, list(window.checks)) if action is not None else {"ok": False, "message": "Unbekannte Aktion fuer Observation Window.", "checks": []}
        if not current.get("ok", False):
            return current
        baseline = window.baseline if isinstance(window.baseline, dict) else {}
        baseline_ok = bool(baseline.get("ok", False))
        current_ok = bool(current.get("ok", False))
        if baseline_ok and not current_ok:
            return {"ok": False, "message": "Health-Regress gegenueber dem Before-State erkannt.", "baseline": baseline, "current": current}
        return current

    def _run_health_checks(
        self,
        action: RegisteredAction | None,
        parameters: dict[str, object],
        checks: list[str],
    ) -> dict[str, object]:
        service_name = str(parameters.get("service_name", "")) or None
        ssh_config_path = None
        if self.ssh_guard is not None:
            ssh_config_path = str(self.ssh_guard.config.get("config_path", "/etc/ssh/sshd_config"))
        results = self.health_validator.run_checks(
            checks,
            service_name=service_name,
            ssh_config_path=ssh_config_path,
        )
        aggregate = self.health_validator.aggregate(results)
        aggregate["checks_requested"] = checks
        aggregate["action_id"] = action.action_id if action is not None else ""
        return aggregate

    def _emit_telemetry(
        self,
        *,
        doctrine_state: str,
        severity: str,
        subsystem: str,
        message: str,
        action_id: str = "",
        risk_score: float = 0.0,
        rollback_available: bool = False,
        payload: dict[str, object] | None = None,
        correlation_id: str = "",
    ):
        if self.telemetry_hub is None:
            return
        self.telemetry_hub.emit(
            doctrine_state=doctrine_state,
            severity=severity,
            subsystem=subsystem,
            action_id=action_id,
            message=message,
            risk_score=risk_score,
            rollback_available=rollback_available,
            payload=payload or {},
            correlation_id=correlation_id or action_id or subsystem,
        )

    def _risk_score(self, risk_level: str, success: bool) -> float:
        mapping = {"LOW": 0.12, "MEDIUM": 0.32, "HIGH": 0.6, "CRITICAL": 0.85}
        base = mapping.get(str(risk_level).upper(), 0.2)
        return round(base if success else min(base + 0.2, 1.0), 4)

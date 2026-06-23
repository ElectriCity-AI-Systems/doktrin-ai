"""
SERVICE-GUARD - Allowlist-based service control with basic health validation.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from modules.health_validator import HealthValidator


CONFIG_PATH = Path(__file__).parent.parent / "config" / "service_allowlist.json"


class ServiceGuard:
    def __init__(self, config_path: Path | None = None, command_runner=None, health_validator: HealthValidator | None = None, use_sudo: bool = False):
        self.config_path = config_path or CONFIG_PATH
        self.command_runner = command_runner or self._run
        self.health_validator = health_validator or HealthValidator()
        self.use_sudo = use_sudo
        self.config = self._load_config()

    def reload(self) -> dict[str, object]:
        self.config = self._load_config()
        return self.config

    def is_allowed(self, service_name: str) -> bool:
        services = self.config.get("services", {})
        return isinstance(services, dict) and service_name in services

    def status(self, service_name: str) -> dict[str, object]:
        if not self.is_allowed(service_name):
            return {"ok": False, "message": f"Service {service_name} ist nicht allowlistet."}
        systemd_name = str(self.config["services"][service_name]["systemd_name"])
        result = self.command_runner(self._cmd(["systemctl", "is-active", systemd_name]))
        state = (result.stdout or "").strip() or "unknown"
        return {
            "ok": True,
            "service_name": service_name,
            "systemd_name": systemd_name,
            "state": state,
            "active": state == "active",
        }

    def capture_state(self, service_name: str) -> dict[str, object]:
        return self.status(service_name)

    def simulate_restart(self, service_name: str) -> dict[str, object]:
        status = self.status(service_name)
        return {
            "ok": status.get("ok", False),
            "summary": f"Service {service_name} wuerde kontrolliert neugestartet.",
            "status": status,
        }

    def restart(self, service_name: str) -> dict[str, object]:
        status = self.status(service_name)
        systemd_name = str(status["systemd_name"])
        result = self.command_runner(self._cmd(["systemctl", "restart", systemd_name]))
        return {
            "ok": result.returncode == 0,
            "service_name": service_name,
            "systemd_name": systemd_name,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "before_state": status.get("state"),
        }

    def stop(self, service_name: str) -> dict[str, object]:
        status = self.status(service_name)
        systemd_name = str(status["systemd_name"])
        result = self.command_runner(self._cmd(["systemctl", "stop", systemd_name]))
        return {
            "ok": result.returncode == 0,
            "service_name": service_name,
            "systemd_name": systemd_name,
            "before_state": status.get("state"),
            "stderr": (result.stderr or "").strip(),
        }

    def validate(self, service_name: str) -> dict[str, object]:
        if not self.is_allowed(service_name):
            return {"ok": False, "message": f"Service {service_name} ist nicht allowlistet."}
        entry = self.config["services"][service_name]
        systemd_name = str(entry["systemd_name"])
        checks = [str(item) for item in entry.get("health_checks", ["service_active"])]
        results = self.health_validator.run_checks(checks, service_name=systemd_name)
        return self.health_validator.aggregate(results)

    def rollback(self, result: dict, _snapshots: list[dict]) -> dict[str, object]:
        service_name = str(result.get("service_name", ""))
        before_state = str(result.get("before_state", ""))
        if not service_name or not self.is_allowed(service_name):
            return {"ok": False, "message": "Kein rollbackfaehiger Service bekannt."}
        systemd_name = str(self.config["services"][service_name]["systemd_name"])
        command = ["systemctl", "start" if before_state == "active" else "stop", systemd_name]
        rollback_result = self.command_runner(self._cmd(command))
        return {
            "ok": rollback_result.returncode == 0,
            "service_name": service_name,
            "restored_state": before_state,
            "stderr": (rollback_result.stderr or "").strip(),
        }

    def _load_config(self) -> dict[str, object]:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {"services": {}}

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

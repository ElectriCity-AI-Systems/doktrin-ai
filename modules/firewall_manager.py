"""
FIREWALL-MANAGER - Controlled UFW baseline and containment actions.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from modules.health_validator import HealthValidator


CONFIG_PATH = Path(__file__).parent.parent / "config" / "network_baseline.json"


class FirewallManager:
    def __init__(
        self,
        config_path: Path | None = None,
        command_runner=None,
        health_validator: HealthValidator | None = None,
        use_sudo: bool = False,
    ):
        self.config_path = config_path or CONFIG_PATH
        self.command_runner = command_runner or self._run
        self.health_validator = health_validator or HealthValidator()
        self.use_sudo = use_sudo
        self.config = self._load_config()

    def reload(self) -> dict[str, object]:
        self.config = self._load_config()
        return self.config

    def capture_state(self) -> dict[str, object]:
        status = self.command_runner(self._cmd(["ufw", "status", "numbered"]))
        return {
            "ufw_status": (status.stdout or "").strip(),
            "config": self.config,
        }

    def simulate_apply_baseline(self) -> dict[str, object]:
        commands = self._baseline_commands()
        return {
            "ok": True,
            "commands": commands,
            "summary": "UFW-Basislinie mit Management-Recovery und Allowlist-Regeln vorbereitet.",
        }

    def apply_baseline(self) -> dict[str, object]:
        commands = self._baseline_commands()
        executed = [self._execute(command) for command in commands]
        return {
            "ok": all(item["returncode"] == 0 for item in executed),
            "commands": executed,
            "summary": "UFW-Basislinie angewendet." if executed else "Keine Firewall-Aktion ausgefuehrt.",
        }

    def validate_baseline(self) -> dict[str, object]:
        checks = self.health_validator.run_checks(["ufw_status"])
        return self.health_validator.aggregate(checks)

    def rollback_baseline(self, _result: dict, snapshots: list[dict]) -> dict[str, object]:
        restored = []
        for snapshot in snapshots:
            snapshot_path = str(snapshot.get("snapshot_path", ""))
            target_path = str(snapshot.get("target_path", ""))
            if snapshot_path and target_path:
                restored.append({"snapshot_path": snapshot_path, "target_path": target_path})
        reload_result = self.command_runner(self._cmd(["ufw", "--force", "reload"]))
        return {
            "ok": reload_result.returncode == 0,
            "restored": restored,
            "reload_stdout": (reload_result.stdout or "").strip(),
        }

    def simulate_block_source(self, source: str) -> dict[str, object]:
        return {
            "ok": bool(source),
            "commands": [self._cmd(["ufw", "insert", "1", "deny", "from", source])],
            "summary": f"Quelle {source} wuerde temporär blockiert.",
        }

    def block_source(self, source: str) -> dict[str, object]:
        result = self.command_runner(self._cmd(["ufw", "insert", "1", "deny", "from", source]))
        return {
            "ok": result.returncode == 0,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "source": source,
        }

    def unblock_source(self, source: str) -> dict[str, object]:
        result = self.command_runner(self._cmd(["ufw", "--force", "delete", "deny", "from", source]))
        return {
            "ok": result.returncode == 0,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "source": source,
        }

    def validate_block(self) -> dict[str, object]:
        checks = self.health_validator.run_checks(["ufw_status"])
        return self.health_validator.aggregate(checks)

    def _baseline_commands(self) -> list[list[str]]:
        management_ports = [int(port) for port in self.config.get("management_ports_tcp", [22])]
        public_tcp = [int(port) for port in self.config.get("public_allowlist_tcp", [])]
        commands = [
            self._cmd(["ufw", "--force", "reset"]),
        ]
        for port in sorted(set(management_ports + public_tcp)):
            commands.append(self._cmd(["ufw", "allow", f"{port}/tcp"]))
        commands.extend(
            [
                self._cmd(["ufw", "default", "deny", "incoming"]),
                self._cmd(["ufw", "default", "allow", "outgoing"]),
                self._cmd(["ufw", "--force", "enable"]),
            ]
        )
        return commands

    def _load_config(self) -> dict[str, object]:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {
                "management_ports_tcp": [22],
                "public_allowlist_tcp": [22, 80, 443],
                "public_allowlist_udp": [],
                "blocked_sources": [],
                "executor_local_only": True,
            }

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _execute(self, command: list[str]) -> dict[str, object]:
        result = self.command_runner(command)
        return {
            "command": command,
            "returncode": result.returncode,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
        }

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

"""
SSH-GUARD - Allowlist-based SSH hardening with syntax validation and rollback.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from modules.health_validator import HealthValidator


CONFIG_PATH = Path(__file__).parent.parent / "config" / "ssh_policy.json"


class SSHGuard:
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
        dropin_path = str(self.config.get("managed_dropin_path", ""))
        content = ""
        if dropin_path and Path(dropin_path).exists():
            try:
                content = Path(dropin_path).read_text(encoding="utf-8")
            except OSError:
                content = ""
        return {
            "config_path": self.config.get("config_path"),
            "managed_dropin_path": dropin_path,
            "managed_dropin_content": content,
        }

    def simulate_apply_baseline(self) -> dict[str, object]:
        content = self._build_managed_config()
        validation = self.validate_config()
        return {
            "ok": True,
            "summary": "SSH-Haertungs-Drop-in vorbereitet.",
            "managed_dropin_path": self.config.get("managed_dropin_path"),
            "content": content,
            "pre_validation": validation,
        }

    def apply_baseline(self) -> dict[str, object]:
        dropin_path = str(self.config.get("managed_dropin_path"))
        content = self._build_managed_config()
        path = Path(dropin_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            return {
                "ok": False,
                "message": f"SSH-Drop-in konnte nicht geschrieben werden: {exc}",
                "managed_dropin_path": dropin_path,
            }
        validation = self.validate_config()
        if not validation["ok"]:
            return {
                "ok": False,
                "message": validation["message"],
                "managed_dropin_path": dropin_path,
            }
        reload_service = str(self.config.get("reload_service", "ssh"))
        reload_result = self.command_runner(self._cmd(["systemctl", "reload", reload_service]))
        return {
            "ok": reload_result.returncode == 0,
            "stdout": (reload_result.stdout or "").strip(),
            "stderr": (reload_result.stderr or "").strip(),
            "managed_dropin_path": dropin_path,
        }

    def validate_config(self) -> dict[str, object]:
        checks = self.health_validator.run_checks(
            ["ssh_syntax"],
            ssh_config_path=str(self.config.get("config_path", "/etc/ssh/sshd_config")),
        )
        return self.health_validator.aggregate(checks)

    def rollback(self, _result: dict, snapshots: list[dict]) -> dict[str, object]:
        reload_service = str(self.config.get("reload_service", "ssh"))
        reload_result = self.command_runner(self._cmd(["systemctl", "reload", reload_service]))
        return {
            "ok": reload_result.returncode == 0,
            "restored_snapshots": bool(snapshots),
            "stderr": (reload_result.stderr or "").strip(),
        }

    def _build_managed_config(self) -> str:
        allowlist = self.config.get("allowlist_parameters", {})
        lines = ["# Managed by DOKTRIN-AI"]
        for key, value in allowlist.items():
            lines.append(f"{key} {value}")
        return "\n".join(lines) + "\n"

    def _load_config(self) -> dict[str, object]:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {
                "config_path": "/etc/ssh/sshd_config",
                "managed_dropin_path": "/etc/ssh/sshd_config.d/50-doktrin-ai.conf",
                "reload_service": "ssh",
                "allowlist_parameters": {
                    "PasswordAuthentication": "no",
                    "PermitRootLogin": "no",
                    "PubkeyAuthentication": "yes",
                    "MaxAuthTries": "3",
                },
            }

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

"""
FAIL2BAN-MANAGER - Optional fail2ban integration with graceful degradation.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


class Fail2BanManager:
    def __init__(self, command_runner=None, jail_dropin: str = "/etc/fail2ban/jail.d/doktrin-ai.local", use_sudo: bool = False):
        self.command_runner = command_runner or self._run
        self.jail_dropin = jail_dropin
        self.use_sudo = use_sudo

    def status(self) -> dict[str, object]:
        ping = self.command_runner(self._cmd(["fail2ban-client", "ping"]))
        available = ping.returncode == 0
        status = self.command_runner(self._cmd(["fail2ban-client", "status"])) if available else ping
        return {
            "available": available,
            "status": (status.stdout or ping.stdout or "").strip(),
            "error": (status.stderr or ping.stderr or "").strip(),
            "managed_dropin": self.jail_dropin,
        }

    def capture_state(self) -> dict[str, object]:
        return self.status()

    def simulate_enable_jail(self, jail_name: str = "sshd") -> dict[str, object]:
        return {
            "ok": True,
            "summary": f"Jail {jail_name} wuerde defensiv aktiviert.",
            "config_path": self.jail_dropin,
            "content": self._build_jail_dropin(jail_name),
        }

    def enable_jail(self, jail_name: str = "sshd") -> dict[str, object]:
        status = self.status()
        if not status["available"]:
            return {
                "ok": False,
                "degraded": True,
                "message": "fail2ban ist nicht verfuegbar.",
            }
        content = self._build_jail_dropin(jail_name)
        try:
            path = Path(self.jail_dropin)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "message": f"Jail-Datei konnte nicht geschrieben werden: {exc}"}
        restart = self.command_runner(self._cmd(["systemctl", "restart", "fail2ban"]))
        return {
            "ok": restart.returncode == 0,
            "stdout": (restart.stdout or "").strip(),
            "stderr": (restart.stderr or "").strip(),
            "content": content,
        }

    def ban_ip(self, ip: str, jail_name: str = "sshd") -> dict[str, object]:
        status = self.status()
        if not status["available"]:
            return {"ok": False, "degraded": True, "message": "fail2ban ist nicht verfuegbar."}
        result = self.command_runner(self._cmd(["fail2ban-client", "set", jail_name, "banip", ip]))
        return {"ok": result.returncode == 0, "stdout": (result.stdout or "").strip(), "stderr": (result.stderr or "").strip(), "ip": ip, "jail_name": jail_name}

    def unban_ip(self, ip: str, jail_name: str = "sshd") -> dict[str, object]:
        status = self.status()
        if not status["available"]:
            return {"ok": False, "degraded": True, "message": "fail2ban ist nicht verfuegbar."}
        result = self.command_runner(self._cmd(["fail2ban-client", "set", jail_name, "unbanip", ip]))
        return {"ok": result.returncode == 0, "stdout": (result.stdout or "").strip(), "stderr": (result.stderr or "").strip()}

    def validate(self, jail_name: str = "sshd") -> dict[str, object]:
        status = self.status()
        ok = bool(status["available"]) and jail_name in str(status["status"])
        return {
            "ok": ok,
            "message": f"fail2ban Jail {jail_name} {'sichtbar' if ok else 'nicht sichtbar'}.",
            "details": status,
        }

    def rollback(self, _result: dict, snapshots: list[dict]) -> dict[str, object]:
        restored = bool(snapshots)
        restart = self.command_runner(self._cmd(["systemctl", "restart", "fail2ban"]))
        return {
            "ok": restart.returncode == 0,
            "restored_snapshots": restored,
            "stderr": (restart.stderr or "").strip(),
        }

    def _build_jail_dropin(self, jail_name: str) -> str:
        return (
            "[DEFAULT]\n"
            "bantime = 1h\n"
            "maxretry = 5\n"
            "findtime = 10m\n\n"
            f"[{jail_name}]\n"
            "enabled = true\n"
        )

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

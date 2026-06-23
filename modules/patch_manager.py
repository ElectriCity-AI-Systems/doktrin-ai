"""
PATCH-MANAGER - Dry-run-first Ubuntu patch orchestration with validation metadata.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "update_policy.json"


class PatchManager:
    def __init__(self, config_path: Path | None = None, command_runner=None, use_sudo: bool = False):
        self.config_path = config_path or CONFIG_PATH
        self.command_runner = command_runner or self._run
        self.use_sudo = use_sudo
        self.config = self._load_config()

    def reload(self) -> dict[str, object]:
        self.config = self._load_config()
        return self.config

    def capture_state(self) -> dict[str, object]:
        return {
            "upgradable": self.plan_upgrades(),
            "reboot_required": self.reboot_required(),
        }

    def refresh_index(self) -> dict[str, object]:
        result = self.command_runner(self._cmd(["apt-get", "update"]))
        return self._result(result, "APT-Index aktualisiert.")

    def simulate_security_updates(self) -> dict[str, object]:
        plan = self.plan_upgrades()
        return {
            "ok": True,
            "summary": f"{len(plan['security_packages'])} Security-Upgrades geplant.",
            "plan": plan,
        }

    def apply_security_updates(self) -> dict[str, object]:
        plan = self.plan_upgrades()
        packages = plan["security_packages"]
        if not packages:
            return {"ok": True, "summary": "Keine Security-Pakete zum Anwenden gefunden.", "plan": plan}
        command = self._cmd(["apt-get", "install", "--only-upgrade", "-y", *packages])
        result = self.command_runner(command)
        return {
            **self._result(result, "Security-Upgrades angewendet."),
            "plan": plan,
            "reboot_required": self.reboot_required(),
        }

    def plan_upgrades(self) -> dict[str, object]:
        upgradable = self.command_runner(["bash", "-lc", "apt list --upgradable 2>/dev/null"])
        lines = [
            line.strip()
            for line in (upgradable.stdout or "").splitlines()
            if "/" in line and not line.lower().startswith("listing")
        ]
        security_packages: list[str] = []
        other_packages: list[str] = []
        for line in lines:
            package = line.split("/", 1)[0]
            if "security" in line.lower():
                security_packages.append(package)
            else:
                other_packages.append(package)
        return {
            "packages": security_packages + other_packages,
            "security_packages": security_packages,
            "non_security_packages": other_packages,
            "count": len(lines),
            "security_count": len(security_packages),
            "dry_run_command": self._cmd(["apt-get", "-s", "upgrade"]),
        }

    def rollback(self, result: dict, _snapshots: list[dict]) -> dict[str, object]:
        plan = result.get("plan", {}) if isinstance(result, dict) else {}
        packages = plan.get("security_packages", []) if isinstance(plan, dict) else []
        if not packages:
            return {"ok": False, "message": "Kein Paket-Rollback ohne bekannte Paketliste moeglich."}
        return {
            "ok": False,
            "message": "Automatischer Paket-Rollback ist nur best-effort und muss operatorseitig validiert werden.",
            "packages": packages,
        }

    def validate(self) -> dict[str, object]:
        plan = self.plan_upgrades()
        return {
            "ok": True,
            "message": "Patch-Status erneut erhoben.",
            "remaining_security_updates": plan["security_count"],
            "reboot_required": self.reboot_required(),
        }

    def reboot_required(self) -> bool:
        indicator = Path(str(self.config.get("reboot_required_indicator", "/var/run/reboot-required")))
        return indicator.exists()

    def _load_config(self) -> dict[str, object]:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {
                "security_only_default": True,
                "maintenance_window_required": True,
                "allow_dist_upgrade": False,
                "autoremove_apply_enabled": False,
                "reboot_required_indicator": "/var/run/reboot-required",
            }

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _result(self, result: subprocess.CompletedProcess[str], message: str) -> dict[str, object]:
        return {
            "ok": result.returncode == 0,
            "message": message if result.returncode == 0 else (result.stderr or message).strip(),
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
        }

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

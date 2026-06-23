"""
RESOURCE-OPTIMIZER - Conservative runtime optimisation with explicit guardrails.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


class ResourceOptimizer:
    def __init__(self, command_runner=None, sysctl_path: str = "/etc/sysctl.d/99-doktrin-ai.conf", use_sudo: bool = False):
        self.command_runner = command_runner or self._run
        self.sysctl_path = sysctl_path
        self.use_sudo = use_sudo

    def capture_state(self) -> dict[str, object]:
        disk_usage = self.command_runner(["journalctl", "--disk-usage"])
        swappiness = self.command_runner(["sysctl", "-n", "vm.swappiness"])
        return {
            "journal_disk_usage": (disk_usage.stdout or "").strip(),
            "swappiness": (swappiness.stdout or "").strip(),
            "sysctl_path": self.sysctl_path,
        }

    def simulate_journald_vacuum(self, vacuum_size: str = "500M") -> dict[str, object]:
        return {
            "ok": True,
            "summary": f"Journald wuerde auf {vacuum_size} begrenzt.",
            "command": self._cmd(["journalctl", f"--vacuum-size={vacuum_size}"]),
        }

    def journald_vacuum(self, vacuum_size: str = "500M") -> dict[str, object]:
        result = self.command_runner(self._cmd(["journalctl", f"--vacuum-size={vacuum_size}"]))
        return {
            "ok": result.returncode == 0,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "vacuum_size": vacuum_size,
        }

    def simulate_swappiness(self, swappiness: int = 20) -> dict[str, object]:
        return {
            "ok": 0 <= int(swappiness) <= 100,
            "summary": f"Swappiness wuerde auf {swappiness} gesetzt.",
            "path": self.sysctl_path,
        }

    def tune_swappiness(self, swappiness: int = 20) -> dict[str, object]:
        value = max(0, min(int(swappiness), 100))
        path = Path(self.sysctl_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"vm.swappiness={value}\n", encoding="utf-8")
        except OSError as exc:
            return {
                "ok": False,
                "stderr": str(exc),
                "swappiness": value,
                "path": self.sysctl_path,
            }
        reload_result = self.command_runner(self._cmd(["sysctl", "-p", self.sysctl_path]))
        return {
            "ok": reload_result.returncode == 0,
            "stderr": (reload_result.stderr or "").strip(),
            "stdout": (reload_result.stdout or "").strip(),
            "swappiness": value,
            "path": self.sysctl_path,
        }

    def validate_swappiness(self, expected: int) -> dict[str, object]:
        result = self.command_runner(["sysctl", "-n", "vm.swappiness"])
        current = (result.stdout or "").strip()
        ok = result.returncode == 0 and current == str(expected)
        return {
            "ok": ok,
            "message": f"vm.swappiness={current}" if result.returncode == 0 else (result.stderr or "sysctl failed").strip(),
            "expected": expected,
        }

    def rollback(self, _result: dict, _snapshots: list[dict]) -> dict[str, object]:
        reload_result = self.command_runner(self._cmd(["sysctl", "-p", self.sysctl_path]))
        return {
            "ok": reload_result.returncode == 0,
            "stderr": (reload_result.stderr or "").strip(),
        }

    def _cmd(self, command: list[str]) -> list[str]:
        if self.use_sudo:
            return ["sudo", "-n", *command]
        return command

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

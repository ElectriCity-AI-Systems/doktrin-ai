"""
HEALTH-VALIDATOR - Standardised before/after validation for local control-plane changes.
"""

from __future__ import annotations

import subprocess
from dataclasses import asdict, dataclass, field
from typing import Callable

from modules.system_observer import SystemObserver


@dataclass
class HealthCheckResult:
    check_id: str
    ok: bool
    message: str
    details: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class HealthValidator:
    def __init__(self, observer: SystemObserver | None = None, command_runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None):
        self.observer = observer or SystemObserver()
        self.command_runner = command_runner or self._run

    def run_checks(
        self,
        checks: list[str],
        *,
        service_name: str | None = None,
        ssh_config_path: str | None = None,
        expected_ssh_port: int = 22,
        load_limit: float | None = None,
        memory_limit: float | None = None,
        disk_limit: float | None = None,
    ) -> list[HealthCheckResult]:
        results: list[HealthCheckResult] = []
        snapshot = self.observer.snapshot()

        for check in checks:
            if check == "ufw_status":
                results.append(self._ufw_status())
            elif check == "service_active":
                results.append(self._service_active(service_name))
            elif check == "ssh_port":
                results.append(self._ssh_port(snapshot.to_dict(), expected_ssh_port))
            elif check == "ssh_syntax":
                results.append(self._ssh_syntax(ssh_config_path))
            elif check == "load":
                results.append(self._load_ok(snapshot.to_dict(), load_limit))
            elif check == "memory":
                results.append(self._memory_ok(snapshot.to_dict(), memory_limit))
            elif check == "disk":
                results.append(self._disk_ok(snapshot.to_dict(), disk_limit))
            else:
                results.append(
                    HealthCheckResult(
                        check_id=check,
                        ok=False,
                        message=f"Unbekannter Health-Check: {check}",
                    )
                )
        return results

    def aggregate(self, results: list[HealthCheckResult]) -> dict[str, object]:
        ok = all(result.ok for result in results)
        return {
            "ok": ok,
            "message": "Alle Health-Checks erfolgreich." if ok else "Mindestens ein Health-Check ist fehlgeschlagen.",
            "checks": [result.to_dict() for result in results],
        }

    def _ufw_status(self) -> HealthCheckResult:
        result = self.command_runner(["ufw", "status"])
        output = (result.stdout or "").strip()
        ok = result.returncode == 0 and bool(output)
        return HealthCheckResult(
            check_id="ufw_status",
            ok=ok,
            message="UFW-Status lesbar." if ok else (result.stderr or "UFW-Status nicht lesbar.").strip(),
            details={"output": output[:200]},
        )

    def _service_active(self, service_name: str | None) -> HealthCheckResult:
        if not service_name:
            return HealthCheckResult("service_active", False, "Kein Service fuer Validation angegeben.")
        result = self.command_runner(["systemctl", "is-active", service_name])
        output = (result.stdout or "").strip()
        ok = output == "active"
        return HealthCheckResult(
            check_id="service_active",
            ok=ok,
            message=f"Service {service_name} ist {'active' if ok else output or 'nicht aktiv'}.",
            details={"service": service_name, "state": output or "unknown"},
        )

    def _ssh_port(self, snapshot: dict[str, object], expected_ssh_port: int) -> HealthCheckResult:
        listening_ports = snapshot.get("listening_ports", [])
        ok = any(
            isinstance(item, dict) and int(item.get("port", -1)) == expected_ssh_port
            for item in listening_ports
        )
        return HealthCheckResult(
            check_id="ssh_port",
            ok=ok,
            message=f"SSH-Port {expected_ssh_port} ist {'sichtbar' if ok else 'nicht sichtbar'}.",
            details={"port": expected_ssh_port},
        )

    def _ssh_syntax(self, ssh_config_path: str | None) -> HealthCheckResult:
        path = ssh_config_path or "/etc/ssh/sshd_config"
        result = self.command_runner(["sshd", "-t", "-f", path])
        ok = result.returncode == 0
        return HealthCheckResult(
            check_id="ssh_syntax",
            ok=ok,
            message="SSH-Konfiguration validiert." if ok else (result.stderr or "sshd -t fehlgeschlagen.").strip(),
            details={"config_path": path},
        )

    def _load_ok(self, snapshot: dict[str, object], load_limit: float | None) -> HealthCheckResult:
        cpu_count = max(int(snapshot.get("cpu_count", 1) or 1), 1)
        current = float(snapshot.get("load_avg_1m", 0.0) or 0.0)
        limit = load_limit if load_limit is not None else cpu_count * 2.0
        ok = current <= limit
        return HealthCheckResult(
            check_id="load",
            ok=ok,
            message=f"Load {current:.2f} / Grenze {limit:.2f}.",
            details={"load_avg_1m": current, "limit": limit},
        )

    def _memory_ok(self, snapshot: dict[str, object], memory_limit: float | None) -> HealthCheckResult:
        current = float(snapshot.get("ram_percent", 0.0) or 0.0)
        limit = memory_limit if memory_limit is not None else 92.0
        ok = current <= limit
        return HealthCheckResult(
            check_id="memory",
            ok=ok,
            message=f"RAM {current:.1f}% / Grenze {limit:.1f}%.",
            details={"ram_percent": current, "limit": limit},
        )

    def _disk_ok(self, snapshot: dict[str, object], disk_limit: float | None) -> HealthCheckResult:
        limit = disk_limit if disk_limit is not None else 95.0
        disks = snapshot.get("disks", []) or []
        highest = 0.0
        mountpoint = "/"
        for disk in disks:
            if isinstance(disk, dict) and float(disk.get("percent", 0.0) or 0.0) >= highest:
                highest = float(disk.get("percent", 0.0) or 0.0)
                mountpoint = str(disk.get("mountpoint", "/"))
        ok = highest <= limit
        return HealthCheckResult(
            check_id="disk",
            ok=ok,
            message=f"Disk {mountpoint} {highest:.1f}% / Grenze {limit:.1f}%.",
            details={"mountpoint": mountpoint, "percent": highest, "limit": limit},
        )

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, capture_output=True, check=False, text=True)

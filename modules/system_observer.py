"""
SYSTEM-OBSERVER - Read-only Ubuntu system snapshot.
Implements doctrine observe_only: nur lesen, messen, vergleichen, dokumentieren.
"""

from __future__ import annotations

import datetime
import platform
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Optional, TypeVar

try:
    import psutil

    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

T = TypeVar("T")


@dataclass
class DiskInfo:
    device: str
    mountpoint: str
    total_gb: float
    used_gb: float
    free_gb: float
    percent: float


@dataclass
class NetworkInfo:
    bytes_sent_mb: float
    bytes_recv_mb: float
    connections: int


@dataclass
class ProcessInfo:
    pid: int
    name: str
    cpu_percent: float
    memory_percent: float
    status: str


@dataclass
class ListeningPortInfo:
    protocol: str
    address: str
    port: int
    process: str
    exposed: bool


@dataclass
class SystemSnapshot:
    timestamp: str
    cpu_percent: float
    cpu_count: int
    ram_total_gb: float
    ram_used_gb: float
    ram_percent: float
    swap_percent: float
    disks: list[DiskInfo] = field(default_factory=list)
    network: Optional[NetworkInfo] = None
    top_processes: list[ProcessInfo] = field(default_factory=list)
    listening_ports: list[ListeningPortInfo] = field(default_factory=list)
    zombie_count: int = 0
    uptime_hours: float = 0.0
    hostname: str = ""
    os_info: str = ""
    kernel_version: str = ""
    logged_in_users: int = 0
    load_avg_1m: float = 0.0
    load_avg_5m: float = 0.0
    load_avg_15m: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


class SystemObserver:
    """
    Read-only system observer. Never writes to or mutates the OS.
    Doctrine observe_only: observe, measure, compare, document.
    """

    _skip_fstypes = {"squashfs", "tmpfs", "devtmpfs", "overlay", "aufs"}
    _skip_prefixes = ("/snap/", "/proc/", "/sys/", "/dev/")

    def __init__(self):
        self._cache: dict[str, tuple[float, object]] = {}

    def snapshot(self) -> SystemSnapshot:
        now = datetime.datetime.now().isoformat()

        if not PSUTIL_AVAILABLE:
            return self._fallback_snapshot(now)

        cpu_pct = psutil.cpu_percent(interval=0.2)
        cpu_count = psutil.cpu_count(logical=True) or 1
        load = psutil.getloadavg() if hasattr(psutil, "getloadavg") else (0.0, 0.0, 0.0)

        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()

        disks = self._collect_disks()
        network = self._collect_network()
        processes, zombie_count = self._collect_processes()
        listening_ports = self._cached("listening_ports", 8.0, self._collect_listening_ports)

        boot_ts = psutil.boot_time()
        uptime_hours = round((datetime.datetime.now().timestamp() - boot_ts) / 3600, 1)

        hostname = self._cached("hostname", 300.0, self._get_hostname)
        os_info = self._cached("os_info", 300.0, self._get_os_info)
        kernel_version = self._cached("kernel_version", 300.0, platform.release)
        logged_in_users = len(psutil.users())

        return SystemSnapshot(
            timestamp=now,
            cpu_percent=cpu_pct,
            cpu_count=cpu_count,
            ram_total_gb=round(vm.total / 1e9, 2),
            ram_used_gb=round(vm.used / 1e9, 2),
            ram_percent=vm.percent,
            swap_percent=swap.percent,
            disks=disks,
            network=network,
            top_processes=processes,
            listening_ports=listening_ports,
            zombie_count=zombie_count,
            uptime_hours=uptime_hours,
            hostname=hostname,
            os_info=os_info,
            kernel_version=kernel_version,
            logged_in_users=logged_in_users,
            load_avg_1m=round(load[0], 2),
            load_avg_5m=round(load[1], 2),
            load_avg_15m=round(load[2], 2),
        )

    def _collect_disks(self) -> list[DiskInfo]:
        disks: list[DiskInfo] = []
        for part in psutil.disk_partitions(all=False):
            if part.fstype in self._skip_fstypes:
                continue
            if any(part.mountpoint.startswith(prefix) for prefix in self._skip_prefixes):
                continue
            if part.device.startswith("/dev/loop"):
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disks.append(
                    DiskInfo(
                        device=part.device,
                        mountpoint=part.mountpoint,
                        total_gb=round(usage.total / 1e9, 2),
                        used_gb=round(usage.used / 1e9, 2),
                        free_gb=round(usage.free / 1e9, 2),
                        percent=usage.percent,
                    )
                )
            except PermissionError:
                continue
        return disks

    def _collect_network(self) -> NetworkInfo:
        net = psutil.net_io_counters()
        try:
            connections = len(psutil.net_connections(kind="inet"))
        except Exception:
            connections = 0
        return NetworkInfo(
            bytes_sent_mb=round(net.bytes_sent / 1e6, 2),
            bytes_recv_mb=round(net.bytes_recv / 1e6, 2),
            connections=connections,
        )

    def _collect_processes(self) -> tuple[list[ProcessInfo], int]:
        processes: list[ProcessInfo] = []
        zombie_count = 0
        try:
            collected: list[ProcessInfo] = []
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
                try:
                    info = proc.info
                    status = info.get("status", "unknown")
                    if status == psutil.STATUS_ZOMBIE:
                        zombie_count += 1
                    collected.append(
                        ProcessInfo(
                            pid=info["pid"],
                            name=info.get("name") or "unknown",
                            cpu_percent=round(info.get("cpu_percent") or 0.0, 2),
                            memory_percent=round(info.get("memory_percent") or 0.0, 2),
                            status=status,
                        )
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            processes = sorted(collected, key=lambda item: item.cpu_percent, reverse=True)[:8]
        except Exception:
            processes = []
        return processes, zombie_count

    def _collect_listening_ports(self) -> list[ListeningPortInfo]:
        output = self._run_command(["ss", "-lntupH"])
        ports: list[ListeningPortInfo] = []

        for line in output.splitlines():
            parts = re.split(r"\s+", line.strip(), maxsplit=6)
            if len(parts) < 5:
                continue

            protocol = parts[0]
            local_address = parts[4]
            process_field = parts[6] if len(parts) > 6 else ""
            address, port = self._split_host_port(local_address)

            if port <= 0:
                continue

            ports.append(
                ListeningPortInfo(
                    protocol=protocol,
                    address=address,
                    port=port,
                    process=self._extract_process_name(process_field),
                    exposed=self._is_public_bind(address),
                )
            )

        ports.sort(key=lambda item: (not item.exposed, item.port, item.process))
        return ports[:20]

    def _get_hostname(self) -> str:
        try:
            return subprocess.check_output(["hostname"], text=True).strip()
        except Exception:
            return platform.node() or "ubuntu"

    def _get_os_info(self) -> str:
        os_release = Path("/etc/os-release")
        if os_release.exists():
            try:
                content = os_release.read_text(encoding="utf-8", errors="ignore")
                for line in content.splitlines():
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
            except Exception:
                pass

        try:
            return subprocess.check_output(["lsb_release", "-d", "-s"], text=True).strip()
        except Exception:
            return "Ubuntu Linux"

    def _fallback_snapshot(self, now: str) -> SystemSnapshot:
        try:
            with open("/proc/loadavg", encoding="utf-8") as handle:
                parts = handle.read().split()
                load_1m, load_5m, load_15m = float(parts[0]), float(parts[1]), float(parts[2])
        except Exception:
            load_1m = load_5m = load_15m = 0.0

        return SystemSnapshot(
            timestamp=now,
            cpu_percent=0.0,
            cpu_count=1,
            ram_total_gb=0.0,
            ram_used_gb=0.0,
            ram_percent=0.0,
            swap_percent=0.0,
            hostname="ubuntu",
            os_info="Ubuntu Linux",
            kernel_version=platform.release(),
            load_avg_1m=load_1m,
            load_avg_5m=load_5m,
            load_avg_15m=load_15m,
        )

    def _run_command(self, command: list[str]) -> str:
        try:
            return subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return ""

    def _cached(self, key: str, ttl_seconds: float, loader: Callable[[], T]) -> T:
        now = time.time()
        cached = self._cache.get(key)
        if cached and now - cached[0] < ttl_seconds:
            return cached[1]  # type: ignore[return-value]

        value = loader()
        self._cache[key] = (now, value)
        return value

    def _split_host_port(self, value: str) -> tuple[str, int]:
        cleaned = value.rsplit("%", 1)[0]

        if cleaned.startswith("[") and "]:" in cleaned:
            host, port = cleaned[1:].rsplit("]:", 1)
            return host, self._safe_port(port)

        if cleaned.count(":") > 1 and cleaned.rsplit(":", 1)[-1].isdigit():
            host, port = cleaned.rsplit(":", 1)
            return host.strip("[]"), self._safe_port(port)

        if ":" in cleaned:
            host, port = cleaned.rsplit(":", 1)
            return host, self._safe_port(port)

        return cleaned, 0

    def _safe_port(self, value: str) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def _extract_process_name(self, process_field: str) -> str:
        match = re.search(r'"([^"]+)"', process_field)
        if match:
            return match.group(1)
        return "unknown"

    def _is_public_bind(self, address: str) -> bool:
        normalized = address.strip("[]")
        if not normalized:
            return False
        if normalized in {"127.0.0.1", "::1", "localhost"}:
            return False
        if normalized.startswith("127."):
            return False
        return normalized in {"0.0.0.0", "*", "::"} or "." in normalized or ":" in normalized

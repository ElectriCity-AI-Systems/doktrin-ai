"""
BEHAVIORAL-BASELINE - Persistent, self-learning per-host normality model.

Lernt deterministisch und erklaerbar ein lokales Normalprofil (EWMA-Mittel/Varianz
plus Haeufigkeit normaler Ports und Prozesse) und bewertet Abweichungen davon.
Kein Blackbox-Modell, keine externen Abhaengigkeiten. Die Lernrate ist gegen
Poisoning geschuetzt: gelernt wird nur, wenn der Aufrufer learn=True uebergibt
(d. h. wenn keine aktive Bedrohung/Containment vorliegt).
"""

from __future__ import annotations

import datetime
import json
import math
import os
import threading
import time
from pathlib import Path
from typing import Any


STORAGE_DIR = Path(__file__).parent.parent / "storage"
BASELINE_PATH = STORAGE_DIR / "behavioral_baseline.json"

_DEFAULTS = {
    "warmup_observations": 50,
    "alpha": 0.08,
    "flush_seconds": 20.0,
    "flush_every": 10,
    "process_track_limit": 64,
    "port_track_limit": 64,
    "rare_count_threshold": 2,
    "rare_process_cpu": 18.0,
}

_NUMERIC_METRICS = ("cpu_percent", "ram_percent", "swap_percent", "connections", "auth_failure_rate", "process_count")


class BehavioralBaseline:
    """Self-learning local behavioural baseline with explainable deviation scoring."""

    def __init__(self, *, host_id: str = "ubuntu", path: Path | None = None, config: dict[str, Any] | None = None):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.host_id = host_id
        self.path = path or BASELINE_PATH
        self.config = {**_DEFAULTS, **(config or {})}
        self.alpha = float(self.config["alpha"])
        self._lock = threading.Lock()
        self._dirty_since_flush = 0
        self._last_flush = 0.0
        self._state = self._load()

    # ── learning ────────────────────────────────────────────────────────────
    def observe(self, snapshot: dict[str, Any], security_controls: dict[str, Any] | None = None, *, learn: bool = True) -> dict[str, Any]:
        """Update the baseline with one observation. No-op for learning if learn=False."""
        controls = security_controls or {}
        if not learn:
            return self.summary()

        with self._lock:
            metrics = self._state["metrics"]
            for key, value in self._extract_numeric(snapshot, controls).items():
                self._update_metric(metrics.setdefault(key, {"mean": 0.0, "var": 0.0, "samples": 0}), float(value))

            self._learn_categoricals(snapshot)
            self._state["observations"] += 1
            self._state["updated_at"] = datetime.datetime.now().isoformat()
            self._dirty_since_flush += 1
            self._maybe_flush()
        return self.summary()

    # ── evaluation (read-only) ──────────────────────────────────────────────
    def evaluate(self, snapshot: dict[str, Any], security_controls: dict[str, Any] | None = None) -> dict[str, Any]:
        controls = security_controls or {}
        with self._lock:
            observations = int(self._state["observations"])
            maturity = min(observations / max(int(self.config["warmup_observations"]), 1), 1.0)
            numeric = self._extract_numeric(snapshot, controls)
            deviations = {key: self._zscore(key, value) for key, value in numeric.items()}

            public_ports = self._current_public_ports(snapshot)
            known_ports = self._state["ports"]
            new_public_ports = [port for port in public_ports if known_ports.get(port["key"], {}).get("count", 0) < int(self.config["rare_count_threshold"])]

            rare_processes = self._rare_processes(snapshot)

        return {
            "status": "ok",
            "maturity": round(maturity, 4),
            "observations": observations,
            "warmed_up": observations >= int(self.config["warmup_observations"]),
            "deviations": {key: round(val, 3) for key, val in deviations.items()},
            "new_public_ports": new_public_ports,
            "rare_processes": rare_processes,
        }

    def summary(self) -> dict[str, Any]:
        with self._lock:
            observations = int(self._state["observations"])
            metrics = {
                key: {"mean": round(float(data.get("mean", 0.0)), 3), "stddev": round(math.sqrt(max(float(data.get("var", 0.0)), 0.0)), 3)}
                for key, data in self._state["metrics"].items()
            }
            top_ports = sorted(self._state["ports"].items(), key=lambda kv: kv[1].get("count", 0), reverse=True)[:12]
            top_processes = sorted(self._state["processes"].items(), key=lambda kv: kv[1].get("count", 0), reverse=True)[:12]
            return {
                "status": "ok",
                "host_id": self.host_id,
                "path": str(self.path),
                "observations": observations,
                "maturity": round(min(observations / max(int(self.config["warmup_observations"]), 1), 1.0), 4),
                "warmed_up": observations >= int(self.config["warmup_observations"]),
                "updated_at": self._state.get("updated_at"),
                "metrics": metrics,
                "known_public_ports": [key for key, _ in top_ports],
                "known_processes": [key for key, _ in top_processes],
                "tracked_ports": len(self._state["ports"]),
                "tracked_processes": len(self._state["processes"]),
            }

    def flush(self) -> None:
        with self._lock:
            self._write_state()

    # ── internals ───────────────────────────────────────────────────────────
    def _extract_numeric(self, snapshot: dict[str, Any], controls: dict[str, Any]) -> dict[str, float]:
        network = snapshot.get("network") or {}
        return {
            "cpu_percent": float(snapshot.get("cpu_percent", 0.0) or 0.0),
            "ram_percent": float(snapshot.get("ram_percent", 0.0) or 0.0),
            "swap_percent": float(snapshot.get("swap_percent", 0.0) or 0.0),
            "connections": float((network or {}).get("connections", 0) or 0),
            "auth_failure_rate": float(controls.get("failed_auth_events_recent", 0) or 0),
            "process_count": float(len(snapshot.get("top_processes", []) or [])),
        }

    def _update_metric(self, metric: dict[str, Any], value: float) -> None:
        samples = int(metric.get("samples", 0))
        if samples == 0:
            metric["mean"] = value
            metric["var"] = 0.0
        else:
            delta = value - float(metric["mean"])
            metric["mean"] = float(metric["mean"]) + self.alpha * delta
            metric["var"] = (1.0 - self.alpha) * (float(metric["var"]) + self.alpha * delta * delta)
        metric["samples"] = samples + 1

    def _zscore(self, key: str, value: float) -> float:
        metric = self._state["metrics"].get(key)
        if not metric or int(metric.get("samples", 0)) < 2:
            return 0.0
        stddev = math.sqrt(max(float(metric.get("var", 0.0)), 0.0))
        if stddev < 1e-6:
            # Stabile Konstante: jede Abweichung ist auffaellig, aber gedeckelt.
            return 0.0 if abs(value - float(metric["mean"])) < 1e-6 else 4.0
        return (value - float(metric["mean"])) / stddev

    def _learn_categoricals(self, snapshot: dict[str, Any]) -> None:
        now = datetime.datetime.now().isoformat()
        ports = self._state["ports"]
        for port in self._current_public_ports(snapshot):
            entry = ports.setdefault(port["key"], {"count": 0, "first_seen": now})
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["last_seen"] = now
        self._prune(ports, int(self.config["port_track_limit"]))

        processes = self._state["processes"]
        for proc in snapshot.get("top_processes", []) or []:
            name = str(proc.get("name", "") or "unknown")
            entry = processes.setdefault(name, {"count": 0, "first_seen": now})
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["last_seen"] = now
        self._prune(processes, int(self.config["process_track_limit"]))

    def _current_public_ports(self, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen: set[str] = set()
        for port in snapshot.get("listening_ports", []) or []:
            if not port.get("exposed"):
                continue
            proto = "tcp" if str(port.get("protocol", "")).lower().startswith("tcp") else "udp"
            key = f"{int(port.get('port', 0) or 0)}/{proto}"
            if key in seen:
                continue
            seen.add(key)
            result.append({"key": key, "port": int(port.get("port", 0) or 0), "protocol": proto, "process": str(port.get("process", "unknown"))})
        return result

    def _rare_processes(self, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
        rare: list[dict[str, Any]] = []
        threshold = int(self.config["rare_count_threshold"])
        cpu_floor = float(self.config["rare_process_cpu"])
        for proc in snapshot.get("top_processes", []) or []:
            name = str(proc.get("name", "") or "unknown")
            cpu = float(proc.get("cpu_percent", 0.0) or 0.0)
            count = int(self._state["processes"].get(name, {}).get("count", 0))
            if count < threshold and cpu >= cpu_floor:
                rare.append({"name": name, "cpu_percent": round(cpu, 2), "learned_count": count, "pid": proc.get("pid")})
        return rare

    def _prune(self, table: dict[str, Any], limit: int) -> None:
        if len(table) <= limit:
            return
        ordered = sorted(table.items(), key=lambda kv: kv[1].get("count", 0), reverse=True)
        for key, _ in ordered[limit:]:
            table.pop(key, None)

    def _maybe_flush(self) -> None:
        now = time.time()
        if self._dirty_since_flush >= int(self.config["flush_every"]) or (now - self._last_flush) >= float(self.config["flush_seconds"]):
            self._write_state()

    def _write_state(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(self._state, ensure_ascii=True, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)
            self._dirty_since_flush = 0
            self._last_flush = time.time()
        except OSError:
            pass

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "metrics" in data:
                data.setdefault("ports", {})
                data.setdefault("processes", {})
                data.setdefault("observations", 0)
                return data
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            pass
        return {
            "version": 1,
            "host_id": self.host_id,
            "observations": 0,
            "updated_at": None,
            "metrics": {},
            "ports": {},
            "processes": {},
        }

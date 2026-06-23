"""
TETRAGON-ADAPTER - Optional normalization of local Tetragon runtime events.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
from pathlib import Path


class TetragonAdapter:
    def __init__(self, config: dict[str, object] | None = None):
        self.config = config or {}

    def presence(self) -> dict[str, object]:
        enabled = bool(self.config.get("enabled", False))
        binaries = [str(item) for item in self.config.get("binary_candidates", []) if str(item).strip()]
        log_paths = [Path(str(item)) for item in self.config.get("log_paths", []) if str(item).strip()]
        detected_binary = next((binary for binary in binaries if shutil.which(binary)), "")
        detected_path = next((str(path) for path in log_paths if path.exists()), "")
        detected = bool(detected_binary or detected_path)
        return {
            "source": "tetragon",
            "enabled": enabled,
            "detected": detected,
            "available": enabled and detected,
            "binary": detected_binary,
            "path": detected_path,
        }

    def collect(self, limit: int = 25) -> list[dict[str, object]]:
        status = self.presence()
        if not status["available"]:
            return []
        path = Path(str(status["path"]))
        if not path.exists():
            return []
        lines = self._tail(path, limit)
        events: list[dict[str, object]] = []
        for line in lines:
            item = self._parse_line(line)
            events.append(item)
        return events

    def _parse_line(self, line: str) -> dict[str, object]:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = {"summary": line}
        event_type = str(data.get("type") or data.get("event_type") or "runtime_process")
        summary = str(
            data.get("summary")
            or data.get("message")
            or data.get("process_exec")
            or data.get("binary")
            or event_type
        )
        severity = str(data.get("severity") or data.get("level") or "MEDIUM").upper()
        timestamp = str(data.get("time") or data.get("timestamp") or dt.datetime.now().isoformat())
        correlation = str(data.get("process") or data.get("parent") or event_type)
        event_id = hashlib.sha256(f"tetragon|{timestamp}|{summary}".encode("utf-8")).hexdigest()[:24]
        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "severity": severity,
            "subsystem": "runtime.tetragon",
            "signal_type": event_type,
            "summary": summary,
            "correlation_id": correlation,
            "risk_score": float(data.get("risk_score", 0.45 if severity in {"HIGH", "CRITICAL"} else 0.2)),
            "raw": data,
        }

    def _tail(self, path: Path, limit: int) -> list[str]:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []
        return lines[-max(int(limit), 1):]

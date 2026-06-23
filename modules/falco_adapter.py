"""
FALCO-ADAPTER - Optional normalization of local Falco alerts.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
from pathlib import Path


PRIORITY_MAP = {
    "emergency": "CRITICAL",
    "alert": "CRITICAL",
    "critical": "CRITICAL",
    "error": "HIGH",
    "warning": "MEDIUM",
    "notice": "LOW",
    "informational": "LOW",
    "debug": "LOW",
}


class FalcoAdapter:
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
            "source": "falco",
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
        return [self._parse_line(line) for line in lines]

    def _parse_line(self, line: str) -> dict[str, object]:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = {"output": line}
        priority = str(data.get("priority") or data.get("severity") or "warning").lower()
        severity = PRIORITY_MAP.get(priority, "MEDIUM")
        summary = str(data.get("output") or data.get("rule") or data.get("message") or "Falco alert")
        timestamp = str(data.get("time") or data.get("timestamp") or dt.datetime.now().isoformat())
        event_type = str(data.get("rule") or data.get("output_fields", {}).get("evt.type") or "falco_rule_match")
        correlation = str(data.get("output_fields", {}).get("proc.pid") or event_type)
        event_id = hashlib.sha256(f"falco|{timestamp}|{summary}".encode("utf-8")).hexdigest()[:24]
        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "severity": severity,
            "subsystem": "runtime.falco",
            "signal_type": event_type,
            "summary": summary,
            "correlation_id": correlation,
            "risk_score": 0.55 if severity in {"HIGH", "CRITICAL"} else 0.25,
            "raw": data,
        }

    def _tail(self, path: Path, limit: int) -> list[str]:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []
        return lines[-max(int(limit), 1):]

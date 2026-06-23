"""
RUNTIME-ADAPTER - Optional aggregation of runtime security sources.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from modules.falco_adapter import FalcoAdapter
from modules.tetragon_adapter import TetragonAdapter


CONFIG_PATH = Path(__file__).parent.parent / "config" / "runtime_sources.yaml"


@dataclass
class RuntimeEvent:
    event_id: str
    timestamp: str
    severity: str
    subsystem: str
    signal_type: str
    summary: str
    correlation_id: str
    risk_score: float
    raw: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["risk_score"] = round(float(self.risk_score), 4)
        return payload


class RuntimeSecurityAdapter:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self._events: list[RuntimeEvent] = []
        self._status: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        self.rescan()
        return self.summary()

    def rescan(self, limit: int = 40) -> dict[str, object]:
        enabled = bool(self._config.get("enabled", False))
        adapters = {
            "tetragon": TetragonAdapter(self._source_config("tetragon")),
            "falco": FalcoAdapter(self._source_config("falco")),
        }
        statuses: dict[str, object] = {}
        events: list[RuntimeEvent] = []
        per_source = max(int(limit // max(len(adapters), 1)), 5)
        if enabled:
            for name, adapter in adapters.items():
                statuses[name] = adapter.presence()
                for raw in adapter.collect(per_source):
                    events.append(RuntimeEvent(**raw))
        else:
            statuses = {
                name: {"source": name, "enabled": False, "detected": False, "available": False}
                for name in adapters
            }

        events.sort(key=lambda item: item.timestamp, reverse=True)
        self._events = events[:limit]
        self._status = {
            "enabled": enabled,
            "sources": statuses,
            "last_rescan_at": dt.datetime.now().isoformat(),
        }
        return self.summary()

    def summary(self) -> dict[str, object]:
        events = [item.to_dict() for item in self._events]
        high_severity = sum(1 for item in self._events if item.severity in {"HIGH", "CRITICAL"})
        return {
            "status": "ok" if self._status else "unconfigured",
            "enabled": bool(self._status.get("enabled", False)),
            "sources": self._status.get("sources", {}),
            "last_rescan_at": self._status.get("last_rescan_at"),
            "event_count": len(events),
            "high_severity_events": high_severity,
            "events": events,
        }

    def events(self, limit: int = 50) -> list[dict[str, object]]:
        return [item.to_dict() for item in self._events[:limit]]

    def _source_config(self, source_name: str) -> dict[str, object]:
        value = self._config.get(source_name, {})
        return value if isinstance(value, dict) else {}

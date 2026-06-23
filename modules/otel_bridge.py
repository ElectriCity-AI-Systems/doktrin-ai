"""
OTEL-BRIDGE - Optional export of local telemetry to an OpenTelemetry collector.
"""

from __future__ import annotations

import datetime as dt
import json
import urllib.error
import urllib.request
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "otel.yaml"


class OTelBridge:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self._last_export_at: str | None = None
        self._last_error: str | None = None
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.status()

    def status(self) -> dict[str, object]:
        endpoint = str(self._config.get("collector_endpoint", ""))
        enabled = bool(self._config.get("enabled", False)) and bool(endpoint)
        return {
            "enabled": enabled,
            "configured": bool(self._config),
            "collector_endpoint": endpoint,
            "protocol": str(self._config.get("protocol", "http-json")),
            "timeout_seconds": int(self._config.get("timeout_seconds", 2) or 2),
            "service_name": str(self._config.get("service_name", "doktrin-ai")),
            "feature_flags": dict(self._config.get("feature_flags", {})) if isinstance(self._config.get("feature_flags"), dict) else {},
            "last_export_at": self._last_export_at,
            "last_error": self._last_error,
        }

    def emit_batch(self, events: list[dict[str, object]]) -> dict[str, object]:
        status = self.status()
        if not status["enabled"]:
            return {"success": False, "skipped": True, "reason": "OTel-Export ist deaktiviert oder unvollstaendig konfiguriert."}
        if not events:
            return {"success": True, "skipped": True, "reason": "Keine Events zu exportieren."}

        payload = {
            "resource": {
                "service.name": status["service_name"],
                "service.namespace": "doktrin-ai",
            },
            "events": events,
        }
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        request = urllib.request.Request(
            str(status["collector_endpoint"]),
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=int(status["timeout_seconds"])) as response:
                self._last_export_at = dt.datetime.now().isoformat()
                self._last_error = None
                return {
                    "success": True,
                    "status_code": getattr(response, "status", 200),
                    "exported_events": len(events),
                }
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self._last_error = str(exc)
            return {
                "success": False,
                "exported_events": 0,
                "error": str(exc),
            }

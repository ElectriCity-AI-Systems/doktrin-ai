"""
TELEMETRY-HUB - Unified local telemetry plane with optional OTel export.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

from modules.otel_bridge import OTelBridge


STORAGE_DIR = Path(__file__).parent.parent / "storage"
JSONL_PATH = STORAGE_DIR / "telemetry.jsonl"
SQLITE_PATH = STORAGE_DIR / "telemetry.db"


@dataclass
class TelemetryEvent:
    event_id: str
    timestamp: str
    host_id: str
    doctrine_state: str
    severity: str
    subsystem: str
    action_id: str
    trace_id: str
    correlation_id: str
    risk_score: float
    rollback_available: bool
    message: str
    payload: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["risk_score"] = round(float(self.risk_score), 4)
        return payload


class TelemetryHub:
    def __init__(
        self,
        *,
        host_id: str = "ubuntu",
        jsonl_path: Path | None = None,
        sqlite_path: Path | None = None,
        otel_bridge: OTelBridge | None = None,
    ):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.host_id = host_id
        self.jsonl_path = jsonl_path or JSONL_PATH
        self.sqlite_path = sqlite_path or SQLITE_PATH
        self.otel_bridge = otel_bridge or OTelBridge()
        self._lock = threading.Lock()
        self._dedupe_cache: dict[str, float] = {}
        self._init_db()

    def emit(
        self,
        *,
        doctrine_state: str,
        severity: str,
        subsystem: str,
        message: str,
        action_id: str = "",
        trace_id: str = "",
        correlation_id: str = "",
        risk_score: float = 0.0,
        rollback_available: bool = False,
        payload: dict[str, object] | None = None,
        dedupe_key: str | None = None,
        ttl_seconds: int = 15,
    ) -> dict[str, object]:
        now = dt.datetime.now()
        event_payload = payload or {}
        dedupe_key = dedupe_key or ""
        if dedupe_key and self._is_duplicate(dedupe_key, now.timestamp(), ttl_seconds):
            return {
                "success": True,
                "deduplicated": True,
                "subsystem": subsystem,
                "action_id": action_id,
                "correlation_id": correlation_id,
            }

        event = TelemetryEvent(
            event_id=self._event_id(now.isoformat(), subsystem, action_id, correlation_id, message, event_payload),
            timestamp=now.isoformat(),
            host_id=self.host_id,
            doctrine_state=doctrine_state,
            severity=str(severity).upper(),
            subsystem=subsystem,
            action_id=action_id,
            trace_id=trace_id or self._trace_id(correlation_id or subsystem),
            correlation_id=correlation_id or subsystem,
            risk_score=float(risk_score or 0.0),
            rollback_available=bool(rollback_available),
            message=message,
            payload=event_payload,
        )
        record = event.to_dict()
        with self._lock:
            self._append_jsonl(record)
            self._insert_sqlite(record)
        self.otel_bridge.emit_batch([record])
        return {"success": True, "event": record}

    def stream(self, limit: int = 50) -> list[dict[str, object]]:
        query = """
            SELECT event_id, timestamp, host_id, doctrine_state, severity, subsystem, action_id,
                   trace_id, correlation_id, risk_score, rollback_available, message, payload
            FROM telemetry_events
            ORDER BY timestamp DESC
            LIMIT ?
        """
        with sqlite3.connect(self.sqlite_path) as connection:
            rows = connection.execute(query, (max(int(limit), 1),)).fetchall()
        events = []
        for row in rows:
            events.append(
                {
                    "event_id": row[0],
                    "timestamp": row[1],
                    "host_id": row[2],
                    "doctrine_state": row[3],
                    "severity": row[4],
                    "subsystem": row[5],
                    "action_id": row[6],
                    "trace_id": row[7],
                    "correlation_id": row[8],
                    "risk_score": row[9],
                    "rollback_available": bool(row[10]),
                    "message": row[11],
                    "payload": self._decode_payload(row[12]),
                }
            )
        return events

    def summary(self) -> dict[str, object]:
        with sqlite3.connect(self.sqlite_path) as connection:
            total = connection.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0]
            by_severity = {
                severity: count
                for severity, count in connection.execute(
                    "SELECT severity, COUNT(*) FROM telemetry_events GROUP BY severity"
                ).fetchall()
            }
            by_subsystem = {
                subsystem: count
                for subsystem, count in connection.execute(
                    "SELECT subsystem, COUNT(*) FROM telemetry_events GROUP BY subsystem"
                ).fetchall()
            }
        recent = self.stream(12)
        latest_risk = recent[0]["risk_score"] if recent else 0.0
        return {
            "status": "ok",
            "storage": {
                "jsonl_path": str(self.jsonl_path),
                "sqlite_path": str(self.sqlite_path),
            },
            "total_events": int(total),
            "latest_risk_score": round(float(latest_risk), 4),
            "by_severity": by_severity,
            "by_subsystem": by_subsystem,
            "recent": recent,
            "otel": self.otel_bridge.status(),
        }

    def _init_db(self):
        with sqlite3.connect(self.sqlite_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    doctrine_state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    subsystem TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0,
                    rollback_available INTEGER NOT NULL DEFAULT 0,
                    message TEXT NOT NULL,
                    payload TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp ON telemetry_events(timestamp DESC)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_subsystem ON telemetry_events(subsystem)")

    def _append_jsonl(self, payload: dict[str, object]):
        with self.jsonl_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=True, sort_keys=True) + "\n")

    def _insert_sqlite(self, payload: dict[str, object]):
        with sqlite3.connect(self.sqlite_path) as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO telemetry_events (
                    event_id, timestamp, host_id, doctrine_state, severity, subsystem, action_id,
                    trace_id, correlation_id, risk_score, rollback_available, message, payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["event_id"],
                    payload["timestamp"],
                    payload["host_id"],
                    payload["doctrine_state"],
                    payload["severity"],
                    payload["subsystem"],
                    payload["action_id"],
                    payload["trace_id"],
                    payload["correlation_id"],
                    float(payload["risk_score"]),
                    1 if payload["rollback_available"] else 0,
                    payload["message"],
                    json.dumps(payload["payload"], sort_keys=True),
                ),
            )

    def _decode_payload(self, value: str) -> dict[str, object]:
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {"raw": value}

    def _is_duplicate(self, key: str, now_ts: float, ttl_seconds: int) -> bool:
        previous = self._dedupe_cache.get(key)
        self._dedupe_cache[key] = now_ts
        return previous is not None and now_ts - previous < ttl_seconds

    def _event_id(
        self,
        timestamp: str,
        subsystem: str,
        action_id: str,
        correlation_id: str,
        message: str,
        payload: dict[str, object],
    ) -> str:
        raw = "|".join(
            [
                timestamp,
                subsystem,
                action_id,
                correlation_id,
                message,
                json.dumps(payload, sort_keys=True),
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _trace_id(self, seed: str) -> str:
        value = f"{seed}|{self.host_id}"
        return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

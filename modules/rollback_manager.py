"""
ROLLBACK-MANAGER — Audit log + file snapshot management.
Implements §3.7 Reversibilität, §13 Rollback-Gesetz, §14 Beobachtbarkeit.
"""

from __future__ import annotations
import json
import shutil
import datetime
import hashlib
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Callable


AUDIT_LOG_PATH = Path(__file__).parent.parent / "audit_log.jsonl"
SNAPSHOTS_DIR  = Path(__file__).parent.parent / ".snapshots"


@dataclass
class ActionRecord:
    action_id: str
    timestamp: str
    action_type: str        # "observe" | "recommend" | "apply" | "rollback"
    description: str
    before_state: str | None
    after_state: str | None
    rollback_available: bool
    approved_by: str        # "user" | "system" | "pending"
    risk_level: str         # "LOW" | "MEDIUM" | "HIGH"
    doctrine_state: str
    resonance: str
    metadata: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["metadata"] = self.metadata or {}
        return payload


class RollbackManager:
    """
    Maintains an append-only audit log and file snapshots.
    Doctrine §3.7: Every significant mutation must be reversible.
    """

    def __init__(self):
        SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
        self._records: list[ActionRecord] = []
        self._timed_rollbacks: list[dict[str, object]] = []
        self._load_existing()

    # ── Audit log ──────────────────────────────

    def _load_existing(self):
        """Load existing audit log from disk."""
        if AUDIT_LOG_PATH.exists():
            try:
                with open(AUDIT_LOG_PATH, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            data = json.loads(line)
                            self._records.append(ActionRecord(**data))
            except Exception:
                pass

    def record(
        self,
        action_type: str,
        description: str,
        before_state: str | None = None,
        after_state: str | None = None,
        rollback_available: bool = False,
        approved_by: str = "pending",
        risk_level: str = "LOW",
        doctrine_state: str = "observe_only",
        resonance: str = "LOW",
        metadata: dict[str, object] | None = None,
    ) -> ActionRecord:
        """Append an action record to the audit log."""
        ts = datetime.datetime.now().isoformat()
        action_id = hashlib.sha256(f"{ts}{description}".encode()).hexdigest()[:12]
        record = ActionRecord(
            action_id=action_id,
            timestamp=ts,
            action_type=action_type,
            description=description,
            before_state=before_state,
            after_state=after_state,
            rollback_available=rollback_available,
            approved_by=approved_by,
            risk_level=risk_level,
            doctrine_state=doctrine_state,
            resonance=resonance,
            metadata=metadata or {},
        )
        self._records.append(record)
        # Append only — tamper-evident (§21)
        with open(AUDIT_LOG_PATH, "a") as f:
            f.write(json.dumps(record.to_dict()) + "\n")
        return record

    # ── File snapshots ──────────────────────────

    def snapshot_file(self, filepath: str | Path) -> str | None:
        """
        Create a before-state snapshot of a file.
        Returns snapshot path, or None if file doesn't exist.
        """
        src = Path(filepath)
        if not src.exists():
            return None
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        snap_name = f"{src.name}.{ts}.snap"
        dest = SNAPSHOTS_DIR / snap_name
        try:
            shutil.copy2(src, dest)
            return str(dest)
        except Exception:
            return None

    def restore_snapshot(self, snapshot_path: str, target_path: str) -> bool:
        """
        Restore a file from snapshot.
        Returns True on success.
        """
        snap = Path(snapshot_path)
        tgt = Path(target_path)
        if not snap.exists():
            return False
        try:
            shutil.copy2(snap, tgt)
            self.record(
                action_type="rollback",
                description=f"Rollback: {tgt.name} aus Snapshot {snap.name} wiederhergestellt.",
                rollback_available=False,
                approved_by="user",
                risk_level="LOW",
            )
            return True
        except Exception:
            return False

    def snapshot_structured_state(self, name: str, payload: dict[str, object]) -> str | None:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in name)
        dest = SNAPSHOTS_DIR / f"{safe_name}.{ts}.json"
        try:
            dest.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            return str(dest)
        except Exception:
            return None

    def load_snapshot_payload(self, snapshot_path: str | Path) -> dict[str, object] | None:
        path = Path(snapshot_path)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def schedule_timed_rollback(
        self,
        execution_id: str,
        action_id: str,
        delay_seconds: int,
        description: str,
        metadata: dict[str, object] | None = None,
    ) -> dict[str, object]:
        due_at = datetime.datetime.now() + datetime.timedelta(seconds=max(int(delay_seconds), 0))
        item = {
            "execution_id": execution_id,
            "action_id": action_id,
            "description": description,
            "due_at": due_at.isoformat(),
            "metadata": metadata or {},
        }
        self._timed_rollbacks.append(item)
        return item

    def list_timed_rollbacks(self) -> list[dict[str, object]]:
        return list(self._timed_rollbacks)

    def cancel_timed_rollback(self, execution_or_action_id: str) -> int:
        kept: list[dict[str, object]] = []
        removed = 0
        for item in self._timed_rollbacks:
            if execution_or_action_id in {str(item.get("execution_id", "")), str(item.get("action_id", ""))}:
                removed += 1
                continue
            kept.append(item)
        self._timed_rollbacks = kept
        return removed

    def consume_due_rollbacks(self, now: datetime.datetime | None = None) -> list[dict[str, object]]:
        now = now or datetime.datetime.now()
        due: list[dict[str, object]] = []
        pending: list[dict[str, object]] = []
        for item in self._timed_rollbacks:
            try:
                due_at = datetime.datetime.fromisoformat(str(item["due_at"]))
            except (KeyError, ValueError):
                due_at = now
            if due_at <= now:
                due.append(item)
            else:
                pending.append(item)
        self._timed_rollbacks = pending
        return due

    # ── Queries ────────────────────────────────

    def get_recent(self, limit: int = 50) -> list[dict]:
        return [r.to_dict() for r in reversed(self._records[-limit:])]

    def get_stats(self) -> dict:
        total = len(self._records)
        by_type: dict[str, int] = {}
        for r in self._records:
            by_type[r.action_type] = by_type.get(r.action_type, 0) + 1
        return {
            "total_records": total,
            "by_type": by_type,
            "audit_log_path": str(AUDIT_LOG_PATH),
        }

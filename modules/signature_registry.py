"""
SIGNATURE-REGISTRY - Local append-only registry for trust verification outcomes.
"""

from __future__ import annotations

import json
from pathlib import Path


STORAGE_DIR = Path(__file__).parent.parent / "storage"
REGISTRY_PATH = STORAGE_DIR / "signature_registry.jsonl"


class SignatureRegistry:
    def __init__(self, registry_path: Path | None = None):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.registry_path = registry_path or REGISTRY_PATH
        self._records: list[dict[str, object]] = []
        self._load()

    def record(self, payload: dict[str, object]) -> dict[str, object]:
        record = dict(payload)
        self._records.append(record)
        with self.registry_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def latest(self, artifact_id: str) -> dict[str, object] | None:
        for record in reversed(self._records):
            if str(record.get("artifact_id", "")) == artifact_id:
                return dict(record)
        return None

    def list_artifacts(self, limit: int = 50) -> list[dict[str, object]]:
        return [dict(item) for item in self._records[-max(int(limit), 1):]][::-1]

    def summary(self) -> dict[str, object]:
        verified = 0
        required = 0
        for record in self._records:
            if bool(record.get("verified", False)):
                verified += 1
            if bool(record.get("required", False)):
                required += 1
        return {
            "registry_path": str(self.registry_path),
            "records": len(self._records),
            "verified_records": verified,
            "required_records": required,
            "recent": self.list_artifacts(10),
        }

    def _load(self):
        if not self.registry_path.exists():
            return
        try:
            with self.registry_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    self._records.append(json.loads(line))
        except (OSError, json.JSONDecodeError):
            self._records = []

"""
DOCTRINE-MEMORY - Persistent memory of doctrine verdicts and recurring blockers.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


STORAGE_DIR = Path(__file__).parent.parent / "storage"
MEMORY_PATH = STORAGE_DIR / "doctrine_memory.jsonl"


class DoctrineMemory:
    def __init__(self, memory_path: Path | None = None):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.memory_path = memory_path or MEMORY_PATH
        self._entries: list[dict[str, object]] = []
        self._last_fingerprint = ""
        self._load()

    def remember(
        self,
        *,
        doctrine: dict[str, object],
        verdict: dict[str, object],
        management: dict[str, object] | None = None,
    ) -> dict[str, object]:
        payload = {
            "state": doctrine.get("state", "observe_only"),
            "resonance": doctrine.get("resonance", "LOW"),
            "recommended_state": verdict.get("recommended_state", "observe_only"),
            "cognitive_mode": verdict.get("cognitive_mode", "observe_brain"),
            "arbitration_mode": verdict.get("arbitration_mode", "priority_guarded"),
            "blocked_domains": verdict.get("blocked_domains", []),
            "top_tensions": [item.get("tension_id", "") for item in verdict.get("tensions", [])[:3] if isinstance(item, dict)],
            "summary": verdict.get("summary", ""),
            "management": management or {},
        }
        fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        if fingerprint == self._last_fingerprint:
            return {"recorded": False, "reason": "deduplicated", "fingerprint": fingerprint}
        self._last_fingerprint = fingerprint
        entry = {
            "entry_id": fingerprint[:16],
            "fingerprint": fingerprint,
            **payload,
        }
        self._entries.append(entry)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return {"recorded": True, "entry": entry}

    def summary(self, limit: int = 20) -> dict[str, object]:
        recent = self._entries[-max(int(limit), 1):][::-1]
        blocker_counts: dict[str, int] = {}
        mode_counts: dict[str, int] = {}
        for entry in self._entries:
            mode = str(entry.get("cognitive_mode", "observe_brain"))
            mode_counts[mode] = mode_counts.get(mode, 0) + 1
            for blocker in entry.get("blocked_domains", []) if isinstance(entry.get("blocked_domains"), list) else []:
                blocker_counts[str(blocker)] = blocker_counts.get(str(blocker), 0) + 1
        recurring = [
            {"domain": domain, "count": count}
            for domain, count in sorted(blocker_counts.items(), key=lambda item: (-item[1], item[0]))
        ][:8]
        return {
            "memory_path": str(self.memory_path),
            "entries": len(self._entries),
            "recent": recent,
            "recurring_blockers": recurring,
            "cognitive_modes": mode_counts,
            "last": recent[0] if recent else None,
        }

    def _load(self):
        if not self.memory_path.exists():
            return
        try:
            with self.memory_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    self._entries.append(entry)
                    self._last_fingerprint = str(entry.get("fingerprint", self._last_fingerprint))
        except (OSError, json.JSONDecodeError):
            self._entries = []
            self._last_fingerprint = ""

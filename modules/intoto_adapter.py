"""
IN-TOTO-ADAPTER - Optional local normalization of in-toto style step records.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path


class IntotoAdapter:
    def __init__(self, binary_candidates: list[str] | None = None):
        self.binary_candidates = binary_candidates or ["in-toto-verify", "in-toto-run"]

    def presence(self) -> dict[str, object]:
        located = [shutil.which(candidate) for candidate in self.binary_candidates]
        located = [item for item in located if item]
        return {
            "available": bool(located),
            "binary": located[0] if located else "",
            "binary_candidates": list(self.binary_candidates),
        }

    def normalize_steps(self, link_paths: list[str | Path]) -> list[dict[str, object]]:
        records: list[dict[str, object]] = []
        for link_path in link_paths:
            path = Path(link_path)
            if not path.exists():
                continue
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            records.append(
                {
                    "step_name": str(payload.get("name") or payload.get("_type") or path.stem),
                    "step_type": "in_toto",
                    "materials": payload.get("materials", {}),
                    "products": payload.get("products", {}),
                    "byproducts": payload.get("byproducts", {}),
                    "command": payload.get("command", []),
                    "raw": payload,
                }
            )
        return records

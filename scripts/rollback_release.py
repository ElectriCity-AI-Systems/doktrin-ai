#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path


def rollback_release(target_dir: Path, *, dry_run: bool = False) -> dict[str, object]:
    state_path = target_dir / ".doktrin_release_state.json"
    if not state_path.exists():
        return {"success": False, "reason": "Kein Release-State vorhanden."}
    state = json.loads(state_path.read_text(encoding="utf-8"))
    previous = str(state.get("previous_release", ""))
    if not previous:
        return {"success": False, "reason": "Kein vorheriges Release bekannt."}
    if dry_run:
        return {"success": True, "dry_run": True, "rollback_target": previous}
    state["current_release"], state["previous_release"] = previous, str(state.get("current_release", ""))
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    return {"success": True, "rollback_target": previous}


def main() -> int:
    parser = argparse.ArgumentParser(description="Rollback to previous DOKTRIN-AI release.")
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    result = rollback_release(Path(args.target_dir), dry_run=args.dry_run)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())

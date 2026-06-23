#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from scripts.install_release import install_release


def upgrade_release(bundle_dir: Path, target_dir: Path, *, dry_run: bool = False, skip_deps: bool = False) -> dict[str, object]:
    state_path = target_dir / ".doktrin_release_state.json"
    previous = {}
    if state_path.exists():
        previous = json.loads(state_path.read_text(encoding="utf-8"))
    result = install_release(bundle_dir, target_dir, dry_run=dry_run, skip_deps=skip_deps)
    if result.get("success") and not dry_run:
        state = {
            "current_release": result.get("release_root", ""),
            "previous_release": previous.get("current_release", ""),
            "venv": result.get("venv", ""),
            "skip_deps": skip_deps,
        }
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        result["previous_release"] = state["previous_release"]
    elif dry_run:
        result["previous_release"] = previous.get("current_release", "")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Upgrade a DOKTRIN-AI release bundle.")
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-deps", action="store_true")
    args = parser.parse_args()
    result = upgrade_release(Path(args.bundle_dir), Path(args.target_dir), dry_run=args.dry_run, skip_deps=args.skip_deps)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())

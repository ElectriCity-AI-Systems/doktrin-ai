#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from modules.install_doctor import InstallDoctor


def main() -> int:
    parser = argparse.ArgumentParser(description="Run DOKTRIN-AI install doctor.")
    parser.add_argument("--bundle-dir")
    parser.add_argument("--target-dir")
    args = parser.parse_args()
    result = InstallDoctor().run(
        bundle_dir=Path(args.bundle_dir) if args.bundle_dir else None,
        target_dir=Path(args.target_dir) if args.target_dir else None,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") != "block" else 1


if __name__ == "__main__":
    raise SystemExit(main())

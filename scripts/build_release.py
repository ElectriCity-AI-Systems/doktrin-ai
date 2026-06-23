#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json

from modules.release_builder import ReleaseBuilder


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a deterministic DOKTRIN-AI release bundle.")
    parser.add_argument("--profile", default="dev", choices=["dev", "pilot", "prod", "sovereign"])
    args = parser.parse_args()
    result = ReleaseBuilder().build(args.profile)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())

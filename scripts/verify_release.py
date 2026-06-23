#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from modules.release_builder import ReleaseBuilder


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a DOKTRIN-AI release bundle.")
    parser.add_argument("--bundle-dir", required=True)
    args = parser.parse_args()
    result = ReleaseBuilder().verify(Path(args.bundle_dir))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())

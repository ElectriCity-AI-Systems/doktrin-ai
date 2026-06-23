"""
CONFIG-SEALER - Separation of shippable config templates and local secret overlays.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path


TEMPLATES_DIR = Path(__file__).parent.parent / "config" / "templates"


class ConfigSealer:
    def __init__(self, templates_dir: Path | None = None):
        self.templates_dir = templates_dir or TEMPLATES_DIR
        self.templates_dir.mkdir(parents=True, exist_ok=True)

    def generate_templates(self, target_dir: Path) -> dict[str, object]:
        target_dir.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for path in sorted(self.templates_dir.glob("*")):
            if not path.is_file():
                continue
            target = target_dir / path.name
            shutil.copy2(path, target)
            written.append(str(target))
        return {
            "status": "ok",
            "target_dir": str(target_dir),
            "written": written,
        }

    def seal_metadata(self, *, environment: str, overlay_keys: list[str] | None = None) -> dict[str, object]:
        return {
            "environment": environment,
            "overlay_keys": sorted(set(overlay_keys or [])),
            "sealed": True,
        }

    def status(self) -> dict[str, object]:
        return {
            "templates_dir": str(self.templates_dir),
            "templates": [path.name for path in sorted(self.templates_dir.glob("*")) if path.is_file()],
        }

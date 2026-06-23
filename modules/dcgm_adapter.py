"""
DCGM-ADAPTER - Optional DCGM enrichment for GPU health.
"""

from __future__ import annotations

import shutil
import subprocess


class DCGMAdapter:
    def detect(self) -> dict[str, object]:
        binary = shutil.which("dcgmi")
        return {"available": bool(binary), "binary": binary or ""}

    def snapshot(self) -> dict[str, object]:
        detection = self.detect()
        if not detection["available"]:
            return {"available": False, "devices": [], "details": {}}
        try:
            output = subprocess.check_output(
                ["dcgmi", "discovery", "-l"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            return {"available": False, "devices": [], "details": {}}
        devices = [line.strip() for line in output.splitlines() if line.strip()]
        return {
            "available": True,
            "devices": devices,
            "details": {"discovery": devices},
        }

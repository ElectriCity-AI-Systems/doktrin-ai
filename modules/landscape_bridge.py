"""
LANDSCAPE-BRIDGE - Optional read-only interoperability with Ubuntu Landscape.
"""

from __future__ import annotations

import configparser
import json
import shutil
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "landscape_bridge.yaml"


class LandscapeBridge:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.snapshot()

    def snapshot(self) -> dict[str, object]:
        enabled = bool(self._config.get("enabled", False))
        client_config_path = Path(str(self._config.get("client_config_path", "/etc/landscape/client.conf")))
        binary_candidates = [str(item) for item in self._config.get("binary_candidates", []) if str(item).strip()]
        detected_binary = next((item for item in binary_candidates if shutil.which(item)), "")
        detected = bool(detected_binary or client_config_path.exists())
        if not enabled:
            return {
                "enabled": False,
                "detected": detected,
                "available": False,
                "inventory": {},
                "packages": {},
            }

        inventory = self._parse_client_config(client_config_path) if client_config_path.exists() else {}
        return {
            "enabled": True,
            "detected": detected,
            "available": detected,
            "binary": detected_binary,
            "inventory": inventory,
            "packages": {
                "sync_inventory": bool(self._config.get("sync_inventory", True)),
                "sync_package_state": bool(self._config.get("sync_package_state", True)),
            },
        }

    def _parse_client_config(self, path: Path) -> dict[str, object]:
        parser = configparser.ConfigParser()
        try:
            parser.read(path, encoding="utf-8")
        except Exception:
            return {}
        section = parser["client"] if "client" in parser else parser.defaults()
        return {
            "account_name": section.get("account_name", ""),
            "computer_title": section.get("computer_title", ""),
            "url": section.get("url", ""),
            "ping_url": section.get("ping_url", ""),
        }

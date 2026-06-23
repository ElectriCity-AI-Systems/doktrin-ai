"""
DISTRIBUTION-PROFILE - Release profile loading for dev/pilot/prod/sovereign bundles.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "release_profiles.yaml"


@dataclass(frozen=True)
class ReleaseProfile:
    name: str
    include_paths: tuple[str, ...]
    exclude_globs: tuple[str, ...]
    docs_minimum: tuple[str, ...]
    gate_profile: str
    ship_tests: bool = False
    ship_attestations: bool = True
    require_signed_packages: bool = False
    require_install_doctor: bool = True
    require_smoke_tests: bool = True
    metadata: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class DistributionProfileRegistry:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.summary()

    def get(self, profile_name: str) -> ReleaseProfile:
        profiles = self._config.get("profiles", {})
        if not isinstance(profiles, dict):
            profiles = {}
        raw = profiles.get(profile_name, profiles.get("dev", {}))
        if not isinstance(raw, dict):
            raw = {}
        return ReleaseProfile(
            name=profile_name,
            include_paths=tuple(str(item) for item in raw.get("include_paths", []) if str(item).strip()),
            exclude_globs=tuple(str(item) for item in raw.get("exclude_globs", []) if str(item).strip()),
            docs_minimum=tuple(str(item) for item in raw.get("docs_minimum", []) if str(item).strip()),
            gate_profile=str(raw.get("gate_profile", profile_name or "dev")),
            ship_tests=bool(raw.get("ship_tests", False)),
            ship_attestations=bool(raw.get("ship_attestations", True)),
            require_signed_packages=bool(raw.get("require_signed_packages", False)),
            require_install_doctor=bool(raw.get("require_install_doctor", True)),
            require_smoke_tests=bool(raw.get("require_smoke_tests", True)),
            metadata=dict(raw.get("metadata", {})) if isinstance(raw.get("metadata"), dict) else {},
        )

    def summary(self) -> dict[str, object]:
        profiles = self._config.get("profiles", {})
        if not isinstance(profiles, dict):
            profiles = {}
        return {
            "config_path": str(self.config_path),
            "profiles": sorted(profiles.keys()),
            "default_profile": str(self._config.get("default_profile", "dev")),
        }

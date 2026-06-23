"""
FLEET-INTELLIGENCE - Sovereign-ready local learning over anonymized fleet patterns.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from modules.policy_federation import PolicyFederation


CONFIG_PATH = Path(__file__).parent.parent / "config" / "fleet_policy.yaml"


class FleetIntelligence:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.federation = PolicyFederation()
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        self.federation = PolicyFederation(secret_env=str(self._config.get("signature_secret_env", "DOKTRIN_POLICY_FEDERATION_SECRET")))
        return self.snapshot({}, {}, {}, {}, {})

    def snapshot(
        self,
        fleet: dict[str, object],
        doctrine: dict[str, object],
        security: dict[str, object],
        predictive_risk: dict[str, object],
        policy: dict[str, object],
    ) -> dict[str, object]:
        enabled = bool(self._config.get("enabled", False))
        devices = fleet.get("devices", []) if isinstance(fleet, dict) else []
        device_signatures = []
        for device in devices if isinstance(devices, list) else []:
            if not isinstance(device, dict):
                continue
            device_signatures.append(
                {
                    "status": device.get("status", "unknown"),
                    "plan_tier": device.get("plan_tier", "pro"),
                    "doctrine_state": device.get("doctrine_state", doctrine.get("state", "observe_only")),
                }
            )

        findings = []
        for finding in security.get("findings", []) if isinstance(security, dict) else []:
            if isinstance(finding, dict):
                findings.append({"code": finding.get("code", "finding"), "severity": finding.get("severity", "LOW")})

        baseline_signature = hashlib.sha256(
            json.dumps(
                {
                    "devices": device_signatures,
                    "findings": findings,
                    "predictive": predictive_risk.get("risk_score", 0.0) if isinstance(predictive_risk, dict) else 0.0,
                    "policy_version": self._config.get("policy_version", "unknown"),
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:20]

        incident_templates = [
            {
                "template_id": f"incident:{item['code']}",
                "severity": item["severity"],
                "recommended_family": "containment" if item["severity"] in {"HIGH", "CRITICAL"} else "observe",
            }
            for item in findings[:6]
        ]
        doctrine_package = self.federation.export_package(
            "doktrin-intelligence",
            {
                "baseline_signature": baseline_signature,
                "incident_templates": incident_templates,
                "default_host_role": policy.get("default_host_role", "ubuntu_control_plane") if isinstance(policy, dict) else "ubuntu_control_plane",
            },
            version=str(self._config.get("policy_version", "2026.04")),
        )
        return {
            "enabled": enabled,
            "sharing_mode": str(self._config.get("sharing_mode", "disabled")),
            "baseline_signature": baseline_signature,
            "incident_templates": incident_templates,
            "policy_version": str(self._config.get("policy_version", "unknown")),
            "feature_flags": dict(self._config.get("feature_flags", {})) if isinstance(self._config.get("feature_flags"), dict) else {},
            "doctrine_package_preview": doctrine_package,
        }

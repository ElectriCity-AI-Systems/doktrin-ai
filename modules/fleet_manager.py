"""
FLEET-MANAGER - Local seed for a future multi-tenant server control plane.
Persists tenants, plans and managed devices in a small registry.
"""

from __future__ import annotations

import datetime
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from modules.anomaly_detector import AnomalyReport
from modules.security_guard import SecurityAssessment
from modules.system_observer import SystemSnapshot

REGISTRY_PATH = Path(__file__).parent.parent / "fleet_registry.json"


@dataclass(frozen=True)
class PlanProfile:
    tier: str
    display_name: str
    device_limit: int
    billing_mode: str
    capabilities: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TenantRecord:
    tenant_id: str
    name: str
    plan_tier: str
    created_at: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ManagedDevice:
    device_id: str
    tenant_id: str
    hostname: str
    device_type: str
    plan_tier: str
    status: str
    doctrine_state: str
    resonance: str
    anomaly_score: float
    security_score: float
    last_seen: str
    capabilities: list[str] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["anomaly_score"] = round(self.anomaly_score, 3)
        payload["security_score"] = round(self.security_score, 3)
        return payload


PLAN_CATALOG = {
    "starter": PlanProfile(
        tier="starter",
        display_name="Starter",
        device_limit=5,
        billing_mode="subscription",
        capabilities=["telemetry", "security_posture", "basic_alerting"],
    ),
    "pro": PlanProfile(
        tier="pro",
        display_name="Pro",
        device_limit=25,
        billing_mode="subscription",
        capabilities=["telemetry", "security_posture", "action_queue", "policy_engine", "remote_maintenance"],
    ),
    "enterprise": PlanProfile(
        tier="enterprise",
        display_name="Enterprise",
        device_limit=250,
        billing_mode="subscription",
        capabilities=[
            "telemetry",
            "security_posture",
            "action_queue",
            "policy_engine",
            "remote_maintenance",
            "sso",
            "audit_export",
            "api_integrations",
        ],
    ),
}


class FleetManager:
    """
    Small persistent registry for multi-device readiness.
    Safe by design: local metadata only, no remote execution.
    """

    def __init__(self, registry_path: Path | None = None):
        self.registry_path = registry_path or REGISTRY_PATH
        self._tenants: dict[str, TenantRecord] = {}
        self._devices: dict[str, ManagedDevice] = {}
        self._last_persist_at = 0.0
        self._load()

    def ensure_tenant(self, tenant_id: str, name: str, plan_tier: str) -> TenantRecord:
        existing = self._tenants.get(tenant_id)
        if existing:
            if existing.name != name or existing.plan_tier != plan_tier:
                existing.name = name
                existing.plan_tier = plan_tier
                self._persist_if_due(force=True)
            return existing

        tenant = TenantRecord(
            tenant_id=tenant_id,
            name=name,
            plan_tier=plan_tier,
            created_at=datetime.datetime.now().isoformat(),
        )
        self._tenants[tenant_id] = tenant
        self._persist_if_due(force=True)
        return tenant

    def sync_local_node(
        self,
        snap: SystemSnapshot,
        anomaly: AnomalyReport,
        security: SecurityAssessment,
        doctrine: dict,
    ) -> dict:
        tenant = self.ensure_tenant("local-lab", "Local Ubuntu Estate", "pro")
        device_id = f"local-{self._slugify(snap.hostname or 'ubuntu')}"
        now = datetime.datetime.now().isoformat()
        status = self._device_status(max(anomaly.score, security.score))

        existing = self._devices.get(device_id)
        capabilities = sorted(
            {
                "local_observe",
                "anomaly_detection",
                "security_posture",
                "action_planning",
                "fleet_registry",
            }
        )
        metadata = {
            "os": snap.os_info,
            "kernel": snap.kernel_version,
            "cpu_count": snap.cpu_count,
            "logged_in_users": snap.logged_in_users,
            "public_ports": sum(1 for port in snap.listening_ports if port.exposed),
        }

        changed = False
        if not existing:
            self._devices[device_id] = ManagedDevice(
                device_id=device_id,
                tenant_id=tenant.tenant_id,
                hostname=snap.hostname or "ubuntu",
                device_type="ubuntu_host",
                plan_tier=tenant.plan_tier,
                status=status,
                doctrine_state=str(doctrine.get("state", "observe_only")),
                resonance=str(doctrine.get("resonance", "LOW")),
                anomaly_score=anomaly.score,
                security_score=security.score,
                last_seen=now,
                capabilities=capabilities,
                metadata=metadata,
            )
            changed = True
        else:
            changed = (
                existing.status != status
                or existing.doctrine_state != doctrine.get("state")
                or existing.resonance != doctrine.get("resonance")
                or abs(existing.anomaly_score - anomaly.score) > 0.01
                or abs(existing.security_score - security.score) > 0.01
                or existing.metadata != metadata
            )
            existing.status = status
            existing.doctrine_state = str(doctrine.get("state", existing.doctrine_state))
            existing.resonance = str(doctrine.get("resonance", existing.resonance))
            existing.plan_tier = tenant.plan_tier
            existing.anomaly_score = anomaly.score
            existing.security_score = security.score
            existing.last_seen = now
            existing.capabilities = capabilities
            existing.metadata = metadata

        self._persist_if_due(force=changed)
        return self.summary()

    def summary(self) -> dict:
        devices = sorted(self._devices.values(), key=lambda item: item.last_seen, reverse=True)
        plan_mix: dict[str, int] = {}
        for device in devices:
            plan_mix[device.plan_tier] = plan_mix.get(device.plan_tier, 0) + 1

        now = datetime.datetime.now(datetime.timezone.utc)
        active_devices = 0
        for device in devices:
            try:
                last_seen = datetime.datetime.fromisoformat(device.last_seen)
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=datetime.timezone.utc)
                if (now - last_seen).total_seconds() <= 900:
                    active_devices += 1
            except ValueError:
                continue

        return {
            "subscription_ready": True,
            "server_mode": "single-node seed control plane",
            "next_stage": "mTLS enrollment, signed command queue and billing webhooks",
            "plans": [profile.to_dict() for profile in PLAN_CATALOG.values()],
            "tenants": [tenant.to_dict() for tenant in self._tenants.values()],
            "devices": [device.to_dict() for device in devices[:12]],
            "summary": {
                "total_devices": len(devices),
                "active_devices": active_devices,
                "tenant_count": len(self._tenants),
                "plan_mix": plan_mix,
            },
        }

    def _load(self):
        if not self.registry_path.exists():
            return

        try:
            payload = json.loads(self.registry_path.read_text(encoding="utf-8"))
        except Exception:
            return

        for tenant_data in payload.get("tenants", []):
            try:
                tenant = TenantRecord(**tenant_data)
                self._tenants[tenant.tenant_id] = tenant
            except TypeError:
                continue

        for device_data in payload.get("devices", []):
            try:
                device = ManagedDevice(**device_data)
                self._devices[device.device_id] = device
            except TypeError:
                continue

    def _persist_if_due(self, force: bool = False):
        now = time.time()
        if not force and now - self._last_persist_at < 30.0:
            return

        payload = {
            "plans": [profile.to_dict() for profile in PLAN_CATALOG.values()],
            "tenants": [tenant.to_dict() for tenant in self._tenants.values()],
            "devices": [device.to_dict() for device in self._devices.values()],
        }
        self.registry_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=True),
            encoding="utf-8",
        )
        self._last_persist_at = now

    def _device_status(self, score: float) -> str:
        if score >= 0.75:
            return "critical"
        if score >= 0.45:
            return "degraded"
        if score >= 0.2:
            return "guarded"
        return "healthy"

    def _slugify(self, value: str) -> str:
        cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in value)
        return "-".join(part for part in cleaned.split("-") if part) or "ubuntu"

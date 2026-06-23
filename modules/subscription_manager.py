"""
SUBSCRIPTION-MANAGER - Mandanten-Abos, 30-Tage-Testphase und Entitlement-Gate.

Zentrale, persistente Lebenszyklus-Verwaltung pro Mandant (Tenant):

  trial (30 Tage Standard)  ->  active (bezahltes Abo)  ->  expired / suspended

Das Entitlement-Gate ist die Grundlage fuer die Fernsteuerung: ein Kopplungsprogramm
(Device-Enrollment) wird nur ausgegeben, solange der Mandant berechtigt ist
(`entitled`). Nach Ablauf der Testphase ohne Aktivierung faellt der Mandant
fail-closed auf `expired` und kann keine neuen Geraete mehr koppeln.

Dependency-frei, atomare JSON-Persistenz (storage/subscriptions.json).
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

_STORAGE = Path(__file__).parent.parent / "storage" / "subscriptions.json"

TRIAL_DAYS = 30

# Abo -> maximale Geraetezahl pro Kunde (Fernsteuerung). Bewusst konservativ,
# konfigurierbar; deckt sich grob mit dem kommerziellen Katalog.
PLAN_DEVICE_CAPS: dict[str, int] = {
    "trial": 10,       # Testphase = voller Funktionsumfang des Standard-Abos
    "standard": 10,
    "pro": 25,
    "fleet": 50,
    "enterprise": 250,
}

DEFAULT_PLAN = "standard"


class SubscriptionManager:
    def __init__(self, storage_path: Path | None = None, *, now_fn=None):
        self.storage_path = storage_path or _STORAGE
        self._now = now_fn or datetime.datetime.now
        self._data: dict[str, dict[str, Any]] = self._load()

    # ── lifecycle ────────────────────────────────────────────────────────────
    def start_trial(self, tenant_id: str, plan: str = DEFAULT_PLAN) -> dict[str, Any]:
        now = self._now()
        record = self._data.get(tenant_id, {})
        # Bestehende Testphase/Abo nicht ueberschreiben.
        if record.get("trial_started_at") or record.get("active_since"):
            return self.status(tenant_id)
        record = {
            "tenant_id": tenant_id,
            "plan": plan if plan in PLAN_DEVICE_CAPS else DEFAULT_PLAN,
            "trial_started_at": now.isoformat(),
            "active_since": None,
            "created_at": now.isoformat(),
        }
        self._data[tenant_id] = record
        self._save()
        return self.status(tenant_id)

    def ensure_tenant(self, tenant_id: str, plan: str = DEFAULT_PLAN) -> dict[str, Any]:
        if tenant_id not in self._data:
            return self.start_trial(tenant_id, plan)
        return self.status(tenant_id)

    def activate(self, tenant_id: str, plan: str = DEFAULT_PLAN) -> dict[str, Any]:
        record = self._data.get(tenant_id) or {"tenant_id": tenant_id, "created_at": self._now().isoformat(), "trial_started_at": None}
        record["plan"] = plan if plan in PLAN_DEVICE_CAPS else DEFAULT_PLAN
        record["active_since"] = self._now().isoformat()
        self._data[tenant_id] = record
        self._save()
        return self.status(tenant_id)

    def suspend(self, tenant_id: str) -> dict[str, Any]:
        record = self._data.get(tenant_id)
        if record:
            record["active_since"] = None
            record["suspended"] = True
            self._save()
        return self.status(tenant_id)

    # ── reads ────────────────────────────────────────────────────────────────
    def status(self, tenant_id: str) -> dict[str, Any]:
        record = self._data.get(tenant_id)
        if not record:
            return {
                "tenant_id": tenant_id, "plan": DEFAULT_PLAN, "state": "none",
                "entitled": False, "full_functionality": False,
                "days_remaining": 0, "device_cap": 0,
                "trial_started_at": None, "trial_ends_at": None, "active_since": None,
            }

        plan = record.get("plan", DEFAULT_PLAN)
        device_cap = PLAN_DEVICE_CAPS.get(plan, PLAN_DEVICE_CAPS["standard"])
        now = self._now()

        active = bool(record.get("active_since")) and not record.get("suspended")
        trial_started = record.get("trial_started_at")
        trial_ends_at = None
        days_remaining = 0
        in_trial = False
        if trial_started:
            try:
                started = datetime.datetime.fromisoformat(trial_started)
                end = started + datetime.timedelta(days=TRIAL_DAYS)
                trial_ends_at = end.isoformat()
                remaining = (end - now).total_seconds()
                days_remaining = max(0, int(remaining // 86400) + (1 if remaining % 86400 > 0 else 0))
                in_trial = remaining > 0
            except ValueError:
                pass

        if record.get("suspended"):
            state = "suspended"
        elif active:
            state = "active"
        elif in_trial:
            state = "trial"
        elif trial_started:
            state = "expired"
        else:
            state = "none"

        entitled = state in {"active", "trial"}
        return {
            "tenant_id": tenant_id,
            "plan": plan,
            "state": state,
            "entitled": entitled,
            "full_functionality": entitled,
            "trial_days_total": TRIAL_DAYS,
            "days_remaining": days_remaining if state == "trial" else 0,
            "device_cap": device_cap if entitled else 0,
            "trial_started_at": trial_started,
            "trial_ends_at": trial_ends_at,
            "active_since": record.get("active_since"),
        }

    def is_entitled(self, tenant_id: str) -> bool:
        return bool(self.status(tenant_id).get("entitled"))

    def device_cap(self, tenant_id: str) -> int:
        return int(self.status(tenant_id).get("device_cap", 0))

    def summary(self) -> dict[str, Any]:
        tenants = [self.status(tid) for tid in self._data]
        return {
            "status": "ok",
            "trial_days": TRIAL_DAYS,
            "plan_device_caps": dict(PLAN_DEVICE_CAPS),
            "tenant_count": len(tenants),
            "tenants": tenants,
        }

    # ── persistence ──────────────────────────────────────────────────────────
    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(self.storage_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def _save(self) -> None:
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.storage_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.storage_path)

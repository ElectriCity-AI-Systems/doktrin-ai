"""
CAPACITY-PLANNER - Server-Dimensionierung fuer ferngesteuerte Geraeteflotten.

Berechnet deterministisch, wie viele gekoppelte Geraete ein DOKTRIN-AI-Server
tragen kann - getrennt nach CPU-, RAM- und Bandbreiten-Grenze - sowie die Zahl
moeglicher Kunden je Abo-Stufe. Alle Koeffizienten sind transparent und ueber die
API ueberschreibbar (keine Blackbox).

Lastmodell (steady state) pro Geraet:
  - Heartbeat alle `heartbeat_interval_s` Sekunden (Default 30 s)
  - CPU:        `cpu_ms_per_heartbeat` je Heartbeat (HMAC-Verify + Parse + Update + Posture)
  - RAM:        `ram_mb_per_device` resident (Device-Record + Puffer + Command-Queue)
  - Bandbreite: `kb_per_heartbeat` (up+down) je Heartbeat
Die bindende Grenze ist das Minimum der drei Einzelgrenzen.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class CapacityCoefficients:
    heartbeat_interval_s: float = 30.0
    cpu_ms_per_heartbeat: float = 20.0
    ram_mb_per_device: float = 1.5
    base_ram_mb: float = 400.0
    kb_per_heartbeat: float = 10.0
    usable_cpu_fraction: float = 0.70
    usable_ram_fraction: float = 0.70
    usable_bandwidth_fraction: float = 0.60

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


# Plan -> max. Geraete je Kunde (Spiegel von subscription_manager.PLAN_DEVICE_CAPS).
PLAN_DEVICE_CAPS = {"standard": 10, "pro": 25, "fleet": 50, "enterprise": 250}

REFERENCE_TIERS = [
    {"name": "Small VPS", "vcpu": 2, "ram_gb": 4, "link_mbps": 100},
    {"name": "Medium", "vcpu": 4, "ram_gb": 8, "link_mbps": 250},
    {"name": "Large", "vcpu": 8, "ram_gb": 16, "link_mbps": 500},
    {"name": "X-Large", "vcpu": 16, "ram_gb": 32, "link_mbps": 1000},
]


class CapacityPlanner:
    def __init__(self, coefficients: CapacityCoefficients | None = None):
        self.coeff = coefficients or CapacityCoefficients()

    def compute(self, vcpu: float, ram_gb: float, link_mbps: float = 1000.0, *, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        c = self.coeff
        if overrides:
            c = CapacityCoefficients(**{**self.coeff.to_dict(), **{k: float(v) for k, v in overrides.items() if k in self.coeff.to_dict()}})

        heartbeats_per_s = 1.0 / max(c.heartbeat_interval_s, 1e-9)

        cpu_s_per_device = heartbeats_per_s * (c.cpu_ms_per_heartbeat / 1000.0)
        devices_by_cpu = int((vcpu * c.usable_cpu_fraction) / cpu_s_per_device) if cpu_s_per_device > 0 else 0

        usable_ram_mb = ram_gb * 1024.0 * c.usable_ram_fraction - c.base_ram_mb
        devices_by_ram = int(max(0.0, usable_ram_mb) / c.ram_mb_per_device) if c.ram_mb_per_device > 0 else 0

        kbps_per_device = heartbeats_per_s * c.kb_per_heartbeat * 8.0  # kbit/s
        devices_by_bandwidth = int((link_mbps * 1000.0 * c.usable_bandwidth_fraction) / kbps_per_device) if kbps_per_device > 0 else 0

        limits = {"cpu": devices_by_cpu, "ram": devices_by_ram, "bandwidth": devices_by_bandwidth}
        bottleneck = min(limits, key=limits.get)
        max_devices = limits[bottleneck]

        rps = max_devices * heartbeats_per_s
        return {
            "input": {"vcpu": vcpu, "ram_gb": ram_gb, "link_mbps": link_mbps},
            "max_devices": max_devices,
            "bottleneck": bottleneck,
            "limits": limits,
            "requests_per_second": round(rps, 1),
            "customers_by_plan": {plan: int(max_devices / cap) for plan, cap in PLAN_DEVICE_CAPS.items() if cap},
            "coefficients": c.to_dict(),
        }

    def reference_table(self, *, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        rows = []
        for tier in REFERENCE_TIERS:
            result = self.compute(tier["vcpu"], tier["ram_gb"], tier["link_mbps"], overrides=overrides)
            rows.append({
                "name": tier["name"],
                "vcpu": tier["vcpu"],
                "ram_gb": tier["ram_gb"],
                "link_mbps": tier["link_mbps"],
                "max_devices": result["max_devices"],
                "bottleneck": result["bottleneck"],
                "standard_customers": result["customers_by_plan"].get("standard", 0),
                "pro_customers": result["customers_by_plan"].get("pro", 0),
            })
        return {
            "status": "ok",
            "plan_device_caps": dict(PLAN_DEVICE_CAPS),
            "coefficients": (self.coeff if not overrides else CapacityCoefficients(**{**self.coeff.to_dict(), **{k: float(v) for k, v in overrides.items() if k in self.coeff.to_dict()}})).to_dict(),
            "tiers": rows,
        }

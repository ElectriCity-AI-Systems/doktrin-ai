"""
GPU-GUARD - Conservative GPU-aware telemetry and protection recommendations.
"""

from __future__ import annotations

import json
from pathlib import Path

from modules.dcgm_adapter import DCGMAdapter
from modules.nvml_adapter import NVMLAdapter


CONFIG_PATH = Path(__file__).parent.parent / "config" / "gpu_policy.yaml"


class GPUGuard:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.nvml = NVMLAdapter()
        self.dcgm = DCGMAdapter()
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.snapshot()

    def snapshot(self, system: dict[str, object] | None = None) -> dict[str, object]:
        enabled = bool(self._config.get("enabled", False))
        if not enabled:
            return {
                "status": "disabled",
                "enabled": False,
                "available": False,
                "devices": [],
                "risk_score": 0.0,
                "findings": [],
            }

        nvml = self.nvml.snapshot()
        dcgm = self.dcgm.snapshot() if self._flag("dcgm_enrichment") else {"available": False, "devices": []}
        devices = list(nvml.get("devices", []))
        findings: list[dict[str, object]] = []
        risk = 0.0

        warn_temp = float(self._config.get("temperature_warn_c", 82))
        critical_temp = float(self._config.get("temperature_critical_c", 88))
        warn_memory = float(self._config.get("memory_warn_percent", 90))
        warn_util = float(self._config.get("utilization_warn_percent", 95))

        for device in devices:
            total = float(device.get("memory_total_mb", 0) or 0)
            used = float(device.get("memory_used_mb", 0) or 0)
            mem_pct = (used / total * 100.0) if total else 0.0
            temp = float(device.get("temperature_c", 0) or 0)
            util = float(device.get("gpu_utilization", 0) or 0)
            if temp >= critical_temp:
                findings.append(
                    {
                        "code": "gpu_overheat_critical",
                        "severity": "HIGH",
                        "summary": f"GPU {device.get('index', 0)} ueber kritischem Temperaturwert ({temp}C).",
                    }
                )
                risk += 0.35
            elif temp >= warn_temp:
                findings.append(
                    {
                        "code": "gpu_overheat_warn",
                        "severity": "MEDIUM",
                        "summary": f"GPU {device.get('index', 0)} naehert sich Temperaturgrenze ({temp}C).",
                    }
                )
                risk += 0.18

            if mem_pct >= warn_memory:
                findings.append(
                    {
                        "code": "gpu_vram_pressure",
                        "severity": "MEDIUM",
                        "summary": f"GPU {device.get('index', 0)} meldet hohen VRAM-Druck ({mem_pct:.1f}%).",
                    }
                )
                risk += 0.18

            if util >= warn_util and mem_pct >= warn_memory:
                findings.append(
                    {
                        "code": "gpu_sustained_peak",
                        "severity": "MEDIUM",
                        "summary": f"GPU {device.get('index', 0)} laeuft mit anhaltender Spitzenlast ({util:.1f}% / {mem_pct:.1f}% VRAM).",
                    }
                )
                risk += 0.14

        ai_process_hint = []
        if self._flag("process_awareness") and isinstance(system, dict):
            for process in system.get("top_processes", []):
                if not isinstance(process, dict):
                    continue
                name = str(process.get("name", "")).lower()
                if any(token in name for token in {"python", "ollama", "tensor", "torch", "cuda"}):
                    ai_process_hint.append(process.get("name", "process"))
        if ai_process_hint and findings:
            findings.append(
                {
                    "code": "gpu_ai_workload_pressure",
                    "severity": "LOW",
                    "summary": f"AI-nahe Prozesse unter Last: {', '.join(str(item) for item in ai_process_hint[:3])}.",
                }
            )

        return {
            "status": "ok",
            "enabled": True,
            "available": bool(devices),
            "mode": nvml.get("mode", "none"),
            "driver_version": nvml.get("driver_version", ""),
            "devices": devices,
            "dcgm": dcgm,
            "risk_score": round(min(risk, 1.0), 4),
            "findings": findings,
            "recommendation": (
                "Workload beobachten und priorisieren; keine aggressive Eingriffe ohne explizite Policy."
                if findings
                else "Keine GPU-Auffaelligkeit erkannt."
            ),
            "allow_local_protective_actions": bool(self._config.get("allow_local_protective_actions", False)),
        }

    def _flag(self, name: str) -> bool:
        feature_flags = self._config.get("feature_flags", {})
        if not isinstance(feature_flags, dict):
            return False
        return bool(feature_flags.get(name, False))

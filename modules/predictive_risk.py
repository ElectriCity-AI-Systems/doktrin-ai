"""
PREDICTIVE-RISK - Explainable local risk trend scoring.
"""

from __future__ import annotations

from modules.baseline_model import BaselineModel


class PredictiveRiskEngine:
    def __init__(self, telemetry_hub, rollback_manager, model: BaselineModel | None = None):
        self.telemetry_hub = telemetry_hub
        self.rollback_manager = rollback_manager
        self.model = model or BaselineModel()

    def evaluate(
        self,
        *,
        anomaly: dict[str, object],
        security: dict[str, object],
        doctrine: dict[str, object],
        runtime: dict[str, object] | None = None,
        gpu: dict[str, object] | None = None,
    ) -> dict[str, object]:
        telemetry_history = self.telemetry_hub.stream(80)
        rollback_history = self.rollback_manager.get_recent(50)
        baseline = self.model.summarize(telemetry_history, rollback_history)

        security_component = min(float(security.get("score", 0.0) or 0.0) * 0.45, 0.45)
        anomaly_component = min(float(anomaly.get("score", 0.0) or 0.0) * 0.25, 0.25)
        runtime_component = min(float(runtime.get("high_severity_events", 0) or 0) * 0.04, 0.16) if runtime else 0.0
        gpu_component = min(float(gpu.get("risk_score", 0.0) or 0.0) * 0.2, 0.2) if gpu else 0.0
        rollback_component = min(float(baseline.get("rollback_count", 0) or 0) * 0.04, 0.12)
        current_risk = security_component + anomaly_component + runtime_component + gpu_component + rollback_component
        deviation = self.model.deviation(current_risk, baseline)
        trend_component = min(max(float(deviation["delta"]), 0.0) * 0.35, 0.14)
        risk_score = min(current_risk + trend_component, 1.0)
        confidence_score = min(0.45 + min(int(baseline["sample_size"]), 40) * 0.01 + min(int(baseline["rollback_count"]), 5) * 0.03, 0.95)

        drivers = [
            {"driver": "security_posture", "weight": round(security_component, 4), "explanation": "Security-Findings und Hardening-Defizite."},
            {"driver": "anomaly_pressure", "weight": round(anomaly_component, 4), "explanation": "Abweichungen bei Ressourcen- und Laufzeitprofilen."},
            {"driver": "runtime_alerts", "weight": round(runtime_component, 4), "explanation": "Korrelation aus Runtime-Security-Events."},
            {"driver": "gpu_pressure", "weight": round(gpu_component, 4), "explanation": "GPU-Thermik, VRAM-Druck und AI-Workload-Spitzen."},
            {"driver": "rollback_history", "weight": round(rollback_component, 4), "explanation": "Juengste Rollbacks erhoehen die Vorsicht."},
            {"driver": "trend", "weight": round(trend_component, 4), "explanation": "Abweichung gegenueber lokaler Baseline."},
        ]
        drivers = [item for item in drivers if item["weight"] > 0]
        drivers.sort(key=lambda item: item["weight"], reverse=True)

        recommended_next_action = ""
        if security_component >= max(anomaly_component, runtime_component, gpu_component):
            recommended_next_action = "patch.apply_security_updates" if int(security.get("controls", {}).get("pending_updates", 0) or 0) > 0 else "firewall.apply_baseline"
        elif runtime_component > 0.08:
            recommended_next_action = "containment.activate"
        elif gpu_component > 0.08:
            recommended_next_action = "observe.gpu_workload"

        suggested_state = doctrine.get("state", "observe_only")
        if risk_score >= 0.75:
            suggested_state = "containment_mode"
        elif risk_score >= 0.5:
            suggested_state = "safe_mode"

        return {
            "status": "ok",
            "risk_score": round(risk_score, 4),
            "confidence_score": round(confidence_score, 4),
            "baseline": baseline,
            "deviation": deviation,
            "drivers": drivers,
            "recommended_next_action": recommended_next_action,
            "suggested_doctrine_state": suggested_state,
            "explanation": " | ".join(f"{item['driver']}={item['weight']}" for item in drivers) or "Keine signifikanten Treiber.",
        }

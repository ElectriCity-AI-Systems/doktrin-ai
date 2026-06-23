"""
BASELINE-MODEL - Deterministic local baselining over telemetry history.
"""

from __future__ import annotations

import statistics


class BaselineModel:
    def summarize(self, telemetry_events: list[dict[str, object]], rollback_records: list[dict[str, object]]) -> dict[str, object]:
        risks = [float(item.get("risk_score", 0.0) or 0.0) for item in telemetry_events]
        baseline_risk = statistics.mean(risks) if risks else 0.0
        risk_stddev = statistics.pstdev(risks) if len(risks) > 1 else 0.0
        rollback_count = sum(1 for item in rollback_records if item.get("action_type") == "rollback")
        error_events = sum(1 for item in telemetry_events if str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL", "ERROR"})
        return {
            "baseline_risk": round(float(baseline_risk), 4),
            "risk_stddev": round(float(risk_stddev), 4),
            "rollback_count": rollback_count,
            "error_events": error_events,
            "sample_size": len(telemetry_events),
        }

    def deviation(self, current_risk: float, baseline: dict[str, object]) -> dict[str, object]:
        baseline_risk = float(baseline.get("baseline_risk", 0.0) or 0.0)
        stddev = float(baseline.get("risk_stddev", 0.0) or 0.0)
        delta = float(current_risk) - baseline_risk
        normalized = delta / (stddev or 1.0)
        return {
            "delta": round(delta, 4),
            "normalized_delta": round(normalized, 4),
        }

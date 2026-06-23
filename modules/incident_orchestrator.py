"""
INCIDENT-ORCHESTRATOR - Turns findings, anomalies and policy into concrete local action candidates.
"""

from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass, field


@dataclass
class IncidentCandidate:
    incident_id: str
    severity: str
    title: str
    summary: str
    source: str
    action_id: str
    parameters: dict[str, object] = field(default_factory=dict)
    auto_eligible: bool = False
    explain_why: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class IncidentOrchestrator:
    """
    Policy-aware translation layer from observations to concrete local remediations.
    """

    def collect(
        self,
        system: dict,
        anomaly: dict,
        security: dict,
        doctrine: dict,
        policy: dict,
        runtime: dict | None = None,
        gpu: dict | None = None,
        predictive_risk: dict | None = None,
    ) -> list[IncidentCandidate]:
        incidents: list[IncidentCandidate] = []
        now = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        self_healing_enabled = bool(policy.get("self_healing_enabled", False))

        for finding in security.get("findings", []):
            for index, action in enumerate(finding.get("recommended_actions", []) or []):
                action_id = str(action.get("action_id", "")).strip()
                if not action_id:
                    continue
                incidents.append(
                    IncidentCandidate(
                        incident_id=f"{finding.get('code', 'finding')}-{index}-{now}",
                        severity=str(finding.get("severity", "MEDIUM")),
                        title=str(finding.get("title", action_id)),
                        summary=str(finding.get("recommendation", "")),
                        source=f"security:{finding.get('code', 'unknown')}",
                        action_id=action_id,
                        parameters=dict(action.get("parameters", {})),
                        auto_eligible=bool(action.get("self_healing_allowed", False) and self_healing_enabled),
                        explain_why=f"Security-Finding {finding.get('code', 'unknown')} hat diese Executor-Aktion direkt empfohlen.",
                    )
                )

        anomalies = anomaly.get("anomalies", []) or []
        if any("Disk" in item and "KRITISCH" in item for item in anomalies):
            incidents.append(
                IncidentCandidate(
                    incident_id=f"disk-pressure-{now}",
                    severity="MEDIUM",
                    title="Journald-Vakuum zur defensiven Disk-Entlastung",
                    summary="Disk-Druck erkannt. Journald-Vakuum ist als reversible Low-Risk-Massnahme planbar.",
                    source="anomaly:disk",
                    action_id="resource.journald_vacuum",
                    parameters={"vacuum_size": "500M"},
                    auto_eligible=False,
                    explain_why="Kritischer Disk-Druck kann lokal durch begrenztes Journald-Vakuum entschärft werden.",
                )
            )

        if any("RAM erhoeht" in item or "Swap erhoeht" in item for item in anomalies):
            incidents.append(
                IncidentCandidate(
                    incident_id=f"memory-pressure-{now}",
                    severity="MEDIUM",
                    title="Swappiness kontrolliert pruefen",
                    summary="Anhaltender Speicherdruck kann ueber eine policy-gesteuerte Swappiness-Anpassung kontrolliert werden.",
                    source="anomaly:memory",
                    action_id="resource.tune_swappiness",
                    parameters={"swappiness": 20},
                    auto_eligible=False,
                    explain_why="Anhaltender Speicherdruck spricht fuer eine konservative, reversible Swappiness-Pruefung.",
                )
            )

        if doctrine.get("state") == "containment_mode":
            incidents.append(
                IncidentCandidate(
                    incident_id=f"containment-status-{now}",
                    severity="HIGH",
                    title="Containment-Aktivierung dokumentieren",
                    summary="Containment ist bereits aktiv. Weitere Aktionen muessen containment-nah bleiben.",
                    source="doctrine:containment_mode",
                    action_id="containment.activate",
                    parameters={},
                    auto_eligible=False,
                    explain_why="Der Doctrine-State liegt bereits im Containment und muss explizit dokumentiert bleiben.",
                )
            )

        runtime = runtime or {}
        if int(runtime.get("high_severity_events", 0) or 0) > 0:
            incidents.append(
                IncidentCandidate(
                    incident_id=f"runtime-review-{now}",
                    severity="MEDIUM",
                    title="Runtime-Sicherheitslage korrelieren",
                    summary="Hochpriorisierte Runtime-Events erfordern erst Korrelation, dann containment-nahe Vorschlaege.",
                    source="runtime:security",
                    action_id="containment.activate",
                    parameters={},
                    auto_eligible=False,
                    explain_why="Falco/Tetragon-Signale zeigen Laufzeitauffaelligkeiten, die vor jeder Mutation erst evidenzbasiert eingeordnet werden muessen.",
                )
            )

        gpu = gpu or {}
        if float(gpu.get("risk_score", 0.0) or 0.0) >= 0.6:
            incidents.append(
                IncidentCandidate(
                    incident_id=f"gpu-review-{now}",
                    severity="MEDIUM",
                    title="GPU-Workload defensiv eindämmen",
                    summary="GPU-Risiko ist so hoch, dass eine containment-nahe Reaktion vorbereitet werden sollte.",
                    source="gpu:guard",
                    action_id="containment.activate",
                    parameters={},
                    auto_eligible=False,
                    explain_why="Die GPU-Schicht meldet thermischen oder VRAM-bezogenen Druck auf einem Niveau, das die Systemstabilitaet gefaehrden kann.",
                )
            )

        predictive_risk = predictive_risk or {}
        if float(predictive_risk.get("risk_score", 0.0) or 0.0) >= 0.75:
            incidents.append(
                IncidentCandidate(
                    incident_id=f"predictive-containment-{now}",
                    severity="HIGH",
                    title="Praediktive Risikosteigerung absichern",
                    summary="Trend und Baseline-Abweichung sprechen fuer eine defensive Eskalation.",
                    source="predictive:risk",
                    action_id="containment.activate",
                    parameters={},
                    auto_eligible=False,
                    explain_why=str(predictive_risk.get("explanation", "Lokale Trendanalyse sieht steigendes Risiko.")),
                )
            )

        return incidents

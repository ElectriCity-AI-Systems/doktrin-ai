"""
ACTION-PLANNER - Doctrine-aware optimisation and hardening backlog.
Turns telemetry into reversible, approval-aware next actions.
"""

from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass, field

from modules.anomaly_detector import AnomalyReport
from modules.security_guard import SecurityAssessment
from modules.system_observer import SystemSnapshot


@dataclass
class ActionPlanItem:
    action_id: str
    title: str
    category: str
    priority: int
    risk_level: str
    requires_approval: bool
    readiness: str
    doctrine_mode: str
    target: str
    summary: str
    rationale: str
    rollback: str
    executor_action: str = ""
    parameters: dict[str, object] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    explain_why: str = ""
    status: str = "proposed"
    simulation_available: bool = True
    commands: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ActionPlan:
    generated_at: str
    autonomy_mode: str
    summary: str
    items: list[ActionPlanItem]

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "autonomy_mode": self.autonomy_mode,
            "summary": self.summary,
            "items": [item.to_dict() for item in self.items],
        }


class ActionPlanner:
    """
    Builds a prioritised action queue while preserving doctrine constraints.
    No action is executed here.
    """

    def build(
        self,
        snap: SystemSnapshot,
        anomaly: AnomalyReport,
        security: SecurityAssessment,
        doctrine: dict,
        fleet: dict,
        governance: dict,
        incidents: list[dict] | None = None,
        policy: dict | None = None,
        runtime: dict | None = None,
        gpu: dict | None = None,
        predictive_risk: dict | None = None,
    ) -> ActionPlan:
        items: list[ActionPlanItem] = []
        incidents = incidents or []

        can_apply = bool(doctrine.get("can_apply"))
        approval_required = bool(doctrine.get("requires_human_approval"))
        autonomy_mode = "human_gated" if approval_required or not can_apply else "guarded_autonomy"
        artifact_score = int(governance.get("mandatory_artifacts", {}).get("completeness_score", 0))
        risk_class = governance.get("risk_classification", {}).get("risk_id", "R1")
        finding_map = {finding.code: finding for finding in security.findings}

        if artifact_score < 100:
            items.append(
                ActionPlanItem(
                    action_id="governance-artifact-gap",
                    title="Pflichtartefakte auf Doktrin-8.0-Vollstand bringen",
                    category="governance",
                    priority=96,
                    risk_level="HIGH" if artifact_score < 80 else "MEDIUM",
                    requires_approval=False,
                    readiness="documentation",
                    doctrine_mode="observe_only",
                    target="governance_layer",
                    summary=f"Pflichtartefakt-Vollstaendigkeit liegt bei {artifact_score}%.",
                    rationale="Fehlende Governance-Artefakte erhoehen nach Doktrin 8.0 die Mutationsschwelle oder blockieren Vorgänge.",
                    rollback="Dokumentationsaenderung; kein Rollback mit Systemwirkung erforderlich.",
                    evidence_refs=["governance:mandatory_artifacts"],
                    explain_why="Governance-Luecken verschieben die Suite in einen konservativeren Freigaberahmen.",
                    status="proposal",
                    simulation_available=False,
                    commands=[
                        "governance/ Verzeichnis vervollstaendigen",
                        "Register, Impact Assessment und Compliance-Mapping aktualisieren",
                    ],
                )
            )

        if security.controls.get("ufw_active") is False:
            items.append(
                ActionPlanItem(
                    action_id="protect-ufw-baseline",
                    title="Firewall-Basislinie aktivieren",
                    category="protect",
                    priority=100,
                    risk_level="HIGH",
                    requires_approval=True,
                    readiness="human_review",
                    doctrine_mode="controlled_apply",
                    target="local_system",
                    summary="Der Host besitzt keine aktive UFW-Basislinie.",
                    rationale="Ohne Default-Deny bleibt jede oeffentliche Bindung Teil des direkten Angriffsvektors.",
                    rollback="sudo ufw disable",
                    executor_action="firewall.apply_baseline",
                    evidence_refs=["finding:ufw_inactive"],
                    explain_why="Die aktuelle Security-Bewertung meldet eine fehlende oder inaktive Firewall-Basislinie.",
                    status="proposal",
                    commands=[
                        "sudo ufw allow OpenSSH",
                        "sudo ufw default deny incoming",
                        "sudo ufw default allow outgoing",
                        "sudo ufw enable",
                    ],
                )
            )

        pending_updates = int(security.controls.get("pending_updates") or 0)
        if pending_updates > 0:
            items.append(
                ActionPlanItem(
                    action_id="protect-upgrade-window",
                    title="Patch-Fenster fuer Paket-Backlog planen",
                    category="protect",
                    priority=92 if pending_updates >= 25 else 76,
                    risk_level="HIGH" if pending_updates >= 25 else "MEDIUM",
                    requires_approval=True,
                    readiness="human_review",
                    doctrine_mode="controlled_apply",
                    target="local_system",
                    summary=f"{pending_updates} Paket-Upgrades stehen an.",
                    rationale="Patch-Latenz erhoeht das Exploit-Fenster und blockiert spaetere Automatisierung.",
                    rollback="Vorher Snapshot/VM-Checkpoint oder Paketliste sichern; bei Bedarf apt history undo nutzen.",
                    executor_action="patch.apply_security_updates",
                    evidence_refs=["finding:pending_security_updates", "finding:pending_updates"],
                    explain_why="Offene Paket-Updates sind der direkteste technische Hebel fuer Risikoreduktion.",
                    status="proposal",
                    commands=[
                        "sudo apt update",
                        "sudo apt list --upgradable",
                        "sudo apt upgrade",
                    ],
                )
            )

        unexpected_public_ports = int(security.controls.get("unexpected_public_ports") or 0)
        if unexpected_public_ports > 0:
            items.append(
                ActionPlanItem(
                    action_id="protect-public-surface",
                    title="Oeffentliche Dienstflaeche einschraenken",
                    category="protect",
                    priority=88,
                    risk_level="HIGH" if unexpected_public_ports >= 2 else "MEDIUM",
                    requires_approval=True,
                    readiness="human_review",
                    doctrine_mode="safe_mode",
                    target="local_system",
                    summary=f"{unexpected_public_ports} unerwartete oeffentliche Port-Bindings erkannt.",
                    rationale="Jeder unsegmentierte Dienst vergroessert Blast Radius und Betriebsrisiko.",
                    rollback="Dienst-spezifische Firewall-Regeln rueckgaengig machen oder UFW disable falls nur testweise gehaertet.",
                    executor_action="firewall.apply_baseline",
                    evidence_refs=["finding:unexpected_public_ports", "finding:broad_public_surface"],
                    explain_why="Unerwartete oeffentliche Bindungen vergroessern die Angriffsoberflaeche sofort.",
                    status="proposal",
                    commands=[
                        "ss -lntup",
                        "sudo ufw status numbered",
                    ],
                )
            )

        auth_finding = finding_map.get("auth_failures_spike") or finding_map.get("auth_failures_notice")
        if auth_finding is not None:
            items.append(
                ActionPlanItem(
                    action_id="contain-auth-failures",
                    title="Auth-Failures defensiv einhegen",
                    category="protect",
                    priority=87,
                    risk_level=auth_finding.severity,
                    requires_approval=False,
                    readiness="ready_for_simulation",
                    doctrine_mode="safe_mode",
                    target="local_system",
                    summary=auth_finding.evidence,
                    rationale="Wiederholte Auth-Fehler sprechen fuer Brute-Force- oder Fehlschlagmuster; Fail2ban ist die kleinste containment-nahe Massnahme.",
                    rollback="Fail2ban-Jail-Datei und Bans koennen geordnet zurueckgenommen werden.",
                    executor_action="fail2ban.enable_sshd",
                    parameters={"jail_name": "sshd"},
                    evidence_refs=[f"finding:{auth_finding.code}"],
                    explain_why="Erhoehte oder haeufige Auth-Fehler lassen sich mit einer lokalen SSH-Jail eng begrenzt einhegen.",
                    status="proposal",
                    commands=["fail2ban-client status", "journalctl -u ssh -n 100 --no-pager"],
                )
            )

        if anomaly.score >= 0.45:
            top_process = snap.top_processes[0].name if snap.top_processes else "Workload"
            items.append(
                ActionPlanItem(
                    action_id="optimize-resource-hotspots",
                    title="Ressourcen-Hotspots profilieren",
                    category="optimize",
                    priority=74 if anomaly.score < 0.75 else 86,
                    risk_level="MEDIUM",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="observe_only",
                    target="local_system",
                    summary=f"Erhoehte Last auf CPU/RAM/Load; auffaelligster Prozess: {top_process}.",
                    rationale="Performance-Optimierung darf erst nach sauberer Ursachenanalyse automatisiert werden.",
                    rollback="Read-only Analyse, kein Rollback erforderlich.",
                    evidence_refs=["anomaly:resource_pressure"],
                    explain_why="Die Control Plane beobachtet Last-Hotspots, erlaubt aber ohne klaren Kausalnachweis noch keinen aggressiven Eingriff.",
                    status="proposal",
                    commands=[
                        "systemd-cgtop",
                        "journalctl -p warning -n 100",
                        "ps aux --sort=-%cpu | head",
                    ],
                )
            )

        if snap.ram_percent >= 85.0 or snap.swap_percent >= 35.0:
            top_memory_process = (
                max(snap.top_processes, key=lambda item: item.memory_percent).name
                if snap.top_processes
                else "Workload"
            )
            items.append(
                ActionPlanItem(
                    action_id="profile-memory-pressure",
                    title="Speicherdruck gezielt profilieren",
                    category="optimize",
                    priority=82,
                    risk_level="MEDIUM",
                    requires_approval=True,
                    readiness="ready_for_simulation",
                    doctrine_mode="controlled_apply",
                    target="local_system",
                    summary=(
                        f"RAM {snap.ram_percent}% und Swap {snap.swap_percent}% deuten auf anhaltenden "
                        f"Speicherdruck hin; auffaelligster Kandidat: {top_memory_process}."
                    ),
                    rationale="Hoher RAM-Druck destabilisiert die Control Plane auch dann, wenn der Gesamtscore noch nicht kritisch ist.",
                    rollback="Swappiness-Override kann per Snapshot-Restore oder Sysctl-Rollback zurueckgenommen werden.",
                    executor_action="resource.tune_swappiness",
                    parameters={"swappiness": 20},
                    evidence_refs=["anomaly:memory_pressure"],
                    explain_why="Der Host zeigt anhaltenden RAM-/Swap-Druck; ein konservativer Swappiness-Override ist reversibel und validierbar.",
                    status="proposal",
                    commands=[
                        "free -h",
                        "ps aux --sort=-%mem | head -20",
                        "sysctl -n vm.swappiness",
                    ],
                )
            )

        if any("Disk" in entry for entry in anomaly.anomalies):
            items.append(
                ActionPlanItem(
                    action_id="optimize-journald-vacuum",
                    title="Journald kontrolliert reduzieren",
                    category="optimize",
                    priority=72,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="ready_for_simulation",
                    doctrine_mode="controlled_apply",
                    target="local_system",
                    summary="Disk-Druck erkannt; Journald-Vakuum ist als konservative Raumgewinn-Massnahme verfuegbar.",
                    rationale="Journald-Vakuum reduziert belegten Log-Speicher ohne unkontrollierte Kernel- oder Service-Tweaks.",
                    rollback="Log-Inhalte sind nicht voll reversibel; deshalb nur low-risk und standardmaessig operator-gesteuert.",
                    executor_action="resource.journald_vacuum",
                    parameters={"vacuum_size": "500M"},
                    evidence_refs=["anomaly:disk_pressure"],
                    explain_why="Disk-Druck laesst sich durch begrenztes Journald-Vakuum reduzieren, ohne tiefer in Kernel- oder Dienstelogik einzugreifen.",
                    status="proposal",
                    commands=["journalctl --disk-usage", "journalctl --vacuum-size=500M"],
                )
            )

        if anomaly.score < 0.25 and security.score < 0.25:
            items.append(
                ActionPlanItem(
                    action_id="optimize-baseline-snapshot",
                    title="Golden Baseline fuer Telemetrie festhalten",
                    category="optimize",
                    priority=58,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="observe_only",
                    target="local_system",
                    summary="System liegt in einer ruhigen Betriebsphase.",
                    rationale="Eine bekannte gute Baseline verbessert Drift-Erkennung und spaetere Autonomie.",
                    rollback="Nur beobachtende Dokumentation, kein Rollback erforderlich.",
                    evidence_refs=["baseline:steady_state"],
                    explain_why="Ein sauberer Baseline-Snapshot verbessert spaetere Ursachenanalyse und Drift-Erkennung.",
                    status="proposal",
                    simulation_available=False,
                    commands=[
                        "uname -a",
                        "systemctl --failed",
                        "ss -lntup",
                    ],
                )
            )

        total_devices = int(fleet.get("summary", {}).get("total_devices", 0))
        if total_devices <= 1:
            items.append(
                ActionPlanItem(
                    action_id="fleet-server-prep",
                    title="Server-Control-Plane fuer Abo-Modell vorbereiten",
                    category="fleet",
                    priority=66,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="architecture",
                    doctrine_mode="observe_only",
                    target="server_control_plane",
                    summary="Die lokale Instanz ist als erster verwalteter Node registriert.",
                    rationale="Der naechste Evolutionsschritt ist eine signierte Enrollment- und Command-Queue-Architektur fuer externe Geraete.",
                    rollback="Keine Systemmutation; Architekturpfad kann folgenlos verschoben werden.",
                    evidence_refs=["fleet:seed_control_plane"],
                    explain_why="Die lokale Instanz ist der erste registrierte Knoten und damit der Ausgangspunkt fuer spaetere souveraene Fleet-Interop.",
                    status="proposal",
                    simulation_available=False,
                    commands=[
                        "Server: mTLS Enrollment Endpoint bereitstellen",
                        "Server: Tenant- und Billing-Claims an Device-Identity koppeln",
                        "Agent: Signed heartbeats + capability manifests uebermitteln",
                    ],
                )
            )

        if risk_class in {"R2", "R3", "R4"}:
            items.append(
                ActionPlanItem(
                    action_id="governance-risk-uplift",
                    title="Risikoklasse mit tieferem Eval- und Oversight-Regime bedienen",
                    category="governance",
                    priority=84,
                    risk_level="HIGH",
                    requires_approval=False,
                    readiness="governance",
                    doctrine_mode="safe_mode",
                    target="governance_layer",
                    summary=f"Die Suite ist aktuell als {risk_class} klassifiziert.",
                    rationale="Hoehere Risikoklassen verlangen nach 8.0 strengere Evals, Oversight und Red-Team-Protokolle.",
                    rollback="Governance-Pfad; keine unmittelbare OS-Mutation.",
                    evidence_refs=[f"governance:{risk_class.lower()}"],
                    explain_why="Die Governance-Schicht fordert bei hoeheren Risikoklassen mehr Oversight und Eval-Tiefe.",
                    status="proposal",
                    simulation_available=False,
                    commands=[
                        "Risikoklassifizierung erneut pruefen",
                        "Red-Team- und Eval-Protokolle vertiefen",
                    ],
                )
            )

        existing_ids = {item.action_id for item in items}
        for incident in incidents:
            action_id = str(incident.get("action_id", "")).strip()
            incident_id = str(incident.get("incident_id", action_id or "incident"))
            if not action_id or incident_id in existing_ids:
                continue
            items.append(
                ActionPlanItem(
                    action_id=incident_id,
                    title=str(incident.get("title", action_id)),
                    category="incident",
                    priority=80,
                    risk_level=str(incident.get("severity", "MEDIUM")),
                    requires_approval=not bool(incident.get("auto_eligible", False)),
                    readiness="ready_for_simulation",
                    doctrine_mode=str(doctrine.get("state", "observe_only")),
                    target="local_system",
                    summary=str(incident.get("summary", "")),
                    rationale=f"Vorfall aus {incident.get('source', 'unknown')} in konkrete Executor-Aktion uebersetzt.",
                    rollback="Rollback abhaengig von der verknuepften Executor-Aktion.",
                    executor_action=action_id,
                    parameters=dict(incident.get("parameters", {})),
                    evidence_refs=[str(incident.get("incident_id", incident_id))],
                    explain_why=str(incident.get("explain_why", "Korrelierte Telemetrie und Sicherheitsbefunde haben diesen Vorschlag erzeugt.")),
                    status="proposal",
                    commands=[],
                )
            )
            existing_ids.add(incident_id)

        runtime = runtime or {}
        if int(runtime.get("high_severity_events", 0) or 0) > 0:
            items.append(
                ActionPlanItem(
                    action_id="runtime-escalation-review",
                    title="Runtime-Sicherheitsereignisse korrelieren",
                    category="runtime",
                    priority=89,
                    risk_level="MEDIUM",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="safe_mode",
                    target="local_system",
                    summary=f"{runtime.get('high_severity_events', 0)} hochpriorisierte Runtime-Events erkannt.",
                    rationale="Runtime-Quellen liefern tieferen Prozess-/Syscall-Kontext, sollen aber zunaechst nur detektieren und korrelieren.",
                    rollback="Read-only Analyse, kein Rollback erforderlich.",
                    evidence_refs=["runtime:current"],
                    explain_why="Falco- oder Tetragon-Signale deuten auf auffaellige Prozess- oder Netzwerkpfade hin und muessen zuerst korreliert werden.",
                    status="proposal",
                    simulation_available=False,
                    commands=["/api/runtime/events pruefen", "Evidence-Chain fuer betroffene Aktionen lesen"],
                )
            )

        gpu = gpu or {}
        if float(gpu.get("risk_score", 0.0) or 0.0) >= 0.18:
            items.append(
                ActionPlanItem(
                    action_id="gpu-pressure-review",
                    title="GPU-Workload konservativ einordnen",
                    category="optimize",
                    priority=78,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="observe_only",
                    target="local_system",
                    summary=str(gpu.get("recommendation", "GPU-Befund vorhanden.")),
                    rationale="GPU-Druck darf fuer AI-Hosts sichtbar sein, aber ohne explizite Policy nicht aggressiv optimiert werden.",
                    rollback="Beobachtender Pfad; kein Rollback erforderlich.",
                    evidence_refs=["gpu:current"],
                    explain_why="Temperatur-, VRAM- oder Spitzenlastindikatoren legen eine vorsichtige Workload-Priorisierung nahe.",
                    status="proposal",
                    simulation_available=False,
                    commands=["/api/gpu/status pruefen"],
                )
            )

        predictive_risk = predictive_risk or {}
        predicted_score = float(predictive_risk.get("risk_score", 0.0) or 0.0)
        suggested_state = str(predictive_risk.get("suggested_doctrine_state", doctrine.get("state", "observe_only")))
        if predicted_score >= 0.5 and suggested_state != str(doctrine.get("state", "observe_only")):
            items.append(
                ActionPlanItem(
                    action_id="predictive-risk-guardrail",
                    title="Praediktive Risikosteigerung absichern",
                    category="predictive",
                    priority=85,
                    risk_level="MEDIUM",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode=suggested_state,
                    target="control_plane",
                    summary=f"Praediktiver Risiko-Score {predicted_score:.2f} mit Vorschlag {suggested_state}.",
                    rationale="Trend, Baseline-Abweichung und Rollback-Historie deuten auf steigendes Betriebsrisiko hin.",
                    rollback="Nur Zustands- und Oversight-Empfehlung, keine direkte Mutation.",
                    evidence_refs=["predictive:risk"],
                    explain_why=str(predictive_risk.get("explanation", "Die lokale Risikobaseline zeigt eine defensive Eskalation an.")),
                    status="proposal",
                    simulation_available=False,
                    commands=["/api/predictive-risk pruefen"],
                )
            )

        if not items:
            items.append(
                ActionPlanItem(
                    action_id="steady-state-monitoring",
                    title="Steady-State weiter beobachten",
                    category="observe",
                    priority=40,
                    risk_level="LOW",
                    requires_approval=False,
                    readiness="analysis_only",
                    doctrine_mode="observe_only",
                    target="local_system",
                    summary="Keine priorisierten Eingriffe erforderlich.",
                    rationale="Doktrinkonform bleibt das System im beobachtenden Modus, solange kein evidenzbasierter Bedarf vorliegt.",
                    rollback="Keine Mutation, kein Rollback erforderlich.",
                    evidence_refs=["baseline:steady_state"],
                    explain_why="Es liegt derzeit kein evidenzbasierter Grund fuer einen Eingriff vor.",
                    status="proposal",
                    simulation_available=False,
                    commands=[],
                )
            )

        for item in items:
            if not item.explain_why:
                item.explain_why = item.rationale

        items.sort(key=lambda item: (-item.priority, item.title))
        approval_count = sum(1 for item in items if item.requires_approval)
        summary = (
            f"{len(items)} priorisierte Massnahmen, {approval_count} davon freigabepflichtig. "
            f"Autonomieprofil: {autonomy_mode}."
        )

        return ActionPlan(
            generated_at=datetime.datetime.now().isoformat(),
            autonomy_mode=autonomy_mode,
            summary=summary,
            items=items[:8],
        )

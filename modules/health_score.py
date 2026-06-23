"""
HEALTH-SCORE - Erklaerbarer System-Health-Score und praediktive Health-Hinweise.

Rein lesend, dependency-frei. Wandelt den SystemObserver-Snapshot (plus Anomalie-,
Security- und Predictive-Risk-Kontext) in einen deterministischen, nachvollziehbaren
Gesundheitswert (0-100), eine Note und konkrete Vorhersagen um. Jeder Punktabzug
wird als 'driver' mit Begruendung ausgewiesen - so bleibt der Score erklaerbar und
auditierbar (Doktrin: messen, vergleichen, dokumentieren).

Der Score speist Header, Overview-Gauge und die Health-Seite des Dashboards und ist
bewusst defensiv kalibriert: er bestraft Patch-Rueckstand und Speicherdruck staerker,
weil beide Cybersecurity- und Stabilitaetsrisiken gleichzeitig sind.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Any


@dataclass
class HealthDriver:
    component: str
    impact: int          # negativer Punktwert (Abzug)
    severity: str        # LOW | MEDIUM | HIGH | CRITICAL
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "impact": self.impact,
            "severity": self.severity,
            "detail": self.detail,
        }


@dataclass
class HealthPrediction:
    prediction_id: str
    severity: str
    title: str
    detail: str
    eta_hint: str = ""
    recommended_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.prediction_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "eta_hint": self.eta_hint,
            "recommended_action": self.recommended_action,
        }


@dataclass
class HealthResult:
    score: int
    grade: str
    label: str
    posture: str
    components: dict[str, Any] = field(default_factory=dict)
    drivers: list[HealthDriver] = field(default_factory=list)
    predictions: list[HealthPrediction] = field(default_factory=list)
    observed_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "score": self.score,
            "grade": self.grade,
            "label": self.label,
            "posture": self.posture,
            "components": self.components,
            "drivers": [driver.to_dict() for driver in self.drivers],
            "predictions": [prediction.to_dict() for prediction in self.predictions],
            "prediction_count": len(self.predictions),
            "observed_at": self.observed_at,
        }


class HealthScoreEngine:
    """
    Erklaerbarer Health-Score. Keine OS-Mutation, keine externen Abhaengigkeiten.
    """

    def evaluate(
        self,
        system: dict[str, Any],
        anomaly: dict[str, Any] | None = None,
        security: dict[str, Any] | None = None,
        predictive_risk: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        system = system or {}
        anomaly = anomaly or {}
        security = security or {}
        predictive_risk = predictive_risk or {}
        controls = security.get("controls", {}) if isinstance(security, dict) else {}

        cpu = _f(system.get("cpu_percent"))
        ram = _f(system.get("ram_percent"))
        swap = _f(system.get("swap_percent"))
        cpu_count = max(1, int(system.get("cpu_count") or 1))
        load5 = _f(system.get("load_avg_5m"))
        load_per_core = load5 / cpu_count if cpu_count else load5
        zombies = int(system.get("zombie_count") or 0)
        uptime_hours = _f(system.get("uptime_hours"))
        disks = system.get("disks") or []
        worst_disk = max((_f(d.get("percent")) for d in disks), default=0.0)
        worst_disk_mount = ""
        worst_free_gb = 0.0
        for disk in disks:
            if _f(disk.get("percent")) == worst_disk:
                worst_disk_mount = str(disk.get("mountpoint", ""))
                worst_free_gb = _f(disk.get("free_gb"))
                break

        pending_updates = int(controls.get("pending_updates") or 0)
        security_updates = int(controls.get("security_updates") or 0)

        drivers: list[HealthDriver] = []
        score = 100

        # ── CPU ───────────────────────────────────────────────────────────────
        cpu_penalty, cpu_sev = _band(cpu, [(95, 20), (85, 12), (70, 5)])
        if cpu_penalty:
            drivers.append(HealthDriver("cpu", -cpu_penalty, cpu_sev, f"CPU-Auslastung {cpu:.0f}%."))
            score -= cpu_penalty

        # ── RAM ───────────────────────────────────────────────────────────────
        ram_penalty, ram_sev = _band(ram, [(95, 22), (90, 15), (80, 7)])
        if ram_penalty:
            drivers.append(HealthDriver("ram", -ram_penalty, ram_sev, f"RAM-Auslastung {ram:.0f}%."))
            score -= ram_penalty

        # ── Swap ──────────────────────────────────────────────────────────────
        swap_penalty, swap_sev = _band(swap, [(60, 15), (35, 8), (10, 3)])
        if swap_penalty:
            drivers.append(HealthDriver("swap", -swap_penalty, swap_sev, f"Swap-Nutzung {swap:.0f}%."))
            score -= swap_penalty

        # ── Disk ──────────────────────────────────────────────────────────────
        disk_penalty, disk_sev = _band(worst_disk, [(95, 25), (90, 15), (80, 7)])
        if disk_penalty:
            mount = worst_disk_mount or "/"
            drivers.append(HealthDriver("disk", -disk_penalty, disk_sev, f"Belegung {worst_disk:.0f}% auf {mount} ({worst_free_gb:.1f} GB frei)."))
            score -= disk_penalty

        # ── Load (pro Kern) ──────────────────────────────────────────────────
        load_penalty, load_sev = _band(load_per_core, [(2.0, 15), (1.5, 10), (1.0, 4)])
        if load_penalty:
            drivers.append(HealthDriver("load", -load_penalty, load_sev, f"Load {load5:.2f} bei {cpu_count} Kernen ({load_per_core:.2f}/Kern)."))
            score -= load_penalty

        # ── Zombie-Prozesse ──────────────────────────────────────────────────
        if zombies >= 5:
            drivers.append(HealthDriver("processes", -6, "MEDIUM", f"{zombies} Zombie-Prozesse."))
            score -= 6
        elif zombies > 0:
            drivers.append(HealthDriver("processes", -2, "LOW", f"{zombies} Zombie-Prozess(e)."))
            score -= 2

        # ── Patch-Hygiene (Security + Stabilitaet) ───────────────────────────
        if security_updates >= 5 or pending_updates >= 25:
            drivers.append(HealthDriver("patching", -8, "HIGH", f"{pending_updates} offene Updates ({security_updates} sicherheitsrelevant)."))
            score -= 8
        elif pending_updates > 0:
            drivers.append(HealthDriver("patching", -3, "MEDIUM", f"{pending_updates} offene Paket-Updates."))
            score -= 3

        # ── Anomalie-Kontext ─────────────────────────────────────────────────
        anomaly_score = _f(anomaly.get("score"))
        if anomaly_score >= 0.45:
            penalty = 8 if anomaly_score >= 0.75 else 4
            sev = "HIGH" if anomaly_score >= 0.75 else "MEDIUM"
            drivers.append(HealthDriver("anomaly", -penalty, sev, f"Anomalie-Score {anomaly_score:.2f} ({anomaly.get('severity', 'n/a')})."))
            score -= penalty

        score = max(0, min(100, score))
        grade = _grade(score)
        label, posture = _label(score)

        components = {
            "cpu_percent": round(cpu, 1),
            "ram_percent": round(ram, 1),
            "swap_percent": round(swap, 1),
            "disk_percent": round(worst_disk, 1),
            "disk_mount": worst_disk_mount or "/",
            "disk_free_gb": round(worst_free_gb, 1),
            "load_per_core": round(load_per_core, 2),
            "load_avg_5m": round(load5, 2),
            "cpu_count": cpu_count,
            "zombie_count": zombies,
            "uptime_hours": round(uptime_hours, 1),
            "pending_updates": pending_updates,
            "security_updates": security_updates,
        }

        predictions = self._predict(
            cpu=cpu,
            ram=ram,
            swap=swap,
            worst_disk=worst_disk,
            worst_disk_mount=worst_disk_mount or "/",
            worst_free_gb=worst_free_gb,
            load_per_core=load_per_core,
            uptime_hours=uptime_hours,
            pending_updates=pending_updates,
            security_updates=security_updates,
            predictive_risk=predictive_risk,
        )

        return HealthResult(
            score=score,
            grade=grade,
            label=label,
            posture=posture,
            components=components,
            drivers=sorted(drivers, key=lambda d: d.impact),
            predictions=predictions,
        ).to_dict()

    def _predict(
        self,
        *,
        cpu: float,
        ram: float,
        swap: float,
        worst_disk: float,
        worst_disk_mount: str,
        worst_free_gb: float,
        load_per_core: float,
        uptime_hours: float,
        pending_updates: int,
        security_updates: int,
        predictive_risk: dict[str, Any],
    ) -> list[HealthPrediction]:
        predictions: list[HealthPrediction] = []

        if worst_disk >= 85:
            sev = "HIGH" if worst_disk >= 92 else "MEDIUM"
            predictions.append(
                HealthPrediction(
                    prediction_id="disk_fill",
                    severity=sev,
                    title="Speicher koennte volllaufen",
                    detail=f"{worst_disk_mount} ist zu {worst_disk:.0f}% belegt ({worst_free_gb:.1f} GB frei). Ohne Bereinigung droht ein Schreib-Stopp.",
                    eta_hint="naechste Tage" if worst_disk >= 92 else "naechste Wochen",
                    recommended_action="resource.journald_vacuum",
                )
            )

        if ram >= 88 and swap >= 25:
            predictions.append(
                HealthPrediction(
                    prediction_id="memory_pressure",
                    severity="HIGH",
                    title="Anhaltender Speicherdruck",
                    detail=f"RAM {ram:.0f}% und Swap {swap:.0f}% deuten auf wachsendes OOM-Risiko hin.",
                    eta_hint="akut",
                    recommended_action="resource.tune_swappiness",
                )
            )

        if load_per_core >= 1.5:
            predictions.append(
                HealthPrediction(
                    prediction_id="cpu_saturation",
                    severity="MEDIUM",
                    title="CPU-Saettigung wahrscheinlich",
                    detail=f"Load {load_per_core:.2f} pro Kern. Latenz und Instabilitaet koennen zunehmen.",
                    eta_hint="anhaltend",
                )
            )

        if security_updates >= 5 or pending_updates >= 25:
            predictions.append(
                HealthPrediction(
                    prediction_id="patch_backlog",
                    severity="HIGH",
                    title="Patch-Rueckstand erhoeht Risiko",
                    detail=f"{pending_updates} offene Updates ({security_updates} sicherheitsrelevant) vergroessern das Exploit- und Ausfallfenster.",
                    eta_hint="laufend",
                    recommended_action="patch.apply_security_updates",
                )
            )

        if uptime_hours >= 24 * 30 and pending_updates > 0:
            predictions.append(
                HealthPrediction(
                    prediction_id="reboot_due",
                    severity="MEDIUM",
                    title="Reboot empfehlenswert",
                    detail=f"Uptime {uptime_hours / 24:.0f} Tage bei offenen Updates - Kernel-/Bibliotheks-Patches sind moeglicherweise nicht aktiv.",
                    eta_hint="Wartungsfenster",
                )
            )

        risk_score = _f(predictive_risk.get("risk_score"))
        if risk_score >= 0.5:
            predictions.append(
                HealthPrediction(
                    prediction_id="predictive_risk",
                    severity="HIGH" if risk_score >= 0.7 else "MEDIUM",
                    title="Praediktives Betriebsrisiko steigt",
                    detail=str(predictive_risk.get("explanation") or f"Risiko-Score {risk_score:.2f} aus Trend, Baseline-Abweichung und Rollback-Historie."),
                    eta_hint="Trend",
                    recommended_action=str(predictive_risk.get("recommended_next_action", "")),
                )
            )

        return predictions


def _f(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _band(value: float, bands: list[tuple[float, int]]) -> tuple[int, str]:
    """Liefert (Abzug, Severity) fuer den ersten ueberschrittenen Schwellenwert."""
    severities = ["CRITICAL", "HIGH", "MEDIUM"]
    for index, (threshold, penalty) in enumerate(bands):
        if value >= threshold:
            severity = severities[index] if index < len(severities) else "LOW"
            return penalty, severity
    return 0, "LOW"


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "E"


def _label(score: int) -> tuple[str, str]:
    if score >= 90:
        return "Ausgezeichnet", "excellent"
    if score >= 75:
        return "Gesund", "healthy"
    if score >= 60:
        return "Stabil", "fair"
    if score >= 40:
        return "Beobachten", "degraded"
    return "Kritisch", "critical"

"""
ANOMALY-DETECTOR - Classification and resonance scoring.
Feeds the Doktrin-8.0 observe/classify/analyze/assess_risk cycle.
"""

from __future__ import annotations

from dataclasses import dataclass

from modules.system_observer import SystemSnapshot


@dataclass
class AnomalyReport:
    score: float
    severity: str
    anomalies: list[str]
    recommendations: list[str]

    def to_dict(self) -> dict:
        return {
            "score": round(self.score, 3),
            "severity": self.severity,
            "anomalies": self.anomalies,
            "recommendations": self.recommendations,
        }


THRESHOLDS = {
    "cpu_warn": 70.0,
    "cpu_crit": 90.0,
    "ram_warn": 75.0,
    "ram_crit": 90.0,
    "swap_warn": 40.0,
    "swap_crit": 80.0,
    "disk_warn": 80.0,
    "disk_crit": 95.0,
    "load_warn_factor": 1.5,
    "load_crit_factor": 2.5,
    "zombie_warn": 3,
    "zombie_crit": 10,
}


class AnomalyDetector:
    """
    Scores system anomalies and produces a resonance score.
    Feeds into DocktrinEngine.update_resonance().
    """

    def analyze(self, snap: SystemSnapshot) -> AnomalyReport:
        anomalies: list[str] = []
        recommendations: list[str] = []
        score = 0.0

        if snap.cpu_percent >= THRESHOLDS["cpu_crit"]:
            anomalies.append(f"CPU KRITISCH: {snap.cpu_percent}% (Grenze: {THRESHOLDS['cpu_crit']}%)")
            recommendations.append("CPU-Spitzen ueber Prozessliste und systemd-cgtop einhegen.")
            score += 0.30
        elif snap.cpu_percent >= THRESHOLDS["cpu_warn"]:
            anomalies.append(f"CPU erhoeht: {snap.cpu_percent}%")
            recommendations.append("Top-CPU-Prozesse beobachten und Workloads staffeln.")
            score += 0.12

        if snap.ram_percent >= THRESHOLDS["ram_crit"]:
            anomalies.append(f"RAM KRITISCH: {snap.ram_percent}% belegt")
            recommendations.append("Speicherlecks pruefen; nicht benoetigte Dienste geordnet entlasten.")
            score += 0.25
        elif snap.ram_percent >= THRESHOLDS["ram_warn"]:
            anomalies.append(f"RAM erhoeht: {snap.ram_percent}%")
            recommendations.append("Speicherverbrauch nach Diensten profilieren.")
            score += 0.10

        if snap.swap_percent >= THRESHOLDS["swap_crit"]:
            anomalies.append(f"Swap KRITISCH: {snap.swap_percent}% belegt")
            recommendations.append("Swap-Druck reduzieren und RAM-Hotspots lokalisieren.")
            score += 0.20
        elif snap.swap_percent >= THRESHOLDS["swap_warn"]:
            anomalies.append(f"Swap erhoeht: {snap.swap_percent}%")
            recommendations.append("RAM-Pressure beobachten, bevor Prozesse beendet werden.")
            score += 0.08

        for disk in snap.disks:
            if disk.percent >= THRESHOLDS["disk_crit"]:
                anomalies.append(f"Disk KRITISCH: {disk.mountpoint} - {disk.percent}% voll")
                recommendations.append(f"Speicherplatz auf {disk.mountpoint} mit Freigabeplan bereinigen.")
                score += 0.20
            elif disk.percent >= THRESHOLDS["disk_warn"]:
                anomalies.append(f"Disk erhoeht: {disk.mountpoint} - {disk.percent}%")
                recommendations.append(f"Auf {disk.mountpoint} Wachstumstreiber identifizieren.")
                score += 0.08

        if snap.cpu_count and snap.load_avg_1m:
            load_ratio = snap.load_avg_1m / max(snap.cpu_count, 1)
            if load_ratio >= THRESHOLDS["load_crit_factor"]:
                anomalies.append(f"Load Average KRITISCH: {snap.load_avg_1m} ({load_ratio:.1f}x CPU-Kerne)")
                recommendations.append("Runqueue-Stau gegen Services, I/O und Scheduler korrelieren.")
                score += 0.15
            elif load_ratio >= THRESHOLDS["load_warn_factor"]:
                anomalies.append(f"Load Average erhoeht: {snap.load_avg_1m}")
                recommendations.append("Load-Trend gegen CPU- und I/O-Metriken abgleichen.")
                score += 0.06

        if snap.zombie_count >= THRESHOLDS["zombie_crit"]:
            anomalies.append(f"Zombie-Prozesse KRITISCH: {snap.zombie_count} Zombies gefunden")
            recommendations.append("Elternprozesse der Zombies identifizieren und kontrolliert neu starten.")
            score += 0.10
        elif snap.zombie_count >= THRESHOLDS["zombie_warn"]:
            anomalies.append(f"Zombie-Prozesse erhoeht: {snap.zombie_count}")
            recommendations.append("Zombie-Prozesse auf haengende Elternprozesse rueckverfolgen.")
            score += 0.04

        score = min(score, 1.0)
        severity = self._severity(score)

        if not anomalies:
            recommendations = ["System im Normalbetrieb. Keine unmittelbaren Massnahmen erforderlich."]
        else:
            recommendations = list(dict.fromkeys(recommendations))

        return AnomalyReport(
            score=score,
            severity=severity,
            anomalies=anomalies,
            recommendations=recommendations,
        )

    def _severity(self, score: float) -> str:
        if score >= 0.75:
            return "CRITICAL"
        if score >= 0.5:
            return "HIGH"
        if score >= 0.25:
            return "MEDIUM"
        return "LOW"

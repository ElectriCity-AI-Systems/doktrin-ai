"""
SECURITY-GUARD - Hardening posture assessment for Ubuntu hosts.
Produces doctrine-aware security findings without mutating the OS.
"""

from __future__ import annotations

import datetime
import subprocess
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, TypeVar

from modules.anomaly_detector import AnomalyReport
from modules.system_observer import ListeningPortInfo, SystemSnapshot

T = TypeVar("T")


@dataclass
class SecurityFinding:
    code: str
    severity: str
    title: str
    evidence: str
    recommendation: str
    rollback: str
    requires_approval: bool = True
    recommended_actions: list[dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SecurityAssessment:
    score: float
    posture: str
    hardening_score: int
    recommended_state: str
    findings: list[SecurityFinding] = field(default_factory=list)
    controls: dict[str, object] = field(default_factory=dict)
    observed_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "score": round(self.score, 3),
            "posture": self.posture,
            "hardening_score": self.hardening_score,
            "recommended_state": self.recommended_state,
            "findings": [finding.to_dict() for finding in self.findings],
            "controls": self.controls,
            "observed_at": self.observed_at,
        }


class SecurityGuard:
    """
    Observes host hardening posture and turns findings into structured risk.
    No live changes are executed here.
    """

    _severity_weights = {
        "LOW": 0.08,
        "MEDIUM": 0.16,
        "HIGH": 0.28,
        "CRITICAL": 0.40,
    }
    _expected_public_ports = {22, 80, 443}
    _high_risk_public_ports = {21, 23, 2375, 3000, 3306, 5432, 6379, 8080, 9200, 27017}
    _ignore_udp_ports = {5353, 1900}
    _udp_service_ports = {53, 67, 68, 69, 123, 161, 162, 500, 514, 51820}
    _auth_log_candidates = (Path("/var/log/auth.log"), Path("/var/log/secure"))

    def __init__(self):
        self._cache: dict[str, tuple[float, object]] = {}

    def assess(self, snap: SystemSnapshot, anomaly: AnomalyReport) -> SecurityAssessment:
        findings: list[SecurityFinding] = []

        firewall_state = self._cached("ufw_active", 30.0, self._ufw_state)
        update_state = self._cached("package_updates", 300.0, self._pending_updates)
        auth_state = self._cached("auth_failures", 60.0, self._recent_auth_failures)
        raw_public_ports = [port for port in snap.listening_ports if port.exposed]
        public_ports = [port for port in raw_public_ports if self._is_actionable_public_surface(port)]
        unusual_public_ports = [
            port for port in public_ports if port.port not in self._expected_public_ports
        ]
        firewall_active = firewall_state["active"]
        auth_failures = auth_state["count"]

        if not firewall_state["observable"]:
            findings.append(
                SecurityFinding(
                    code="ufw_status_unknown",
                    severity="HIGH",
                    title="Firewall-Status nicht verifizierbar",
                    evidence=firewall_state["error"] or "UFW-Status konnte nicht erhoben werden.",
                    recommendation="Privilegierte Verifikation von UFW oder alternativer Host-Firewall erzwingen.",
                    rollback="Nur Beobachtungsbefund; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[],
                )
            )

        if firewall_active is False:
            findings.append(
                SecurityFinding(
                    code="ufw_inactive",
                    severity="HIGH",
                    title="Firewall-Basislinie fehlt",
                    evidence="UFW meldet Status 'inactive'.",
                    recommendation="Eingehende Verbindungen ueber eine explizite Allowlist absichern.",
                    rollback="Rollback moeglich ueber 'sudo ufw disable'.",
                    requires_approval=True,
                    recommended_actions=[
                        {
                            "action_id": "firewall.apply_baseline",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )

        pending_updates = update_state["count"]
        security_updates = update_state["security_count"]
        if not update_state["observable"]:
            findings.append(
                SecurityFinding(
                    code="update_visibility_unknown",
                    severity="HIGH",
                    title="Patch-Backlog nicht verifizierbar",
                    evidence=update_state["error"] or "Upgradable-Paketliste konnte nicht gelesen werden.",
                    recommendation="APT-Sichtbarkeit wiederherstellen, bevor aendernde Automatisierung erlaubt wird.",
                    rollback="Nur Beobachtungsbefund; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "patch.refresh_index",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )

        if pending_updates >= 25 or security_updates >= 5:
            findings.append(
                SecurityFinding(
                    code="pending_security_updates",
                    severity="HIGH",
                    title="Viele offene Paket-Updates",
                    evidence=f"{pending_updates} Upgrades ausstehend, davon {security_updates} mit 'security' im Channel.",
                    recommendation="Wartungsfenster fuer apt upgrade mit Snapshot oder VM-Checkpoint planen.",
                    rollback="Rollback ueber Paket-History und System-Snapshot vorbereiten.",
                    requires_approval=True,
                    recommended_actions=[
                        {
                            "action_id": "patch.apply_security_updates",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )
        elif pending_updates > 0:
            findings.append(
                SecurityFinding(
                    code="pending_updates",
                    severity="MEDIUM",
                    title="Offene Paket-Updates erkannt",
                    evidence=f"{pending_updates} Upgrades stehen an.",
                    recommendation="Patch-Backlog priorisieren und changelog-sensitiv ausrollen.",
                    rollback="Vor Upgrade Paketliste und Konfigurationsdateien sichern.",
                    requires_approval=True,
                    recommended_actions=[
                        {
                            "action_id": "patch.apply_security_updates",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )

        if not auth_state["observable"]:
            findings.append(
                SecurityFinding(
                    code="auth_visibility_unknown",
                    severity="MEDIUM",
                    title="Authentifizierungslogs nicht verifizierbar",
                    evidence=auth_state["error"] or "Auth-Logs oder Journal konnten nicht ausgewertet werden.",
                    recommendation="SSH-/Auth-Logpfade und Journal-Zugriff pruefen, bevor Security-Aussagen verhaertet werden.",
                    rollback="Nur Beobachtungsbefund; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[],
                )
            )

        if auth_failures >= 15:
            findings.append(
                SecurityFinding(
                    code="auth_failures_spike",
                    severity="HIGH",
                    title="Haefige fehlgeschlagene Authentifizierungen",
                    evidence=f"{auth_failures} fehlgeschlagene Auth-Events in den zuletzt beobachteten Logzeilen.",
                    recommendation="SSH-Quelle, exposed Ports und Fail2ban-/Firewall-Regeln pruefen.",
                    rollback="Nur beobachtende Analyse; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "fail2ban.enable_sshd",
                            "parameters": {"jail_name": "sshd"},
                            "self_healing_allowed": True,
                        }
                    ],
                )
            )
        elif auth_failures >= 5:
            findings.append(
                SecurityFinding(
                    code="auth_failures_notice",
                    severity="MEDIUM",
                    title="Erhoehte Login-Fehlversuche",
                    evidence=f"{auth_failures} fehlgeschlagene Auth-Events erkannt.",
                    recommendation="Logins, Schluesselrotation und Rate-Limits kontrollieren.",
                    rollback="Nur beobachtende Analyse; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "fail2ban.enable_sshd",
                            "parameters": {"jail_name": "sshd"},
                            "self_healing_allowed": True,
                        }
                    ],
                )
            )

        if unusual_public_ports:
            highest_severity = (
                "HIGH"
                if any(port.port in self._high_risk_public_ports for port in unusual_public_ports)
                else "MEDIUM"
            )
            evidence = ", ".join(self._format_port(port) for port in unusual_public_ports[:5])
            findings.append(
                SecurityFinding(
                    code="unexpected_public_ports",
                    severity=highest_severity,
                    title="Unerwartete oeffentliche Port-Bindings",
                    evidence=evidence,
                    recommendation="Exponierte Dienste auf Business-Need, mTLS und Firewall-Segmentierung pruefen.",
                    rollback="Ports koennen per Dienst-Config oder Firewall-Regel wieder geschlossen werden.",
                    requires_approval=True,
                    recommended_actions=[
                        {
                            "action_id": "firewall.apply_baseline",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )
        elif len(public_ports) > 3:
            findings.append(
                SecurityFinding(
                    code="broad_public_surface",
                    severity="MEDIUM",
                    title="Breite oeffentliche Angriffsoberflaeche",
                    evidence=f"{len(public_ports)} oeffentlich gebundene Ports beobachtet.",
                    recommendation="Oeffentliche Dienste konsolidieren und auf Reverse-Proxy/Allowlists reduzieren.",
                    rollback="Nur Planungsbefund; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "firewall.apply_baseline",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )

        if anomaly.score >= 0.75:
            findings.append(
                SecurityFinding(
                    code="resource_instability",
                    severity="HIGH",
                    title="Systeminstabilitaet mit Sicherheitswirkung",
                    evidence=f"Anomalie-Score {anomaly.score:.2f} ({anomaly.severity}).",
                    recommendation="Containment vor Optimierung: Ursache isolieren, dann Last senken.",
                    rollback="Nur beobachtende Analyse; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "containment.activate",
                            "parameters": {},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )
        elif anomaly.score >= 0.45:
            findings.append(
                SecurityFinding(
                    code="resource_pressure",
                    severity="MEDIUM",
                    title="Erhoehte Ressourcenlast kann Schutzmechanismen schwaechen",
                    evidence=f"Anomalie-Score {anomaly.score:.2f} ({anomaly.severity}).",
                    recommendation="Hotspots profilieren, bevor automatische Optimierungen zugelassen werden.",
                    rollback="Nur beobachtende Analyse; keine Live-Aenderung erfolgt.",
                    requires_approval=False,
                    recommended_actions=[
                        {
                            "action_id": "resource.tune_swappiness",
                            "parameters": {"swappiness": 20},
                            "self_healing_allowed": False,
                        }
                    ],
                )
            )

        score = min(sum(self._severity_weights[finding.severity] for finding in findings), 1.0)
        posture = self._posture(score)
        hardening_score = max(0, min(100, round((1.0 - score) * 100)))
        recommended_state = self._recommended_state(score, findings)

        controls = {
            "ufw_active": firewall_active,
            "ufw_observable": firewall_state["observable"],
            "pending_updates": pending_updates,
            "security_updates": security_updates,
            "update_observable": update_state["observable"],
            "failed_auth_events_recent": auth_failures,
            "auth_observable": auth_state["observable"],
            "public_ports": len(public_ports),
            "raw_public_bindings": len(raw_public_ports),
            "unexpected_public_ports": len(unusual_public_ports),
            "logged_in_users": snap.logged_in_users,
            "kernel_version": snap.kernel_version,
            "sample_update_packages": update_state["packages"][:5],
            "remediation_candidates": [
                action
                for finding in findings
                for action in finding.recommended_actions
            ],
        }

        findings.sort(key=self._sort_key)
        return SecurityAssessment(
            score=score,
            posture=posture,
            hardening_score=hardening_score,
            recommended_state=recommended_state,
            findings=findings,
            controls=controls,
        )

    def _ufw_state(self) -> dict[str, object]:
        result = subprocess.run(
            ["ufw", "status"],
            capture_output=True,
            check=False,
            text=True,
        )
        output = result.stdout.strip()
        if result.returncode != 0 and not output:
            return {
                "observable": False,
                "active": None,
                "error": (result.stderr or "").strip() or "ufw status fehlgeschlagen.",
            }

        if not output:
            return {"observable": False, "active": None, "error": "ufw status lieferte keine Ausgabe."}

        first_line = output.splitlines()[0].strip().lower()
        if "inactive" in first_line:
            return {"observable": True, "active": False, "error": ""}
        if "active" in first_line:
            return {"observable": True, "active": True, "error": ""}
        return {"observable": False, "active": None, "error": f"Unklare UFW-Antwort: {first_line}"}

    def _pending_updates(self) -> dict[str, object]:
        result = subprocess.run(
            ["bash", "-lc", "apt list --upgradable 2>/dev/null"],
            capture_output=True,
            check=False,
            text=True,
        )
        output = result.stdout.strip()
        if result.returncode != 0 and not output:
            return {
                "observable": False,
                "count": 0,
                "security_count": 0,
                "packages": [],
                "error": (result.stderr or "").strip() or "apt list --upgradable fehlgeschlagen.",
            }

        lines = [
            line.strip()
            for line in output.splitlines()
            if "/" in line and not line.lower().startswith("listing")
        ]
        packages = [line.split("/", 1)[0] for line in lines]
        security_count = sum(1 for line in lines if "security" in line.lower())
        return {
            "observable": True,
            "count": len(lines),
            "security_count": security_count,
            "packages": packages,
            "error": "",
        }

    def _recent_auth_failures(self) -> dict[str, object]:
        patterns = ("Failed password", "authentication failure", "Invalid user", "FAILED LOGIN")

        for candidate in self._auth_log_candidates:
            if not candidate.exists():
                continue
            try:
                with candidate.open("r", encoding="utf-8", errors="ignore") as handle:
                    recent_lines = deque(handle, maxlen=400)
                return {
                    "observable": True,
                    "count": sum(1 for line in recent_lines if any(pattern in line for pattern in patterns)),
                    "error": "",
                }
            except Exception:
                continue

        result = subprocess.run(
            ["journalctl", "-n", "200", "--no-pager", "-u", "ssh"],
            capture_output=True,
            check=False,
            text=True,
        )
        if result.returncode == 0:
            journal = result.stdout.strip()
            return {
                "observable": True,
                "count": sum(1 for line in journal.splitlines() if any(pattern in line for pattern in patterns)),
                "error": "",
            }

        return {
            "observable": False,
            "count": 0,
            "error": (result.stderr or "").strip() or "Auth-Logs nicht lesbar.",
        }

    def _cached(self, key: str, ttl_seconds: float, loader: Callable[[], T]) -> T:
        now = time.time()
        cached = self._cache.get(key)
        if cached and now - cached[0] < ttl_seconds:
            return cached[1]  # type: ignore[return-value]

        value = loader()
        self._cache[key] = (now, value)
        return value

    def _run_command(self, command: list[str]) -> str:
        try:
            return subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return ""

    def _run_shell(self, command: str) -> str:
        try:
            result = subprocess.run(
                ["bash", "-lc", command],
                capture_output=True,
                check=False,
                text=True,
            )
            return result.stdout.strip()
        except Exception:
            return ""

    def _posture(self, score: float) -> str:
        if score >= 0.75:
            return "critical"
        if score >= 0.45:
            return "elevated"
        if score >= 0.2:
            return "guarded"
        return "hardened"

    def _recommended_state(self, score: float, findings: list[SecurityFinding]) -> str:
        if score >= 0.75 or any(finding.severity == "CRITICAL" for finding in findings):
            return "containment_mode"

        critical_unknowns = {"ufw_status_unknown", "update_visibility_unknown"}
        if score >= 0.45 or any(
            finding.severity == "HIGH" or finding.code in critical_unknowns
            for finding in findings
        ):
            return "safe_mode"
        return "observe_only"

    def _sort_key(self, finding: SecurityFinding) -> tuple[int, str]:
        severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        return severity_rank.get(finding.severity, 4), finding.code

    def _format_port(self, port: ListeningPortInfo) -> str:
        return f"{port.address}:{port.port}/{port.protocol} ({port.process})"

    def _is_actionable_public_surface(self, port: ListeningPortInfo) -> bool:
        protocol = port.protocol.lower()

        if protocol.startswith("tcp"):
            return True

        if port.port in self._ignore_udp_ports:
            return False

        if port.port in self._udp_service_ports:
            return True

        return port.port < 1024

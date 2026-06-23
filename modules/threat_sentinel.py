"""
THREAT-SENTINEL - Aktive Erkennung von Cyberangriffen aus Beobachtung + Baseline.

Wandelt Abweichungen vom selbstgelernten Normalprofil (BehavioralBaseline) und
beobachtete Host-Signale in strukturierte Bedrohungssignale um. Rein lesend; die
empfohlenen Gegenmassnahmen sind ausschliesslich bereits erlaubte, reversible
Executor-Aktionen. Nichts wird hier ausgefuehrt - die Signale fliessen als
Security-Findings in den bestehenden Incident-/Self-Healing-Pfad.

Erkennungen:
  - brute_force          Velocity fehlgeschlagener Logins (absolut + Baseline-Z-Score)
  - credential_compromise Erfolgreicher Login nach Fehlversuchsserie derselben Quelle
  - new_listening_port   Oeffentlicher Port ausserhalb des gelernten Profils (Backdoor)
  - connection_surge     Verbindungsausschlag gegenueber Baseline (C2/Exfiltration)
  - persistence_change   Aenderung an Persistenz-/Autostart-Dateien (Backdoor)
  - suspicious_process   Neuer, unbekannter Hochlast-Prozess (z. B. Cryptominer)
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import re
import subprocess
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


CONFIG_PATH = Path(__file__).parent.parent / "config" / "sentinel.json"
STATE_PATH = Path(__file__).parent.parent / "storage" / "persistence_fingerprints.json"
_AUTH_LOG_CANDIDATES = (Path("/var/log/auth.log"), Path("/var/log/secure"))
_IP_RE = re.compile(r"from\s+([0-9a-fA-F:.]+)\s")

_DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "auto_block_sources": False,
    "auth_cache_seconds": 25.0,
    "persistence_cache_seconds": 60.0,
    "thresholds": {
        "auth_failure_hard": 12,
        "auth_failure_zscore": 3.0,
        "compromise_failure_min": 6,
        "connection_surge_zscore": 3.5,
        "connection_floor": 80,
        "block_source_failure_min": 20,
        "new_port_high_risk": [21, 23, 25, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 27017],
    },
    "persistence_watch": ["/etc/crontab", "/etc/cron.d", "/etc/passwd", "/etc/sudoers.d", "/etc/systemd/system"],
}

_SUSPICIOUS_PROCESS_HINTS = ("xmrig", "minerd", "kdevtmpfsi", "kinsing", "cryptonight", "stratum", "nc.traditional", "ncat")

_SEVERITY_SCORE = {"LOW": 0.08, "MEDIUM": 0.2, "HIGH": 0.36, "CRITICAL": 0.5}
_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass
class ThreatSignal:
    signal_id: str
    category: str
    severity: str
    title: str
    evidence: str
    recommendation: str
    confidence: float
    recommended_action: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    self_healing_allowed: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["confidence"] = round(float(self.confidence), 3)
        return payload


class ThreatSentinel:
    def __init__(self, config_path: Path | None = None, state_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self.state_path = state_path or STATE_PATH
        self.config: dict[str, Any] = {}
        self._auth_cache: tuple[float, dict[str, Any]] | None = None
        self._persistence_cache: tuple[float, list[ThreatSignal]] | None = None
        self.reload()

    def reload(self) -> dict[str, Any]:
        loaded: dict[str, Any] = {}
        try:
            loaded = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            loaded = {}
        self.config = self._merge_defaults(loaded)
        return {"enabled": bool(self.config["enabled"]), "config_path": str(self.config_path)}

    # ── main entry ──────────────────────────────────────────────────────────
    def evaluate(
        self,
        snapshot: dict[str, Any],
        security: dict[str, Any],
        baseline_eval: dict[str, Any] | None = None,
        *,
        doctrine_state: str = "observe_only",
    ) -> dict[str, Any]:
        if not bool(self.config.get("enabled", True)):
            return {"status": "disabled", "enabled": False, "threat_score": 0.0, "threat_level": "LOW", "signals": []}

        baseline_eval = baseline_eval or {}
        warmed_up = bool(baseline_eval.get("warmed_up", False))
        controls = security.get("controls", {}) if isinstance(security, dict) else {}
        auth = self._auth_intel()

        signals: list[ThreatSignal] = []
        signals += self._detect_brute_force(controls, baseline_eval, auth)
        signals += self._detect_credential_compromise(auth)
        signals += self._detect_new_ports(baseline_eval, warmed_up)
        signals += self._detect_connection_surge(snapshot, baseline_eval, warmed_up)
        signals += self._detect_persistence_change()
        signals += self._detect_suspicious_process(baseline_eval, warmed_up)

        signals.sort(key=lambda s: (_SEVERITY_RANK.get(s.severity, 0), s.confidence), reverse=True)
        threat_score = min(sum(_SEVERITY_SCORE.get(s.severity, 0.0) * s.confidence for s in signals), 1.0)
        threat_level = self._level(threat_score, signals)

        return {
            "status": "ok",
            "enabled": True,
            "observed_at": datetime.datetime.now().isoformat(),
            "doctrine_state": doctrine_state,
            "threat_score": round(threat_score, 4),
            "threat_level": threat_level,
            "auth_observable": auth["observable"],
            "baseline_maturity": round(float(baseline_eval.get("maturity", 0.0) or 0.0), 4),
            "signal_count": len(signals),
            "signals": [s.to_dict() for s in signals],
        }

    def as_security_findings(self, evaluation: dict[str, Any]) -> list[dict[str, Any]]:
        """Convert threat signals into SecurityFinding-shaped dicts for the incident path."""
        findings: list[dict[str, Any]] = []
        for signal in evaluation.get("signals", []):
            recommended_actions: list[dict[str, Any]] = []
            if signal.get("recommended_action"):
                recommended_actions.append(
                    {
                        "action_id": signal["recommended_action"],
                        "parameters": signal.get("parameters", {}),
                        "self_healing_allowed": bool(signal.get("self_healing_allowed", False)),
                    }
                )
            findings.append(
                {
                    "code": f"sentinel_{signal['category']}",
                    "severity": signal["severity"],
                    "title": f"Sentinel: {signal['title']}",
                    "evidence": signal["evidence"],
                    "recommendation": signal["recommendation"],
                    "rollback": "Sentinel-Befund ist beobachtend; empfohlene Aktion bleibt reversibel und policy-gegated.",
                    "requires_approval": not bool(signal.get("self_healing_allowed", False)),
                    "recommended_actions": recommended_actions,
                }
            )
        return findings

    # ── detections ──────────────────────────────────────────────────────────
    def _detect_brute_force(self, controls: dict[str, Any], baseline_eval: dict[str, Any], auth: dict[str, Any]) -> list[ThreatSignal]:
        thresholds = self.config["thresholds"]
        failures = int(controls.get("failed_auth_events_recent", 0) or 0)
        if not failures and auth["observable"]:
            failures = auth["total_failures"]
        zscore = float(baseline_eval.get("deviations", {}).get("auth_failure_rate", 0.0) or 0.0)
        hard = failures >= int(thresholds["auth_failure_hard"])
        statistical = baseline_eval.get("warmed_up") and zscore >= float(thresholds["auth_failure_zscore"])
        if not (hard or statistical):
            return []

        severity = "HIGH" if failures >= int(thresholds["auth_failure_hard"]) * 2 else "MEDIUM"
        top_source, top_count = auth["top_failure_source"]
        evidence = f"{failures} fehlgeschlagene Auth-Events (Baseline-Z={zscore:.1f})."
        if top_source:
            evidence += f" Dominante Quelle: {top_source} ({top_count} Fehlversuche)."

        signals = [
            ThreatSignal(
                signal_id=self._sid("brute_force", str(failures), top_source),
                category="brute_force",
                severity=severity,
                title="Moegliche SSH-/Login-Brute-Force",
                evidence=evidence,
                recommendation="Fail2ban-SSH-Jail aktivieren und Quell-IP gegen Allowlist pruefen.",
                confidence=min(0.5 + failures / 60.0, 0.97),
                recommended_action="fail2ban.enable_sshd",
                parameters={"jail_name": "sshd"},
                self_healing_allowed=True,
            )
        ]

        if (
            self.config.get("auto_block_sources")
            and top_source
            and self._is_blockable(top_source)
            and top_count >= int(thresholds["block_source_failure_min"])
        ):
            signals.append(
                ThreatSignal(
                    signal_id=self._sid("brute_force_block", top_source),
                    category="brute_force",
                    severity="HIGH",
                    title="Aggressive Brute-Force-Quelle defensiv blockieren",
                    evidence=f"{top_source} verursachte {top_count} Fehlversuche (Schwelle {thresholds['block_source_failure_min']}).",
                    recommendation=f"Quelle {top_source} reversibel ueber die Firewall blockieren (Timed-Rollback aktiv).",
                    confidence=min(0.6 + top_count / 80.0, 0.97),
                    recommended_action="firewall.block_source",
                    parameters={"source": top_source},
                    self_healing_allowed=True,
                )
            )
        return signals

    def _detect_credential_compromise(self, auth: dict[str, Any]) -> list[ThreatSignal]:
        if not auth["observable"]:
            return []
        minimum = int(self.config["thresholds"]["compromise_failure_min"])
        signals: list[ThreatSignal] = []
        for source in auth["accepted_sources"]:
            failures = auth["failures_by_source"].get(source, 0)
            if failures >= minimum:
                signals.append(
                    ThreatSignal(
                        signal_id=self._sid("compromise", source),
                        category="credential_compromise",
                        severity="CRITICAL",
                        title="Erfolgreicher Login nach Fehlversuchsserie",
                        evidence=f"Quelle {source}: {failures} Fehlversuche und danach erfolgreicher Login im selben Logfenster.",
                        recommendation="Sofort pruefen: Sitzung isolieren, Credentials rotieren, Containment erwaegen. Keine Auto-Mutation.",
                        confidence=min(0.6 + failures / 40.0, 0.98),
                        recommended_action="containment.activate",
                        parameters={},
                        self_healing_allowed=False,
                    )
                )
        return signals

    def _detect_new_ports(self, baseline_eval: dict[str, Any], warmed_up: bool) -> list[ThreatSignal]:
        if not warmed_up:
            return []
        high_risk = set(int(p) for p in self.config["thresholds"]["new_port_high_risk"])
        signals: list[ThreatSignal] = []
        for port in baseline_eval.get("new_public_ports", []):
            number = int(port.get("port", 0) or 0)
            severity = "HIGH" if number in high_risk else "MEDIUM"
            signals.append(
                ThreatSignal(
                    signal_id=self._sid("new_port", port.get("key", str(number))),
                    category="new_listening_port",
                    severity=severity,
                    title="Unbekannter oeffentlicher Port geoeffnet",
                    evidence=f"Oeffentlicher Listener {port.get('key')} ({port.get('process', 'unknown')}) ausserhalb des gelernten Profils.",
                    recommendation="Dienst verifizieren; bei fehlendem Business-Need Firewall-Basislinie anwenden. Moegliche Backdoor.",
                    confidence=0.7 if severity == "HIGH" else 0.55,
                    recommended_action="firewall.apply_baseline",
                    parameters={},
                    self_healing_allowed=False,
                )
            )
        return signals

    def _detect_connection_surge(self, snapshot: dict[str, Any], baseline_eval: dict[str, Any], warmed_up: bool) -> list[ThreatSignal]:
        if not warmed_up:
            return []
        thresholds = self.config["thresholds"]
        zscore = float(baseline_eval.get("deviations", {}).get("connections", 0.0) or 0.0)
        connections = int((snapshot.get("network") or {}).get("connections", 0) or 0)
        if zscore < float(thresholds["connection_surge_zscore"]) or connections < int(thresholds["connection_floor"]):
            return []
        return [
            ThreatSignal(
                signal_id=self._sid("conn_surge", str(connections)),
                category="connection_surge",
                severity="MEDIUM",
                title="Auffaelliger Verbindungsausschlag",
                evidence=f"{connections} aktive Verbindungen (Baseline-Z={zscore:.1f}). Moegliche C2-/Exfiltrationsaktivitaet.",
                recommendation="Verbindungsziele korrelieren; bei Bestaetigung Containment vorbereiten.",
                confidence=min(0.5 + zscore / 20.0, 0.9),
                recommended_action="containment.activate",
                parameters={},
                self_healing_allowed=False,
            )
        ]

    def _detect_persistence_change(self) -> list[ThreatSignal]:
        cache_ttl = float(self.config.get("persistence_cache_seconds", 60.0))
        now = time.time()
        if self._persistence_cache and now - self._persistence_cache[0] < cache_ttl:
            return list(self._persistence_cache[1])

        previous = self._load_fingerprints()
        current: dict[str, str] = {}
        signals: list[ThreatSignal] = []
        for raw_path in self.config.get("persistence_watch", []):
            path = Path(raw_path)
            fingerprint = self._fingerprint(path)
            if fingerprint is None:
                continue
            current[str(path)] = fingerprint
            prior = previous.get(str(path))
            if prior is not None and prior != fingerprint:
                signals.append(
                    ThreatSignal(
                        signal_id=self._sid("persistence", str(path), fingerprint[:8]),
                        category="persistence_change",
                        severity="HIGH",
                        title="Aenderung an Persistenz-/Autostart-Pfad",
                        evidence=f"{path} hat sich gegenueber dem letzten Fingerprint geaendert. Moegliche Persistenz/Backdoor.",
                        recommendation="Diff pruefen (cron, systemd-Units, authorized_keys, sudoers). Bei Unklarheit Containment.",
                        confidence=0.75,
                        recommended_action="containment.activate",
                        parameters={},
                        self_healing_allowed=False,
                    )
                )
        if current != previous:
            self._save_fingerprints(current)
        self._persistence_cache = (now, signals)
        return list(signals)

    def _detect_suspicious_process(self, baseline_eval: dict[str, Any], warmed_up: bool) -> list[ThreatSignal]:
        signals: list[ThreatSignal] = []
        for proc in baseline_eval.get("rare_processes", []):
            name = str(proc.get("name", "")).lower()
            hinted = any(hint in name for hint in _SUSPICIOUS_PROCESS_HINTS)
            if not warmed_up and not hinted:
                continue
            severity = "HIGH" if hinted else "MEDIUM"
            signals.append(
                ThreatSignal(
                    signal_id=self._sid("susp_proc", name, str(proc.get("pid", ""))),
                    category="suspicious_process",
                    severity=severity,
                    title="Unbekannter Hochlast-Prozess",
                    evidence=f"Prozess '{proc.get('name')}' (CPU {proc.get('cpu_percent')}%, gelernt {proc.get('learned_count', 0)}x){' - Miner-/Tool-Signatur' if hinted else ''}.",
                    recommendation="Prozessherkunft und Elternprozess pruefen; bei Bestaetigung isolieren. Keine Auto-Terminierung.",
                    confidence=0.7 if hinted else 0.45,
                    recommended_action="",
                    parameters={},
                    self_healing_allowed=False,
                )
            )
        return signals

    # ── auth intelligence ───────────────────────────────────────────────────
    def _auth_intel(self) -> dict[str, Any]:
        now = time.time()
        ttl = float(self.config.get("auth_cache_seconds", 25.0))
        if self._auth_cache and now - self._auth_cache[0] < ttl:
            return self._auth_cache[1]
        intel = self._parse_auth_lines(self._read_auth_lines())
        self._auth_cache = (now, intel)
        return intel

    def _read_auth_lines(self) -> list[str] | None:
        for candidate in _AUTH_LOG_CANDIDATES:
            try:
                if candidate.exists():
                    with candidate.open("r", encoding="utf-8", errors="ignore") as handle:
                        return list(deque(handle, maxlen=600))
            except OSError:
                continue
        try:
            result = subprocess.run(
                ["journalctl", "-n", "400", "--no-pager", "-u", "ssh"],
                capture_output=True,
                check=False,
                text=True,
            )
            if result.returncode == 0 and result.stdout:
                return result.stdout.splitlines()
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def _parse_auth_lines(self, lines: list[str] | None) -> dict[str, Any]:
        if lines is None:
            return {
                "observable": False,
                "total_failures": 0,
                "failures_by_source": {},
                "accepted_sources": [],
                "top_failure_source": ("", 0),
            }
        failure_markers = ("Failed password", "authentication failure", "Invalid user", "Failed publickey")
        accepted_markers = ("Accepted password", "Accepted publickey")
        failures: Counter[str] = Counter()
        total_failures = 0
        accepted_sources: list[str] = []
        for line in lines:
            ip = self._extract_ip(line)
            if any(marker in line for marker in failure_markers):
                total_failures += 1
                if ip:
                    failures[ip] += 1
            elif any(marker in line for marker in accepted_markers):
                if ip and ip not in accepted_sources:
                    accepted_sources.append(ip)
        top = failures.most_common(1)
        return {
            "observable": True,
            "total_failures": total_failures,
            "failures_by_source": dict(failures),
            "accepted_sources": accepted_sources,
            "top_failure_source": (top[0][0], top[0][1]) if top else ("", 0),
        }

    def _extract_ip(self, line: str) -> str:
        match = _IP_RE.search(line)
        if not match:
            return ""
        candidate = match.group(1)
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            return ""

    def _is_blockable(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)

    # ── persistence fingerprints ────────────────────────────────────────────
    def _fingerprint(self, path: Path) -> str | None:
        try:
            if path.is_dir():
                parts = []
                for entry in sorted(path.iterdir(), key=lambda p: p.name):
                    try:
                        stat = entry.stat()
                        parts.append(f"{entry.name}:{stat.st_size}:{int(stat.st_mtime)}")
                    except OSError:
                        parts.append(f"{entry.name}:?")
                return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
            if path.is_file():
                return hashlib.sha256(path.read_bytes()).hexdigest()
        except (OSError, PermissionError):
            return None
        return None

    def _load_fingerprints(self) -> dict[str, str]:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def _save_fingerprints(self, fingerprints: dict[str, str]) -> None:
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(fingerprints, ensure_ascii=True, sort_keys=True), encoding="utf-8")
            tmp.replace(self.state_path)
        except OSError:
            pass

    # ── helpers ─────────────────────────────────────────────────────────────
    def _level(self, score: float, signals: list[ThreatSignal]) -> str:
        if any(s.severity == "CRITICAL" for s in signals) or score >= 0.75:
            return "CRITICAL"
        if any(s.severity == "HIGH" for s in signals) or score >= 0.45:
            return "HIGH"
        if signals or score >= 0.2:
            return "MEDIUM"
        return "LOW"

    def _sid(self, *parts: str) -> str:
        raw = "|".join(str(part) for part in parts)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _merge_defaults(self, loaded: dict[str, Any]) -> dict[str, Any]:
        merged = json.loads(json.dumps(_DEFAULTS))
        for key, value in (loaded or {}).items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key].update(value)
            else:
                merged[key] = value
        return merged

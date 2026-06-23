"""
DOCTRINE-V8 - Structured access to the local Doktrin 8.0 master text.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path


DOCTRINE_PATH = Path(__file__).parent.parent / "Doktrin04.04.2026-Version-8.0.txt"
DOCTRINE_VERSION = "8.0"

PRIORITY_ORDER = [
    "Menschenwuerde, Grundrechte und koerperliche Unversehrtheit",
    "Sicherheit, Missbrauchsvermeidung und Schutz vor realem Schaden",
    "Wahrhaftigkeit, Nicht-Taeuschung und Integritaet von Aussagen, Daten und Beweisen",
    "Systemintegritaet, Vertrauensgrenzen und sichere Zustandskontrolle",
    "Containment, Blast-Radius-Begrenzung und sichere Degradation",
    "Menschliche Steuerung, Freigabehoheit und Uebersteuerbarkeit",
    "Validierung, Verifikation und Reproduzierbarkeit",
    "Wiederherstellbarkeit, Rollback und Recovery-Faehigkeit",
    "Beobachtbarkeit, Auditierbarkeit und Erklaerbarkeit",
    "Datenschutz, Datensouveraenitaet und Zweckbindung",
    "Fairness, Nicht-Diskriminierung und gesellschaftliche Verhaeltnismaessigkeit",
    "Nachhaltigkeit, Ressourcenverantwortung und Kostenkontrolle",
    "Semantische Klarheit, Wissensraum-Kompatibilitaet und Zitierfaehigkeit",
    "Adaptive Optimierung und lernfaehige Verbesserung",
    "Performance, Sichtbarkeit und Wachstum",
    "Geschwindigkeit",
    "Bequemlichkeit",
]

ACTION_CYCLE = [
    "observe",
    "verify_source",
    "classify",
    "contextualize",
    "analyze",
    "assess_risk",
    "assess_impact",
    "check_tool_scope",
    "simulate",
    "explain",
    "approve_if_required",
    "micro_apply_if_safe",
    "validate",
    "red_team_if_relevant",
    "monitor",
    "learn_if_validated",
    "document",
]

LIFECYCLE = [
    "govern",
    "register",
    "classify",
    "assess",
    "design",
    "source_verify",
    "build",
    "simulate",
    "validate",
    "approve",
    "deploy",
    "monitor",
    "re_evaluate",
    "learn",
    "decommission",
    "archive_delete",
]

SYSTEM_STATES = {
    "observe_only": "Nur lesen, messen, vergleichen, simulieren und dokumentieren.",
    "safe_mode": "Nur eng begrenzte, lokal validierbare Aktionen.",
    "controlled_apply": "Freigegebene Mutation mit Guardrails.",
    "canary_mode": "Begrenzte Teilanwendung mit Echtzeitbeobachtung.",
    "containment_mode": "Isolation, Scope-Reduktion, kein Wachstumspfad.",
    "rollback_mode": "Rueckfuehrung auf letzte valide Baseline.",
    "self_healing_active": "Nur vorbereitete Recovery-Pfade.",
    "centaur_mode": "Mensch und System entscheiden sequentiell koordiniert.",
    "agent_supervised_mode": "Agentenwirkung unter Supervisor- und Policy-Kontrolle.",
    "emergency_freeze": "Sofortiger Stopp aller nicht essenziellen Aenderungen.",
}

RISK_CLASSES = {
    "R0": "Observe/Assist - keine externe Wirkung, kein autonomer Write",
    "R1": "Bounded Automation - eng begrenzte lokale Wirkung, klarer Rollback",
    "R2": "Controlled Externality - externe Wirkung mit engem Scope und aktiver Aufsicht",
    "R3": "High Trust Required - personen-, rechts-, sicherheits- oder reputationsrelevant",
    "R4": "Critical / Sovereign - hochkritische Entscheidungen oder systemische Risiken",
}

TOOL_CLASSES = [
    "Read",
    "Analyze",
    "Simulate",
    "Write",
    "Publish",
    "Execute",
    "Transact",
    "Infra-Change",
    "Identity/Secret/Permission",
]

MANDATORY_ARTIFACTS = [
    "AI-Systemregistereintrag",
    "Risikoklassifizierung",
    "Impact Assessment",
    "Daten- und Quellregister",
    "Modell-/Prompt-/Policy-Register",
    "Tool-/Connector-Matrix",
    "Before-State",
    "Eval- und Validation-Protokoll",
    "Red-Team-Protokoll, wo relevant",
    "Rollback-/Recovery-Plan",
    "Deployment-Freigabe",
    "Monitoring-Definition",
    "Incident- und Immunisierungsnachweise",
    "Decommissioning-/Archivierungsplan",
    "Compliance-Mapping",
    "Audit-Export",
]

EVIDENCE_FIELDS = [
    "source_provenance_class",
    "evidence_confidence",
    "freshness_status",
    "human_review_status",
    "synthetic_data_ratio",
    "jurisdiction_rights_status",
    "operational_trust_class",
]

COMPLIANCE_FRAMEWORKS = [
    "NIST AI RMF",
    "NIST SP 800-218A",
    "ISO/IEC 42001",
    "ISO/IEC 42005",
    "OWASP LLM / GenAI Security",
    "SLSA",
    "C2PA",
    "EU AI Act",
    "GPAI Code of Practice",
]


@dataclass(frozen=True)
class DoctrineDocument:
    title: str
    subtitle: str
    version: str
    source_path: str
    sha256: str
    sections: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def load_document() -> DoctrineDocument:
    # Der Doktrin-Volltext ist proprietaer und NICHT Teil der oeffentlichen
    # Distribution (siehe NOTICE). Fehlt die Datei, degradiert die App sauber
    # auf die im Code hinterlegten Doktrin-Konstanten (fail-closed bleibt aktiv).
    try:
        content = DOCTRINE_PATH.read_text(encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        return DoctrineDocument(
            title=f"SYSTEM-DOKTRIN {DOCTRINE_VERSION}",
            subtitle="Doktrin-Volltext proprietaer (nicht enthalten) - Betrieb ueber Code-Konstanten.",
            version=DOCTRINE_VERSION,
            source_path=str(DOCTRINE_PATH),
            sha256="",
            sections=[],
        )
    lines = content.splitlines()
    title = lines[0].strip() if lines else f"SYSTEM-DOKTRIN {DOCTRINE_VERSION}"
    subtitle = lines[1].strip() if len(lines) > 1 else ""
    sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    sections = [match.group(1).strip() for match in re.finditer(r"^([0-9]+\.\s.+)$", content, flags=re.MULTILINE)]
    return DoctrineDocument(
        title=title,
        subtitle=subtitle,
        version=DOCTRINE_VERSION,
        source_path=str(DOCTRINE_PATH),
        sha256=sha256,
        sections=sections,
    )

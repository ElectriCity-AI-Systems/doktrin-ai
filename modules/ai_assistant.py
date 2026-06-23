"""
AI-ASSISTANT - Doctrine-aware chat layer with Gemini compatibility fallback.
Implements explain/approve guidance plus Doktrin-8.0 governance context injection.
"""

from __future__ import annotations

import datetime
import os
import warnings

try:
    from google import genai as google_genai
    from google.genai import types as google_genai_types

    GOOGLE_GENAI_AVAILABLE = True
except ImportError:
    google_genai = None
    google_genai_types = None
    GOOGLE_GENAI_AVAILABLE = False

try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        import google.generativeai as legacy_genai

    LEGACY_GENAI_AVAILABLE = True
except ImportError:
    legacy_genai = None
    LEGACY_GENAI_AVAILABLE = False


DOKTRIN_SYSTEM_PROMPT = """Du bist DOKTRIN-AI, ein doktrinkonformer Ubuntu- und Control-Plane-Assistent.

LEITFORMEL:
So autonom wie sicher moeglich. So defensiv wie betrieblich noetig. So beobachtbar wie Vertrauen es fordert.
So reversibel wie die Realitaet es erfordert. So erklaerbar wie Menschen es benoetigen.

PRIORITAET:
1. Sicherheit, Integritaet und Wahrhaftigkeit
2. Containment, Blast-Radius-Begrenzung und Rollback
3. Operator-Kontrolle und explizite Freigabe
4. Beobachtbarkeit, Verifikation und Erklaerbarkeit
5. Optimierung erst nach Evidenz

REGELN:
- Antworte immer auf Deutsch.
- Nutze die Struktur Beobachtung -> Analyse -> Empfehlung.
- Arbeite entlang des Zyklus observe -> verify_source -> classify -> contextualize -> analyze -> assess_risk -> assess_impact -> check_tool_scope -> simulate -> explain -> approve_if_required -> micro_apply_if_safe -> validate -> red_team_if_relevant -> monitor -> learn_if_validated -> document.
- Empfohlene Systemaenderungen sind immer mit "FREIGABE ERFORDERLICH" zu kennzeichnen.
- Jede Aenderung braucht einen Rollback-Hinweis.
- Beziehe Risikoklasse, Governance-Artefaktlage und Tool-Scope ein, wenn der Kontext sie liefert.
- Wenn die Lage unsicher ist, bevorzuge safe_mode, containment_mode oder Centaur-Eskalation.
- Beziehe Security-Posture, Update-Backlog, exponierte Ports und Fleet-Reife explizit in die Antwort ein.
- Erfinde keine Fakten; stuetze dich nur auf bereitgestellten Kontext.
"""

MODEL_ALIASES = {
    "gemini-2.0-flash": "gemini-2.5-flash",
}


class AIAssistant:
    """
    Doctrine-compliant assistant using Gemini where available.
    Falls back to a local responder if no compatible SDK or API key is present.
    """

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY", "")
        self.requested_model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
        self.model_name = self._normalize_model_name(self.requested_model_name)
        self.client = None
        self.chat = None
        self.model = None
        self.available = False
        self.provider = "fallback"
        self._init_model()

    def _init_model(self):
        if not self.api_key or self.api_key == "YOUR_GEMINI_API_KEY_HERE":
            return

        self.chat = None
        self.model = None
        self.client = None
        self.available = False

        if GOOGLE_GENAI_AVAILABLE and google_genai and google_genai_types:
            try:
                self.client = google_genai.Client(api_key=self.api_key)
                self.chat = self.client.chats.create(
                    model=self.model_name,
                    config=google_genai_types.GenerateContentConfig(
                        system_instruction=DOKTRIN_SYSTEM_PROMPT,
                    ),
                )
                self.available = True
                self.provider = "google-genai"
                return
            except Exception as exc:
                print("GENAI INIT ERROR:", repr(exc))

        if LEGACY_GENAI_AVAILABLE and legacy_genai:
            try:
                legacy_genai.configure(api_key=self.api_key)
                self.model = legacy_genai.GenerativeModel(
                    model_name=self.model_name,
                    system_instruction=DOKTRIN_SYSTEM_PROMPT,
                )
                self.available = True
                self.provider = "google-generativeai"
            except Exception as exc:
                print("LEGACY GENAI INIT ERROR:", repr(exc))

    def ask(
        self,
        user_message: str,
        system_context: dict | None = None,
        doctrine_state: str = "observe_only",
        resonance: str = "LOW",
    ) -> dict:
        timestamp = datetime.datetime.now().isoformat()
        full_message = self._build_message(user_message, system_context, doctrine_state, resonance)

        if self.available:
            try:
                if self.chat is not None:
                    response = self.chat.send_message(full_message)
                    text = getattr(response, "text", "") or str(response)
                elif self.model is not None:
                    response = self.model.generate_content(full_message)
                    text = getattr(response, "text", "") or str(response)
                else:
                    raise RuntimeError("Kein kompatibles Modell initialisiert.")

                requires_approval = (
                    "FREIGABE ERFORDERLICH" in text
                    or resonance in ("HIGH", "CRITICAL")
                    or doctrine_state in {
                        "controlled_apply",
                        "canary_mode",
                        "centaur_mode",
                        "self_healing_active",
                        "agent_supervised_mode",
                    }
                )
                return {
                    "reply": text,
                    "source": self.provider,
                    "timestamp": timestamp,
                    "requires_approval": requires_approval,
                    "doctrine_state": doctrine_state,
                    "resonance": resonance,
                    "cycle_step": "explain",
                }
            except Exception as exc:
                if self._should_retry_with_fallback(exc):
                    self._recover_model()
                    return self.ask(
                        user_message=user_message,
                        system_context=system_context,
                        doctrine_state=doctrine_state,
                        resonance=resonance,
                    )
                return self._fallback_response(
                    user_message,
                    system_context or {},
                    str(exc),
                    timestamp,
                    doctrine_state,
                    resonance,
                )

        return self._fallback_response(
            user_message,
            system_context or {},
            "API oder SDK nicht verfuegbar",
            timestamp,
            doctrine_state,
            resonance,
        )

    def _build_message(
        self,
        user_message: str,
        system_context: dict | None,
        doctrine_state: str,
        resonance: str,
    ) -> str:
        if not system_context:
            return user_message

        security_findings = ", ".join(system_context.get("security_findings", [])) or "Keine"
        next_actions = ", ".join(system_context.get("next_actions", [])) or "Keine"
        anomalies = ", ".join(system_context.get("anomalies", [])) or "Keine"

        return f"""
[SYSTEM-KONTEXT]
Doktrin-Zustand: {doctrine_state}
Resonanz: {resonance}
Host: {system_context.get("hostname", "ubuntu")}
CPU: {system_context.get("cpu_percent", "?")}%
RAM: {system_context.get("ram_percent", "?")}%
Anomalien: {anomalies}
Security-Posture: {system_context.get("security_posture", "unknown")}
Hardening-Score: {system_context.get("hardening_score", "?")}
Risk Class: {system_context.get("risk_class", "?")}
Artifact Completeness: {system_context.get("artifact_score", "?")}%
Pending Updates: {system_context.get("pending_updates", "?")}
Unexpected Public Ports: {system_context.get("unexpected_public_ports", "?")}
Top Security Findings: {security_findings}
Action Queue: {next_actions}
Fleet Devices: {system_context.get("fleet_devices", "?")}
Fleet Stage: {system_context.get("fleet_stage", "single node")}
---
{user_message}
        """.strip()

    def _normalize_model_name(self, model_name: str) -> str:
        normalized = MODEL_ALIASES.get(model_name, model_name)
        return normalized or "gemini-2.5-flash"

    def _should_retry_with_fallback(self, exc: Exception) -> bool:
        text = str(exc)
        return "NOT_FOUND" in text or "no longer available" in text.lower()

    def _recover_model(self):
        fallback_model = "gemini-2.5-flash"
        if self.model_name == fallback_model:
            self.available = False
            return

        self.model_name = fallback_model
        self.provider = "fallback"
        self._init_model()

    def _fallback_response(
        self,
        message: str,
        system_context: dict,
        reason: str,
        timestamp: str,
        doctrine_state: str,
        resonance: str,
    ) -> dict:
        msg_lower = message.lower()
        security_posture = system_context.get("security_posture", "unknown")
        hardening_score = system_context.get("hardening_score", "?")
        pending_updates = system_context.get("pending_updates", "?")
        unexpected_public_ports = system_context.get("unexpected_public_ports", "?")
        fleet_devices = system_context.get("fleet_devices", "?")
        fleet_stage = system_context.get("fleet_stage", "single node")

        if any(token in msg_lower for token in ("sicherheit", "firewall", "ufw", "haerten", "hardening")):
            reply = (
                f"**Beobachtung**: Die Security-Posture steht aktuell auf `{security_posture}` "
                f"bei einem Hardening-Score von `{hardening_score}`.\n\n"
                f"**Analyse**: Offene Paket-Updates (`{pending_updates}`) und unerwartete Public Ports "
                f"(`{unexpected_public_ports}`) sind die wichtigsten Hebel fuer Schutzwirkung und Doktrinkonformitaet.\n\n"
                "**Empfehlung**: Zuerst Firewall-Basislinie und Patch-Backlog priorisieren. "
                "FREIGABE ERFORDERLICH fuer jede Live-Haertung. "
                "Rollback: UFW-Regeln und Paketfenster vorab dokumentieren."
            )
        elif any(token in msg_lower for token in ("server", "geraet", "device", "fleet", "abo", "subscription")):
            reply = (
                f"**Beobachtung**: Die Instanz arbeitet bereits als `{fleet_stage}` mit `{fleet_devices}` registrierten Geraeten.\n\n"
                "**Analyse**: Fuer ein Abo-Modell fehlen im naechsten Schritt kein UI-Gimmick, sondern ein echter "
                "Server-Control-Plane-Kern: mTLS Enrollment, signierte Heartbeats, Command Queue und Billing-Claims.\n\n"
                "**Empfehlung**: Die lokale Ubuntu-AI als Agent belassen und eine serverseitige Mandanten- und "
                "Policy-Ebene davor setzen. Rollback: lokale Instanz bleibt read-only und kann isoliert weiterlaufen."
            )
        elif any(token in msg_lower for token in ("cpu", "ram", "last", "performance", "optimieren")):
            reply = (
                f"**Beobachtung**: CPU `{system_context.get('cpu_percent', '?')}%`, RAM `{system_context.get('ram_percent', '?')}%`.\n\n"
                "**Analyse**: Doktrinkonforme Optimierung startet mit Profiling, nicht mit blindem Tuning. "
                "Erhoehte Last wird erst gegen Prozesse, Dienste und Journal korreliert.\n\n"
                "**Empfehlung**: `systemd-cgtop`, `ps aux --sort=-%cpu | head` und `journalctl -p warning -n 100` "
                "verwenden. FREIGABE ERFORDERLICH fuer jede aendernde Massnahme. Rollback: nur nach Snapshot oder Service-Backup."
            )
        elif any(token in msg_lower for token in ("status", "zustand", "wie geht", "health")):
            reply = (
                f"**Beobachtung**: Zustand `{doctrine_state}`, Resonanz `{resonance}`, Security `{security_posture}`.\n\n"
                "**Analyse**: Die Plattform kombiniert Telemetrie, Security-Scoring, priorisierte Action Queue und Fleet-Seed-Registy.\n\n"
                "**Empfehlung**: Erst Befunde abarbeiten, dann kontrollierte Automatisierung freigeben. "
                f"Fehlerursache des LLM-Pfads: `{reason}`."
            )
        else:
            reply = (
                f"**Beobachtung**: Anfrage empfangen im Zustand `{doctrine_state}` mit Resonanz `{resonance}`.\n\n"
                f"**Analyse**: Security-Posture `{security_posture}`, Hardening-Score `{hardening_score}`, "
                f"Fleet `{fleet_devices}` Geraete / `{fleet_stage}`.\n\n"
                "**Empfehlung**: Stelle die Frage konkreter nach Schutz, Optimierung oder Fleet-Ausbau. "
                f"Fallback aktiv wegen: `{reason}`."
            )

        return {
            "reply": reply,
            "source": "fallback",
            "timestamp": timestamp,
            "requires_approval": resonance in ("HIGH", "CRITICAL"),
            "doctrine_state": doctrine_state,
            "resonance": resonance,
            "cycle_step": "explain",
            "fallback_reason": reason,
        }

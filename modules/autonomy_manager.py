"""
AUTONOMY-MANAGER - Sichere, kontrollierte Steuerung der autonomen Faehigkeiten.

Buendelt die verstreuten Autonomie-Schalter (Sentinel-Detektion, Self-Healing,
autonomes Quell-Blocking) in EINE pruefbare Oberflaeche und schreibt sie atomar in
die bestehenden Konfigurationsdateien zurueck:

  - config/policies.json  -> self_healing_enabled   (Master-Gate fuer Auto-Remediation)
  - config/sentinel.json  -> enabled                (Bedrohungs-Detektion an/aus)
                             auto_block_sources      (autonomes, reversibles IP-Blocking)
                             daemon.self_healing     (Daemon darf self_healing_tick rufen)

Fail-closed by design: unbekannte Schluessel werden ignoriert, Werte werden zu bool
gezwungen, und das Anheben der Autonomie ist eine privilegierte, auditierte Aktion.
Nichts hier mutiert das Betriebssystem - es schaltet nur frei, was der bestehende,
gegatete Executor-/Sentinel-Pfad tun darf.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).parent.parent
_POLICIES_PATH = _ROOT / "config" / "policies.json"
_SENTINEL_PATH = _ROOT / "config" / "sentinel.json"

# Erlaubte Schalter -> (Beschreibung, Default sicher)
SWITCHES = {
    "sentinel_enabled": "Autonome Bedrohungs-Detektion (Sentinel) aktiv.",
    "self_healing_enabled": "Autonome, reversible Gegenmassnahmen bei Vorfaellen (Self-Healing).",
    "auto_block_sources": "Aggressive Brute-Force-Quellen automatisch und reversibel per Firewall blockieren.",
}


class AutonomyManager:
    def __init__(self, policies_path: Path | None = None, sentinel_path: Path | None = None):
        self.policies_path = policies_path or _POLICIES_PATH
        self.sentinel_path = sentinel_path or _SENTINEL_PATH

    # ── Lesen ────────────────────────────────────────────────────────────────
    def status(self) -> dict[str, Any]:
        policies = self._load(self.policies_path)
        sentinel = self._load(self.sentinel_path)
        switches = {
            "sentinel_enabled": bool(sentinel.get("enabled", True)),
            "self_healing_enabled": bool(policies.get("self_healing_enabled", False)),
            "auto_block_sources": bool(sentinel.get("auto_block_sources", False)),
        }
        level, label, description = self._derive_level(switches)
        return {
            "status": "ok",
            "switches": switches,
            "descriptions": dict(SWITCHES),
            "autonomy_level": level,
            "autonomy_label": label,
            "autonomy_description": description,
            "maintenance_windows": policies.get("maintenance_windows", []),
            "observed_at": datetime.datetime.now().isoformat(),
        }

    # ── Schreiben (atomar) ───────────────────────────────────────────────────
    def update(
        self,
        changes: dict[str, Any],
        *,
        policy_engine: Any = None,
        threat_sentinel: Any = None,
    ) -> dict[str, Any]:
        accepted: dict[str, bool] = {}
        for key, value in (changes or {}).items():
            if key in SWITCHES:
                accepted[key] = self._to_bool(value)
        if not accepted:
            return {"success": False, "message": "Keine gueltigen Autonomie-Schalter uebergeben. Fail-closed.", "allowed_keys": list(SWITCHES)}

        before = self.status()["switches"]

        policies = self._load(self.policies_path)
        sentinel = self._load(self.sentinel_path)

        if "self_healing_enabled" in accepted:
            policies["self_healing_enabled"] = accepted["self_healing_enabled"]
            # Daemon-Schalter konsistent halten, damit der Hintergrund-Daemon dieselbe Linie faehrt.
            daemon = sentinel.get("daemon") if isinstance(sentinel.get("daemon"), dict) else {}
            daemon["self_healing"] = accepted["self_healing_enabled"]
            sentinel["daemon"] = daemon
        if "sentinel_enabled" in accepted:
            sentinel["enabled"] = accepted["sentinel_enabled"]
        if "auto_block_sources" in accepted:
            sentinel["auto_block_sources"] = accepted["auto_block_sources"]

        self._atomic_write(self.policies_path, policies)
        self._atomic_write(self.sentinel_path, sentinel)

        # Laufende Singletons neu laden, damit die Aenderung sofort wirkt.
        reloaded = []
        if policy_engine is not None and hasattr(policy_engine, "reload"):
            try:
                policy_engine.reload()
                reloaded.append("policy_engine")
            except Exception:
                pass
        if threat_sentinel is not None and hasattr(threat_sentinel, "reload"):
            try:
                threat_sentinel.reload()
                reloaded.append("threat_sentinel")
            except Exception:
                pass

        after = self.status()
        diff = {key: {"from": before.get(key), "to": after["switches"].get(key)} for key in accepted if before.get(key) != after["switches"].get(key)}
        return {
            "success": True,
            "message": "Autonomie-Konfiguration aktualisiert.",
            "changed": diff,
            "reloaded": reloaded,
            **after,
        }

    # ── intern ───────────────────────────────────────────────────────────────
    def _derive_level(self, switches: dict[str, bool]) -> tuple[str, str, str]:
        if not switches["sentinel_enabled"]:
            return ("blind", "Blind", "Detektion deaktiviert - nicht empfohlen. Das System beobachtet keine Bedrohungen aktiv.")
        if not switches["self_healing_enabled"]:
            return ("detect_only", "Erkennen & Warnen", "Sentinel erkennt und meldet Bedrohungen; jede Gegenmassnahme erfordert Operator-Freigabe. Sicherer Standard.")
        if not switches["auto_block_sources"]:
            return ("guarded_autonomy", "Gefuehrte Autonomie", "Autonome, reversible Self-Healing-Massnahmen mit Timed-Rollback. Quell-Blocking bleibt manuell.")
        return ("active_defense", "Aktive Verteidigung", "Voll autonome, reversible Verteidigung inkl. automatischem Blocken aggressiver Quellen. Maximaler Schutz.")

    def _load(self, path: Path) -> dict[str, Any]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def _atomic_write(self, path: Path, data: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)

    def _to_bool(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return value != 0
        return str(value).strip().lower() in {"1", "true", "yes", "on", "an", "ein"}

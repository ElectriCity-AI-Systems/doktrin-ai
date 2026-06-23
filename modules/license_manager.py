"""DOKTRIN-AI Free/PRO Tier-Verwaltung.

Hält die aktivierte PRO-Lizenz (Ed25519-signiert, offline via ``modules.licensing``
geprüft), entscheidet welche Features PRO sind und liefert einen erklärbaren Status
für UI und API. Fail-closed: ohne gültige Lizenz läuft die Free-Edition.

Speicherung: ``config/license.json`` (atomar, tmp+replace). PRO wird über das
"pay what you want"-Spendenmodell freigeschaltet — Unterstützer spendet via PayPal,
erhält automatisch (``server/license_server.py``) einen Lizenzschlüssel per E-Mail
und trägt ihn in den Einstellungen ein.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from modules import licensing

# "Pay what you want"-Spendenlink (überschreibbar via Env).
PRO_DONATE_URL = os.environ.get(
    "DOKTRIN_PRO_URL",
    "https://www.paypal.com/donate/?hosted_button_id=M5YN7K6JRF72L",
)
PRO_PRICE = os.environ.get("DOKTRIN_PRO_PRICE", "Pay what you want")

# Welche Features die PRO-Edition benötigen. Free = Rest (volle Sichtbarkeit +
# manuelle Kontrolle + Monitoring). PRO = autonome/Enterprise-Schichten.
PRO_FEATURES = {
    "autonomy":        "Autonomie-Cockpit (Auto-Defense, Self-Healing-Steuerung)",
    "one_click_harden":"One-Click-Härtung",
    "executive_report":"Executive- & Compliance-Reports (PDF/OSCAL)",
    "assistant":       "DOKTRIN-AI KI-Assistent",
    "fleet_hq":        "Fleet-HQ / zentrale Fern-Steuerung (B2B)",
}


class LicenseManager:
    def __init__(self, storage_path: Path | str | None = None):
        self.storage_path = Path(
            storage_path
            or Path(__file__).resolve().parent.parent / "config" / "license.json"
        )

    # ---- Persistenz -------------------------------------------------------
    def _load(self) -> dict:
        try:
            return json.loads(self.storage_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save(self, data: dict) -> None:
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.storage_path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=True)
            os.replace(tmp, self.storage_path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    @property
    def license_key(self) -> str:
        return str(self._load().get("license_key", "") or "")

    # ---- Status -----------------------------------------------------------
    def is_pro(self) -> bool:
        return licensing.is_valid(self.license_key)

    def edition(self) -> str:
        return "pro" if self.is_pro() else "free"

    def has_feature(self, feature: str) -> bool:
        """True wenn das Feature freigeschaltet ist (Free-Features immer, PRO nur mit Lizenz)."""
        if feature not in PRO_FEATURES:
            return True
        return self.is_pro()

    def status(self) -> dict:
        lic = licensing.verify(self.license_key)
        pro = lic is not None
        return {
            "edition": "pro" if pro else "free",
            "pro": pro,
            "holder": (lic.name or lic.email) if lic else None,
            "email": lic.email if lic else None,
            "issued": lic.issued if lic else None,
            "donate_url": PRO_DONATE_URL,
            "price": PRO_PRICE,
            "pro_features": PRO_FEATURES,
            "features": {f: self.has_feature(f) for f in PRO_FEATURES},
        }

    # ---- Aktivierung ------------------------------------------------------
    def activate(self, key: str) -> dict:
        key = (key or "").strip()
        lic = licensing.verify(key)
        if lic is None:
            return {"success": False, "error": "invalid_key",
                    "message": "Lizenzschlüssel konnte nicht verifiziert werden."}
        data = self._load()
        data["license_key"] = key
        self._save(data)
        return {"success": True, **self.status()}

    def deactivate(self) -> dict:
        data = self._load()
        data.pop("license_key", None)
        self._save(data)
        return {"success": True, **self.status()}

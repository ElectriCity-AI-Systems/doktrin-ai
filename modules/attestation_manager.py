"""
ATTESTATION-MANAGER - Creates and verifies release attestations.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path


EXPORT_DIR = Path(__file__).parent.parent / "exports" / "attestations"


class AttestationManager:
    def __init__(self, export_dir: Path | None = None, secret_env: str = "DOKTRIN_ATTESTATION_SECRET"):
        self.export_dir = export_dir or EXPORT_DIR
        self.secret_env = secret_env
        self.export_dir.mkdir(parents=True, exist_ok=True)

    def create(self, manifest: dict[str, object], provenance: dict[str, object], *, profile: str) -> dict[str, object]:
        payload = {
            "release_id": str(manifest.get("release_id", "release")),
            "profile": profile,
            "manifest_digest": str(manifest.get("manifest_digest", "")),
            "archive_digest": str(manifest.get("archive_digest", "")),
            "provenance_path": str(provenance.get("path", "")),
            "builder_identity": str(provenance.get("builder_identity", manifest.get("builder_identity", ""))),
            "created_at": str(manifest.get("created_at", provenance.get("created_at", ""))),
            "doctrine_version": str(manifest.get("doctrine_version", "8.0")),
        }
        payload["attestation_digest"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        payload["signature"] = self._sign(payload)
        payload["signature_present"] = bool(payload["signature"])
        path = self.export_dir / f"{payload['release_id']}-attestation.json"
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        payload["path"] = str(path)
        return payload

    def verify(self, attestation: dict[str, object]) -> dict[str, object]:
        payload = {
            "release_id": str(attestation.get("release_id", "")),
            "profile": str(attestation.get("profile", "")),
            "manifest_digest": str(attestation.get("manifest_digest", "")),
            "archive_digest": str(attestation.get("archive_digest", "")),
            "provenance_path": str(attestation.get("provenance_path", "")),
            "builder_identity": str(attestation.get("builder_identity", "")),
            "created_at": str(attestation.get("created_at", "")),
            "doctrine_version": str(attestation.get("doctrine_version", "")),
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        signature = str(attestation.get("signature", ""))
        expected = self._sign({**payload, "attestation_digest": digest})
        verified = bool(signature and expected and hmac.compare_digest(signature, expected))
        return {
            "verified": verified,
            "signature_present": bool(signature),
            "attestation_digest": digest,
            "reason": "Attestation verifiziert." if verified else "Attestation-Signatur fehlt oder ist ungueltig.",
        }

    def latest(self) -> dict[str, object] | None:
        items = sorted(self.export_dir.glob("*-attestation.json"))
        if not items:
            return None
        try:
            payload = json.loads(items[-1].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        payload["path"] = str(items[-1])
        return payload

    def _sign(self, payload: dict[str, object]) -> str:
        secret = os.environ.get(self.secret_env, "").strip()
        if not secret:
            return ""
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

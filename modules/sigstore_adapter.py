"""
SIGSTORE-ADAPTER - Optional local verification normalizer for sigstore/cosign-style bundles.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "sigstore.yaml"


class SigstoreAdapter:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.status()

    def status(self) -> dict[str, object]:
        binaries = self._binaries()
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "configured": bool(self._config),
            "binary_candidates": list(self._config.get("binary_candidates", [])) if isinstance(self._config.get("binary_candidates"), list) else [],
            "available": bool(binaries),
            "detected_binary": binaries[0] if binaries else "",
            "allow_local_bundle_fallback": bool(self._config.get("allow_local_bundle_fallback", True)),
        }

    def verify_blob(
        self,
        path: str | Path,
        *,
        bundle_path: str | Path | None = None,
        expected_identity: str = "",
    ) -> dict[str, object]:
        artifact_path = Path(path)
        if not artifact_path.exists():
            return self._result(False, artifact_path, reason="Artefaktpfad fehlt.", expected_identity=expected_identity)
        bundle = self._load_bundle(bundle_path)
        if bundle is None:
            return self._result(
                False,
                artifact_path,
                reason="Kein lokales Sigstore-Bundle vorhanden.",
                expected_identity=expected_identity,
            )
        digest = self._sha256(artifact_path)
        signer = str(bundle.get("signer") or bundle.get("identity") or "")
        issuer = str(bundle.get("issuer", ""))
        bundle_digest = str(bundle.get("digest") or bundle.get("subject_digest") or "")
        verified = bool(bundle.get("verified", False)) and bool(bundle_digest) and bundle_digest == digest
        reason = "Lokales Bundle validiert." if verified else "Bundle ist ungueltig oder Digest passt nicht."
        if expected_identity and signer and signer != expected_identity:
            verified = False
            reason = "Bundle-Signer entspricht nicht der erwarteten Identitaet."
        status = self.status()
        if not status["enabled"]:
            verified = False
            reason = "Sigstore-Adapter ist deaktiviert."
        return self._result(
            verified,
            artifact_path,
            reason=reason,
            expected_identity=expected_identity,
            signer=signer,
            issuer=issuer,
            digest=digest,
            bundle=bundle,
        )

    def verify_payload(
        self,
        payload: dict[str, object],
        *,
        bundle: dict[str, object] | None = None,
        expected_identity: str = "",
    ) -> dict[str, object]:
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        status = self.status()
        bundle = bundle or {}
        signer = str(bundle.get("signer") or bundle.get("identity") or "")
        bundle_digest = str(bundle.get("digest") or bundle.get("subject_digest") or "")
        verified = bool(status["enabled"]) and bool(bundle.get("verified", False)) and bundle_digest == digest
        reason = "Lokales Payload-Bundle validiert." if verified else "Payload-Bundle fehlt oder ist ungueltig."
        if expected_identity and signer and signer != expected_identity:
            verified = False
            reason = "Payload-Signer ist nicht vertrauenswuerdig."
        return {
            "source": "sigstore",
            "verified": verified,
            "available": bool(status["available"]),
            "enabled": bool(status["enabled"]),
            "signer": signer,
            "issuer": str(bundle.get("issuer", "")),
            "digest": digest,
            "timestamp": str(bundle.get("timestamp", "")),
            "reason": reason,
            "bundle": dict(bundle),
        }

    def _load_bundle(self, bundle_path: str | Path | None) -> dict[str, object] | None:
        if bundle_path is None:
            return None
        path = Path(bundle_path)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def _sha256(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _binaries(self) -> list[str]:
        candidates = self._config.get("binary_candidates", ["cosign"])
        if not isinstance(candidates, list):
            return []
        found = []
        for candidate in candidates:
            located = shutil.which(str(candidate))
            if located:
                found.append(located)
        return found

    def _result(
        self,
        verified: bool,
        artifact_path: Path,
        *,
        reason: str,
        expected_identity: str,
        signer: str = "",
        issuer: str = "",
        digest: str = "",
        bundle: dict[str, object] | None = None,
    ) -> dict[str, object]:
        status = self.status()
        return {
            "source": "sigstore",
            "artifact_path": str(artifact_path),
            "verified": bool(verified),
            "available": bool(status["available"]),
            "enabled": bool(status["enabled"]),
            "signer": signer,
            "issuer": issuer,
            "expected_identity": expected_identity,
            "digest": digest,
            "timestamp": str((bundle or {}).get("timestamp", "")),
            "reason": reason,
            "bundle": dict(bundle or {}),
        }

"""
ARTIFACT-TRUST - Trust policy enforcement for artifacts, packages and exports.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

from modules.policy_federation import PolicyFederation
from modules.signature_registry import SignatureRegistry
from modules.sigstore_adapter import SigstoreAdapter


TRUST_POLICY_PATH = Path(__file__).parent.parent / "config" / "trust_policy.yaml"
TRUSTED_IDENTITIES_PATH = Path(__file__).parent.parent / "config" / "trusted_identities.yaml"


class ArtifactTrust:
    def __init__(
        self,
        config_path: Path | None = None,
        identities_path: Path | None = None,
        registry: SignatureRegistry | None = None,
        sigstore_adapter: SigstoreAdapter | None = None,
        federation: PolicyFederation | None = None,
    ):
        self.config_path = config_path or TRUST_POLICY_PATH
        self.identities_path = identities_path or TRUSTED_IDENTITIES_PATH
        self.registry = registry or SignatureRegistry()
        self.sigstore = sigstore_adapter or SigstoreAdapter()
        self.federation = federation or PolicyFederation()
        self._config: dict[str, object] = {}
        self._identities: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        self._config = self._load_json(self.config_path)
        self._identities = self._load_json(self.identities_path)
        self.sigstore.reload()
        return self.status([])

    def status(self, artifacts: list[dict[str, object]] | None = None) -> dict[str, object]:
        artifact_results = self.evaluate_artifacts(artifacts or []) if artifacts else []
        recent = self.registry.list_artifacts(12)
        failed = [item for item in artifact_results if not item.get("verified", False) and item.get("required", False)]
        package_status = {
            "policy_packages": [item for item in recent if str(item.get("artifact_type", "")).startswith("policy_package")][:5],
            "doctrine_packages": [item for item in recent if str(item.get("artifact_type", "")).startswith("doctrine_package")][:5],
        }
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "policy_path": str(self.config_path),
            "identities_path": str(self.identities_path),
            "required_artifact_types": sorted(self.required_artifact_types()),
            "trusted_identities": self.trusted_identities(),
            "artifacts": artifact_results,
            "recent": recent,
            "registry": self.registry.summary(),
            "sigstore": self.sigstore.status(),
            "package_status": package_status,
            "status": "ok" if not failed else "blocked",
            "blocking_reasons": [str(item.get("reason", "")) for item in failed],
        }

    def evaluate_artifacts(self, artifacts: list[dict[str, object]]) -> list[dict[str, object]]:
        results = []
        for artifact in artifacts:
            if not isinstance(artifact, dict):
                continue
            results.append(
                self.verify_artifact(
                    artifact_id=str(artifact.get("artifact_id", "artifact")),
                    artifact_type=str(artifact.get("artifact_type", "generic")),
                    path=artifact.get("path"),
                    payload=artifact.get("payload"),
                    bundle=artifact.get("bundle"),
                    package=artifact.get("package"),
                    metadata=artifact.get("metadata"),
                    persist=False,
                )
            )
        return results

    def verify_artifact(
        self,
        *,
        artifact_id: str,
        artifact_type: str,
        path: str | Path | None = None,
        payload: dict[str, object] | None = None,
        bundle: dict[str, object] | None = None,
        package: dict[str, object] | None = None,
        metadata: dict[str, object] | None = None,
        persist: bool = True,
    ) -> dict[str, object]:
        required = artifact_type in self.required_artifact_types()
        metadata = dict(metadata or {})
        path_digest = ""
        if path:
            path_obj = Path(path)
            if path_obj.exists():
                path_digest = hashlib.sha256(path_obj.read_bytes()).hexdigest()
        if not path_digest and payload is not None:
            path_digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        signer = str(metadata.get("signer") or (package or {}).get("signer_id") or "")
        issuer = str(metadata.get("issuer", ""))
        reason = "Keine Verifikation ausgefuehrt."
        verified = False
        scheme = "none"
        verification: dict[str, object] = {}

        if package:
            verification = self._verify_package_signature(package, artifact_type)
            verified = bool(verification.get("verified", False))
            reason = str(verification.get("reason", "Paketpruefung ausgefuehrt."))
            signer = str(verification.get("signer") or signer)
            issuer = str(verification.get("issuer") or issuer)
            scheme = str(verification.get("scheme", "federation"))
            path_digest = str(verification.get("digest") or path_digest)
        elif bundle and payload is not None:
            verification = self.sigstore.verify_payload(payload, bundle=bundle, expected_identity=self.expected_identity(artifact_type))
            verified = bool(verification.get("verified", False))
            reason = str(verification.get("reason", "Sigstore-Payload-Verifikation ausgefuehrt."))
            signer = str(verification.get("signer") or signer)
            issuer = str(verification.get("issuer") or issuer)
            scheme = "sigstore"
            path_digest = str(verification.get("digest") or path_digest)
        elif path and bundle:
            bundle_path = bundle.get("path") if isinstance(bundle, dict) else None
            verification = self.sigstore.verify_blob(path, bundle_path=bundle_path, expected_identity=self.expected_identity(artifact_type))
            verified = bool(verification.get("verified", False))
            reason = str(verification.get("reason", "Sigstore-Blob-Verifikation ausgefuehrt."))
            signer = str(verification.get("signer") or signer)
            issuer = str(verification.get("issuer") or issuer)
            scheme = "sigstore"
            path_digest = str(verification.get("digest") or path_digest)
        elif path and Path(path).exists():
            verification = {
                "verified": False,
                "reason": "Artefakt liegt lokal vor, aber ohne Signatur- oder Bundle-Nachweis.",
                "digest": path_digest,
            }
            reason = str(verification["reason"])

        trusted = self._identity_trusted(artifact_type, signer, issuer)
        if required and not verified:
            reason = reason or "Required artifact verification failed."
        if verified and not trusted and signer:
            verified = False
            reason = "Signer ist nicht in der lokalen Trust Policy freigegeben."

        result = {
            "artifact_id": artifact_id,
            "artifact_type": artifact_type,
            "required": required,
            "verified": bool(verified),
            "trusted": bool(trusted) if signer else bool(verified and not self.trusted_identities()),
            "fail_closed": bool(required and not verified),
            "reason": reason or ("Verifiziert." if verified else "Nicht verifiziert."),
            "signer": signer,
            "issuer": issuer,
            "timestamp": dt.datetime.now().isoformat(),
            "digest": path_digest,
            "scheme": scheme,
            "metadata": metadata,
            "verification": verification,
        }
        if persist:
            self.registry.record(result)
        return result

    def enforce_required(self, artifacts: list[dict[str, object]]) -> dict[str, object]:
        results = self.evaluate_artifacts(artifacts)
        failures = [item for item in results if item.get("fail_closed", False)]
        return {
            "ok": not failures,
            "results": results,
            "failures": failures,
            "reason": "Alle erforderlichen Artefakte sind verifiziert." if not failures else "Mindestens ein erforderliches Artefakt ist nicht verifiziert.",
        }

    def required_artifact_types(self) -> set[str]:
        values = self._config.get("required_artifact_types", [])
        if not isinstance(values, list):
            return set()
        return {str(item) for item in values if str(item).strip()}

    def trusted_identities(self) -> list[dict[str, object]]:
        values = self._identities.get("identities", [])
        return [dict(item) for item in values] if isinstance(values, list) else []

    def expected_identity(self, artifact_type: str) -> str:
        policy = self._artifact_policy(artifact_type)
        value = policy.get("expected_signer", "")
        return str(value) if value else ""

    def _artifact_policy(self, artifact_type: str) -> dict[str, object]:
        policies = self._config.get("artifact_policies", {})
        if not isinstance(policies, dict):
            return {}
        value = policies.get(artifact_type, {})
        return value if isinstance(value, dict) else {}

    def _identity_trusted(self, artifact_type: str, signer: str, issuer: str) -> bool:
        if not signer:
            return False
        identities = self.trusted_identities()
        if not identities:
            return True
        for identity in identities:
            identity_id = str(identity.get("id", ""))
            identity_issuer = str(identity.get("issuer", ""))
            artifact_types = identity.get("artifact_types", [])
            allowed_types = {str(item) for item in artifact_types} if isinstance(artifact_types, list) else set()
            if identity_id != signer:
                continue
            if identity_issuer and issuer and identity_issuer != issuer:
                continue
            if allowed_types and artifact_type not in allowed_types:
                continue
            return True
        return False

    def _verify_package_signature(self, package: dict[str, object], artifact_type: str) -> dict[str, object]:
        manifest = {
            "package_name": package.get("package_name", ""),
            "version": package.get("version", ""),
            "created_at": package.get("created_at", ""),
            "payload": package.get("payload", {}),
        }
        digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode("utf-8")).hexdigest()
        digest_ok = str(package.get("digest", "")) in {"", digest}
        federation_result = self.federation.verify_package(package)
        verified = bool(digest_ok and federation_result.get("verified", False))
        signer = str(package.get("signer_id", ""))
        policy = self._artifact_policy(artifact_type)
        if not package.get("signature") and bool(policy.get("verification_required", False)):
            verified = False
        return {
            "verified": verified,
            "reason": "Paket-Signatur validiert." if verified else "Paket-Signatur oder Digest ungueltig.",
            "signer": signer,
            "issuer": str(package.get("issuer", "local-hmac")),
            "scheme": "policy_federation_hmac",
            "digest": digest,
            "verification": federation_result,
        }

    def _load_json(self, path: Path) -> dict[str, object]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

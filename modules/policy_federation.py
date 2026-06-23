"""
POLICY-FEDERATION - Local import/export of doctrine packages with optional signatures.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os


class PolicyFederation:
    def __init__(self, *, secret_env: str = "DOKTRIN_POLICY_FEDERATION_SECRET"):
        self.secret_env = secret_env

    def export_package(self, package_name: str, payload: dict[str, object], version: str, *, created_at: str | None = None) -> dict[str, object]:
        package = {
            "package_name": package_name,
            "version": version,
            "created_at": created_at or dt.datetime.now().isoformat(),
            "payload": payload,
        }
        package["signature"] = self._sign(package)
        package["signature_present"] = bool(package["signature"])
        return package

    def verify_package(self, package: dict[str, object]) -> dict[str, object]:
        signature = str(package.get("signature", ""))
        expected = self._sign(
            {
                "package_name": package.get("package_name", ""),
                "version": package.get("version", ""),
                "created_at": package.get("created_at", ""),
                "payload": package.get("payload", {}),
            }
        )
        return {
            "verified": bool(signature and expected and hmac.compare_digest(signature, expected)),
            "signature_present": bool(signature),
        }

    def import_package(self, package: dict[str, object]) -> dict[str, object]:
        verification = self.verify_package(package)
        return {
            "accepted": verification["verified"] or not verification["signature_present"],
            "verification": verification,
            "package_name": package.get("package_name", ""),
            "version": package.get("version", ""),
        }

    def _sign(self, package: dict[str, object]) -> str:
        secret = os.environ.get(self.secret_env, "").strip()
        if not secret:
            return ""
        body = json.dumps(package, sort_keys=True).encode("utf-8")
        return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

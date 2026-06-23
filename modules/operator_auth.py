"""
OPERATOR-AUTH - Minimal operator authentication for privileged control-plane actions.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class OperatorIdentity:
    operator_id: str
    scope: str
    role: str = "viewer"
    scopes: tuple[str, ...] = ("read",)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class AuthorizationResult:
    allowed: bool
    status_code: int
    message: str
    identity: OperatorIdentity | None = None


class OperatorAuth:
    """
    Verifies privileged operator actions via bearer token or X-Operator-Token header.
    Fail-closed by default when no operator token is configured.
    """

    def __init__(self, token_map: dict[str, object] | None = None):
        self._token_map: dict[str, dict[str, object]] = {}
        for token, identity in (token_map or {}).items():
            if isinstance(identity, dict):
                scopes = identity.get("scopes", ("*",))
                if not isinstance(scopes, (list, tuple)):
                    scopes = ("*",)
                self._token_map[str(token)] = {
                    "operator_id": str(identity.get("operator_id", "operator")),
                    "role": str(identity.get("role", "admin")),
                    "scopes": tuple(str(item) for item in scopes),
                }
            else:
                self._token_map[str(token)] = {
                    "operator_id": str(identity),
                    "role": "admin",
                    "scopes": ("*",),
                }

    @classmethod
    def from_env(cls) -> "OperatorAuth":
        token_map: dict[str, dict[str, object]] = {}

        raw_single_token = os.environ.get("DOKTRIN_OPERATOR_TOKEN", "").strip()
        if raw_single_token:
            token_map[raw_single_token] = {
                "operator_id": os.environ.get("DOKTRIN_OPERATOR_ID", "operator"),
                "role": os.environ.get("DOKTRIN_OPERATOR_ROLE", "admin"),
                "scopes": tuple(
                    item.strip()
                    for item in os.environ.get("DOKTRIN_OPERATOR_SCOPES", "*").split(",")
                    if item.strip()
                ) or ("*",),
            }

        raw_token_map = os.environ.get("DOKTRIN_OPERATOR_TOKENS", "").strip()
        if raw_token_map:
            try:
                payload = json.loads(raw_token_map)
                if isinstance(payload, dict):
                    for operator_id, token in payload.items():
                        if isinstance(token, str) and token.strip():
                            token_map[token.strip()] = {
                                "operator_id": str(operator_id),
                                "role": "admin",
                                "scopes": ("*",),
                            }
                        elif isinstance(token, dict):
                            raw_token = str(token.get("token", "")).strip()
                            if raw_token:
                                scopes = token.get("scopes", ["*"])
                                if not isinstance(scopes, list):
                                    scopes = ["*"]
                                token_map[raw_token] = {
                                    "operator_id": str(token.get("operator_id", operator_id)),
                                    "role": str(token.get("role", "operator")),
                                    "scopes": tuple(str(item) for item in scopes if str(item).strip()) or ("*",),
                                }
            except json.JSONDecodeError:
                pass

        return cls(token_map=token_map)

    def is_configured(self) -> bool:
        return bool(self._token_map)

    def authorize_request(self, flask_request, scope: str) -> AuthorizationResult:
        if not self.is_configured():
            return AuthorizationResult(
                allowed=False,
                status_code=503,
                message="Operator-Freigabe ist nicht konfiguriert. Privilegierte Aktion fail-closed abgelehnt.",
            )

        token = self._extract_token(flask_request)
        if not token:
            return AuthorizationResult(
                allowed=False,
                status_code=401,
                message="Operator-Token fehlt. Nutzung von 'Authorization: Bearer <token>' oder 'X-Operator-Token' erforderlich.",
            )

        for known_token, identity in self._token_map.items():
            if secrets.compare_digest(known_token, token):
                scopes = tuple(str(item) for item in identity.get("scopes", ("*",)))
                role = str(identity.get("role", "viewer"))
                if not self._scope_allowed(scope, scopes, role):
                    return AuthorizationResult(
                        allowed=False,
                        status_code=403,
                        message=f"Operator ist fuer Scope '{scope}' nicht freigeschaltet.",
                    )
                return AuthorizationResult(
                    allowed=True,
                    status_code=200,
                    message="Operator authentifiziert.",
                    identity=OperatorIdentity(
                        operator_id=str(identity.get("operator_id", "operator")),
                        scope=scope,
                        role=role,
                        scopes=scopes,
                    ),
                )

        return AuthorizationResult(
            allowed=False,
            status_code=403,
            message="Operator-Token ist ungueltig.",
        )

    def _extract_token(self, flask_request) -> str:
        bearer = flask_request.headers.get("Authorization", "").strip()
        if bearer.lower().startswith("bearer "):
            return bearer[7:].strip()

        return flask_request.headers.get("X-Operator-Token", "").strip()

    def _scope_allowed(self, requested_scope: str, scopes: tuple[str, ...], role: str) -> bool:
        if "*" in scopes:
            return True
        if requested_scope in scopes:
            return True
        if role in {"admin", "breakglass"}:
            return True
        return False

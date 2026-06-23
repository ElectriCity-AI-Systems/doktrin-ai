"""
RELEASE-MANIFEST - Deterministic release manifest schema.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class ReleaseFileEntry:
    path: str
    digest: str
    size: int
    category: str = "source"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ReleaseManifest:
    release_id: str
    profile: str
    doctrine_version: str
    created_at: str
    source_revision: str
    builder_identity: str
    files: list[ReleaseFileEntry] = field(default_factory=list)
    policy_package_refs: list[dict[str, object]] = field(default_factory=list)
    doctrine_package_refs: list[dict[str, object]] = field(default_factory=list)
    sbom_refs: list[dict[str, object]] = field(default_factory=list)
    aibom_refs: list[dict[str, object]] = field(default_factory=list)
    provenance_refs: list[dict[str, object]] = field(default_factory=list)
    attestation_refs: list[dict[str, object]] = field(default_factory=list)
    build_recipe: dict[str, object] = field(default_factory=dict)
    archive_path: str = ""
    archive_digest: str = ""
    signature: str = ""
    signature_present: bool = False

    def canonical_payload(self) -> dict[str, object]:
        return {
            "release_id": self.release_id,
            "profile": self.profile,
            "doctrine_version": self.doctrine_version,
            "created_at": self.created_at,
            "source_revision": self.source_revision,
            "builder_identity": self.builder_identity,
            "files": [item.to_dict() for item in self.files],
            "policy_package_refs": list(self.policy_package_refs),
            "doctrine_package_refs": list(self.doctrine_package_refs),
            "sbom_refs": list(self.sbom_refs),
            "aibom_refs": list(self.aibom_refs),
            "provenance_refs": list(self.provenance_refs),
            "attestation_refs": list(self.attestation_refs),
            "build_recipe": dict(self.build_recipe),
            "archive_path": self.archive_path,
            "archive_digest": self.archive_digest,
        }

    def manifest_digest(self) -> str:
        return hashlib.sha256(json.dumps(self.canonical_payload(), sort_keys=True).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, object]:
        payload = self.canonical_payload()
        payload["manifest_digest"] = self.manifest_digest()
        payload["signature"] = self.signature
        payload["signature_present"] = self.signature_present
        return payload

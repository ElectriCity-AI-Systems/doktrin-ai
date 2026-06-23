"""
RELEASE-PROVENANCE - Provenance export for release bundles.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from modules.provenance_engine import ProvenanceEngine


EXPORT_DIR = Path(__file__).parent.parent / "exports" / "attestations"


class ReleaseProvenance:
    def __init__(self, export_dir: Path | None = None, provenance_engine: ProvenanceEngine | None = None):
        self.export_dir = export_dir or EXPORT_DIR
        self.provenance_engine = provenance_engine or ProvenanceEngine()
        self.export_dir.mkdir(parents=True, exist_ok=True)

    def create(self, manifest: dict[str, object], *, profile: str, build_environment: dict[str, object]) -> dict[str, object]:
        release_id = str(manifest.get("release_id", "release"))
        artifact_digest = str(manifest.get("archive_digest", ""))
        source_revision = self._source_revision()
        payload = {
            "release_id": release_id,
            "profile": profile,
            "artifact_digest": artifact_digest,
            "manifest_digest": str(manifest.get("manifest_digest", "")),
            "source_revision": source_revision,
            "builder_identity": str(manifest.get("builder_identity", os.environ.get("DOKTRIN_BUILDER_IDENTITY", "local-builder"))),
            "doctrine_version": str(manifest.get("doctrine_version", "8.0")),
            "policy_package_refs": list(manifest.get("policy_package_refs", [])),
            "doctrine_package_refs": list(manifest.get("doctrine_package_refs", [])),
            "build_environment": build_environment,
            "created_at": str(manifest.get("created_at", build_environment.get("normalized_timestamp", ""))),
        }
        path = self.export_dir / f"{release_id}-provenance.json"
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        self.provenance_engine.record_artifact(
            artifact_id=f"release:{release_id}",
            artifact_type="release_bundle",
            artifact_digest=artifact_digest,
            source_revision=source_revision,
            build_input_digest=str(manifest.get("manifest_digest", "")),
            builder_identity=payload["builder_identity"],
            doctrine_version=payload["doctrine_version"],
            policy_version=self._policy_version(manifest),
            signer_identity="",
            metadata={"path": str(path), "profile": profile},
        )
        payload["path"] = str(path)
        return payload

    def latest(self) -> dict[str, object] | None:
        items = sorted(self.export_dir.glob("*-provenance.json"))
        if not items:
            return None
        try:
            payload = json.loads(items[-1].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        payload["path"] = str(items[-1])
        return payload

    def _source_revision(self) -> str:
        env = os.environ.get("DOKTRIN_SOURCE_REVISION", "").strip()
        if env:
            return env
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                check=False,
                capture_output=True,
                text=True,
                cwd=Path(__file__).parent.parent,
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except OSError:
            pass
        return ""

    def _policy_version(self, manifest: dict[str, object]) -> str:
        refs = manifest.get("policy_package_refs", [])
        if isinstance(refs, list) and refs and isinstance(refs[0], dict):
            return str(refs[0].get("version", ""))
        return ""

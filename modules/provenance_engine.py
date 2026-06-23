"""
PROVENANCE-ENGINE - Local SQLite storage for artifact and release provenance.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

from modules.intoto_adapter import IntotoAdapter


STORAGE_DIR = Path(__file__).parent.parent / "storage"
DB_PATH = STORAGE_DIR / "provenance.db"
SCHEMA_PATH = STORAGE_DIR / "provenance_schema.sql"


class ProvenanceEngine:
    def __init__(
        self,
        db_path: Path | None = None,
        schema_path: Path | None = None,
        intoto_adapter: IntotoAdapter | None = None,
    ):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path or DB_PATH
        self.schema_path = schema_path or SCHEMA_PATH
        self.intoto = intoto_adapter or IntotoAdapter()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def record_artifact(
        self,
        *,
        artifact_id: str,
        artifact_type: str,
        artifact_digest: str,
        source_revision: str = "",
        build_input_digest: str = "",
        builder_identity: str = "",
        doctrine_version: str = "8.0",
        policy_version: str = "",
        signer_identity: str = "",
        approval_chain_ref: str = "",
        metadata: dict[str, object] | None = None,
    ) -> dict[str, object]:
        now = dt.datetime.now().isoformat()
        payload = {
            "artifact_id": artifact_id,
            "artifact_type": artifact_type,
            "artifact_digest": artifact_digest,
            "source_revision": source_revision,
            "build_input_digest": build_input_digest,
            "builder_identity": builder_identity,
            "doctrine_version": doctrine_version,
            "policy_version": policy_version,
            "signer_identity": signer_identity,
            "approval_chain_ref": approval_chain_ref,
            "created_at": now,
            "metadata": metadata or {},
        }
        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                INSERT INTO provenance_artifacts (
                    artifact_id, artifact_type, artifact_digest, source_revision, build_input_digest,
                    builder_identity, doctrine_version, policy_version, signer_identity,
                    approval_chain_ref, created_at, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(artifact_id) DO UPDATE SET
                    artifact_type=excluded.artifact_type,
                    artifact_digest=excluded.artifact_digest,
                    source_revision=excluded.source_revision,
                    build_input_digest=excluded.build_input_digest,
                    builder_identity=excluded.builder_identity,
                    doctrine_version=excluded.doctrine_version,
                    policy_version=excluded.policy_version,
                    signer_identity=excluded.signer_identity,
                    approval_chain_ref=excluded.approval_chain_ref,
                    created_at=excluded.created_at,
                    metadata=excluded.metadata
                """,
                (
                    artifact_id,
                    artifact_type,
                    artifact_digest,
                    source_revision,
                    build_input_digest,
                    builder_identity,
                    doctrine_version,
                    policy_version,
                    signer_identity,
                    approval_chain_ref,
                    now,
                    json.dumps(metadata or {}, sort_keys=True),
                ),
            )
        return payload

    def record_step(
        self,
        artifact_id: str,
        step_name: str,
        payload: dict[str, object],
        *,
        step_type: str = "step",
    ) -> dict[str, object]:
        now = dt.datetime.now().isoformat()
        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                INSERT INTO provenance_steps (artifact_id, step_name, step_type, created_at, payload)
                VALUES (?, ?, ?, ?, ?)
                """,
                (artifact_id, step_name, step_type, now, json.dumps(payload, sort_keys=True)),
            )
        return {
            "artifact_id": artifact_id,
            "step_name": step_name,
            "step_type": step_type,
            "created_at": now,
            "payload": payload,
        }

    def record_intoto_steps(self, artifact_id: str, link_paths: list[str | Path]) -> list[dict[str, object]]:
        records = []
        for step in self.intoto.normalize_steps(link_paths):
            records.append(self.record_step(artifact_id, str(step.get("step_name", "in_toto")), step, step_type="in_toto"))
        return records

    def get_artifact(self, artifact_id: str) -> dict[str, object]:
        with sqlite3.connect(self.db_path) as connection:
            artifact = connection.execute(
                """
                SELECT artifact_id, artifact_type, artifact_digest, source_revision, build_input_digest,
                       builder_identity, doctrine_version, policy_version, signer_identity,
                       approval_chain_ref, created_at, metadata
                FROM provenance_artifacts
                WHERE artifact_id = ?
                """,
                (artifact_id,),
            ).fetchone()
            if artifact is None:
                return {"found": False, "artifact_id": artifact_id}
            steps = connection.execute(
                """
                SELECT step_name, step_type, created_at, payload
                FROM provenance_steps
                WHERE artifact_id = ?
                ORDER BY created_at ASC
                """,
                (artifact_id,),
            ).fetchall()
        return {
            "found": True,
            "artifact": self._artifact_row(artifact),
            "steps": [self._step_row(item) for item in steps],
        }

    def recent(self, limit: int = 20) -> list[dict[str, object]]:
        with sqlite3.connect(self.db_path) as connection:
            rows = connection.execute(
                """
                SELECT artifact_id, artifact_type, artifact_digest, source_revision, build_input_digest,
                       builder_identity, doctrine_version, policy_version, signer_identity,
                       approval_chain_ref, created_at, metadata
                FROM provenance_artifacts
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(int(limit), 1),),
            ).fetchall()
        return [self._artifact_row(row) for row in rows]

    def what_produced(self, artifact_id: str) -> dict[str, object]:
        record = self.get_artifact(artifact_id)
        if not record.get("found"):
            return record
        artifact = record["artifact"]
        return {
            "found": True,
            "artifact_id": artifact_id,
            "source_revision": artifact.get("source_revision", ""),
            "build_input_digest": artifact.get("build_input_digest", ""),
            "builder_identity": artifact.get("builder_identity", ""),
            "signer_identity": artifact.get("signer_identity", ""),
            "doctrine_version": artifact.get("doctrine_version", ""),
            "policy_version": artifact.get("policy_version", ""),
            "approval_chain_ref": artifact.get("approval_chain_ref", ""),
            "steps": record.get("steps", []),
        }

    def status(self) -> dict[str, object]:
        recent = self.recent(10)
        return {
            "status": "ok",
            "db_path": str(self.db_path),
            "artifacts": len(recent),
            "recent": recent,
            "intoto": self.intoto.presence(),
        }

    def _init_db(self):
        schema = self.schema_path.read_text(encoding="utf-8") if self.schema_path.exists() else ""
        with sqlite3.connect(self.db_path) as connection:
            if schema.strip():
                connection.executescript(schema)

    def _artifact_row(self, row: tuple[object, ...]) -> dict[str, object]:
        return {
            "artifact_id": row[0],
            "artifact_type": row[1],
            "artifact_digest": row[2],
            "source_revision": row[3],
            "build_input_digest": row[4],
            "builder_identity": row[5],
            "doctrine_version": row[6],
            "policy_version": row[7],
            "signer_identity": row[8],
            "approval_chain_ref": row[9],
            "created_at": row[10],
            "metadata": self._decode(row[11]),
        }

    def _step_row(self, row: tuple[object, ...]) -> dict[str, object]:
        return {
            "step_name": row[0],
            "step_type": row[1],
            "created_at": row[2],
            "payload": self._decode(row[3]),
        }

    def _decode(self, payload: object) -> dict[str, object]:
        try:
            return json.loads(str(payload))
        except (TypeError, json.JSONDecodeError):
            return {"raw": str(payload)}

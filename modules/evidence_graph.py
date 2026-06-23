"""
EVIDENCE-GRAPH - Local SQLite graph for explainable causal chains.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path


STORAGE_DIR = Path(__file__).parent.parent / "storage"
DB_PATH = STORAGE_DIR / "evidence.db"
SCHEMA_PATH = STORAGE_DIR / "evidence_schema.sql"


class EvidenceGraph:
    def __init__(self, db_path: Path | None = None, schema_path: Path | None = None):
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path or DB_PATH
        self.schema_path = schema_path or SCHEMA_PATH
        self._init_db()

    def upsert_entity(
        self,
        entity_id: str,
        entity_type: str,
        title: str,
        payload: dict[str, object] | None = None,
    ) -> dict[str, object]:
        now = dt.datetime.now().isoformat()
        encoded = json.dumps(payload or {}, sort_keys=True)
        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                INSERT INTO entities (entity_id, entity_type, title, created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_id) DO UPDATE SET
                    entity_type=excluded.entity_type,
                    title=excluded.title,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload
                """,
                (entity_id, entity_type, title, now, now, encoded),
            )
        return {"entity_id": entity_id, "entity_type": entity_type, "title": title, "payload": payload or {}}

    def link(
        self,
        src_id: str,
        relation: str,
        dst_id: str,
        payload: dict[str, object] | None = None,
    ) -> dict[str, object]:
        now = dt.datetime.now().isoformat()
        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO relations (src_id, relation, dst_id, created_at, payload)
                VALUES (?, ?, ?, ?, ?)
                """,
                (src_id, relation, dst_id, now, json.dumps(payload or {}, sort_keys=True)),
            )
        return {"src_id": src_id, "relation": relation, "dst_id": dst_id, "payload": payload or {}}

    def get_entity(self, entity_id: str) -> dict[str, object]:
        with sqlite3.connect(self.db_path) as connection:
            entity = connection.execute(
                "SELECT entity_id, entity_type, title, created_at, updated_at, payload FROM entities WHERE entity_id = ?",
                (entity_id,),
            ).fetchone()
            if entity is None:
                return {"found": False, "entity_id": entity_id}
            outgoing = connection.execute(
                "SELECT src_id, relation, dst_id, created_at, payload FROM relations WHERE src_id = ? ORDER BY created_at DESC",
                (entity_id,),
            ).fetchall()
            incoming = connection.execute(
                "SELECT src_id, relation, dst_id, created_at, payload FROM relations WHERE dst_id = ? ORDER BY created_at DESC",
                (entity_id,),
            ).fetchall()
        return {
            "found": True,
            "entity": self._entity_row(entity),
            "outgoing": [self._relation_row(item) for item in outgoing],
            "incoming": [self._relation_row(item) for item in incoming],
        }

    def why_action(self, action_id: str) -> dict[str, object]:
        entity = self.get_entity(action_id)
        if not entity.get("found"):
            return entity
        incoming = entity.get("incoming", [])
        supporting = []
        for relation in incoming:
            source_id = str(relation.get("src_id", ""))
            source = self.get_entity(source_id)
            supporting.append(
                {
                    "relation": relation,
                    "source": source.get("entity", {"entity_id": source_id}),
                    "source_incoming": source.get("incoming", [])[:5],
                }
            )
        return {
            "found": True,
            "action": entity.get("entity"),
            "why": supporting,
            "downstream": entity.get("outgoing", [])[:10],
        }

    def recent_entities(self, entity_type: str | None = None, limit: int = 20) -> list[dict[str, object]]:
        with sqlite3.connect(self.db_path) as connection:
            if entity_type:
                rows = connection.execute(
                    """
                    SELECT entity_id, entity_type, title, created_at, updated_at, payload
                    FROM entities
                    WHERE entity_type = ?
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    (entity_type, max(int(limit), 1)),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT entity_id, entity_type, title, created_at, updated_at, payload
                    FROM entities
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    (max(int(limit), 1),),
                ).fetchall()
        return [self._entity_row(row) for row in rows]

    def _init_db(self):
        schema = ""
        if self.schema_path.exists():
            schema = self.schema_path.read_text(encoding="utf-8")
        with sqlite3.connect(self.db_path) as connection:
            if schema.strip():
                connection.executescript(schema)

    def _entity_row(self, row: tuple[object, ...]) -> dict[str, object]:
        return {
            "entity_id": row[0],
            "entity_type": row[1],
            "title": row[2],
            "created_at": row[3],
            "updated_at": row[4],
            "payload": self._decode(str(row[5])),
        }

    def _relation_row(self, row: tuple[object, ...]) -> dict[str, object]:
        return {
            "src_id": row[0],
            "relation": row[1],
            "dst_id": row[2],
            "created_at": row[3],
            "payload": self._decode(str(row[4])),
        }

    def _decode(self, value: str) -> dict[str, object]:
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {"raw": value}

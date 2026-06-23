CREATE TABLE IF NOT EXISTS provenance_artifacts (
    artifact_id TEXT PRIMARY KEY,
    artifact_type TEXT NOT NULL,
    artifact_digest TEXT NOT NULL,
    source_revision TEXT NOT NULL DEFAULT '',
    build_input_digest TEXT NOT NULL DEFAULT '',
    builder_identity TEXT NOT NULL DEFAULT '',
    doctrine_version TEXT NOT NULL DEFAULT '',
    policy_version TEXT NOT NULL DEFAULT '',
    signer_identity TEXT NOT NULL DEFAULT '',
    approval_chain_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS provenance_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL,
    step_name TEXT NOT NULL,
    step_type TEXT NOT NULL DEFAULT 'step',
    created_at TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_provenance_steps_artifact ON provenance_steps(artifact_id, created_at);

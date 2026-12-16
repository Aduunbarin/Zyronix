CREATE TABLE agent_heads (
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    id TEXT NOT NULL,
    current_version INTEGER NOT NULL CHECK (current_version > 0),
    PRIMARY KEY (organization_id, id),
    FOREIGN KEY (organization_id, id, current_version)
        REFERENCES agent_versions (organization_id, agent_id, version) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE agent_versions (
    organization_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    owner_account TEXT NOT NULL,
    declared_runtime_account TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    changed_by TEXT NOT NULL,
    change TEXT NOT NULL CHECK (change IN ('created', 'metadata_updated', 'key_rotated', 'owner_transferred', 'revoked')),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (organization_id, agent_id, version),
    FOREIGN KEY (organization_id, agent_id) REFERENCES agent_heads (organization_id, id)
);

CREATE TABLE deployment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    origin TEXT NOT NULL,
    network_id TEXT NOT NULL
);
CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    account TEXT NOT NULL,
    browser_digest BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);
CREATE INDEX challenge_browser ON challenges (browser_digest);
CREATE INDEX challenges_expiration ON challenges (expires_at);

CREATE TABLE sessions (
    token_digest BLOB PRIMARY KEY,
    account TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    absolute_expiration INTEGER NOT NULL,
    CHECK (expires_at <= absolute_expiration)
);
CREATE INDEX sessions_expiration ON sessions (expires_at);

CREATE TABLE organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE memberships (
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    account TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    revoked_at INTEGER,
    CHECK (role <> 'owner' OR revoked_at IS NULL),
    PRIMARY KEY (organization_id, account)
);
CREATE UNIQUE INDEX sole_owner ON memberships (organization_id) WHERE role = 'owner';
CREATE INDEX account_memberships ON memberships (account, organization_id) WHERE revoked_at IS NULL;

CREATE TABLE projects (
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (organization_id, id)
);
CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY,
    organization_id TEXT REFERENCES organizations(id),
    cursor INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    role TEXT,
    recorded_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX audit_org_order ON audit_events (organization_id, cursor);

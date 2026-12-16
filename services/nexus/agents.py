"""Tenant-owned agent metadata, including immutable version history."""

import uuid

from .auth import ApiError, account_key
from .store import audit
from .tenants import ID_PATTERN, name_field, page, require_role

VERSION_MAX = 2**63 - 1
COLUMNS = (
    "organization_id", "agent_id", "version", "owner_account", "declared_runtime_account",
    "name", "description", "state", "changed_by", "change", "recorded_at",
)


def description_field(value):
    if (
        not isinstance(value, str) or len(value) > 240 or value != value.strip()
        or (value and not value.isprintable())
    ):
        raise ApiError(400, "invalid_description", "Use a trimmed printable description of up to 240 characters")
    return value


def expected_version(value):
    if type(value) is not int or not 1 <= value <= VERSION_MAX:
        raise ApiError(400, "invalid_version", "A positive integer expected_version is required")
    return value


def current(db, org, agent_id):
    row = db.execute(
        "SELECT v.* FROM agent_heads h JOIN agent_versions v"
        " ON (v.organization_id, v.agent_id, v.version) = (h.organization_id, h.id, h.current_version)"
        " WHERE h.organization_id=? AND h.id=?",
        (org, agent_id),
    ).fetchone()
    if row is None:
        raise ApiError(404, "agent_not_found", "Agent metadata is unavailable")
    return dict(row)


def agent(db, org, actor, agent_id):
    require_role(db, org, actor)
    return current(db, org, agent_id)


def agents(db, org, actor, after):
    require_role(db, org, actor)
    return page(
        db, "SELECT v.* FROM agent_heads h JOIN agent_versions v"
        " ON (v.organization_id, v.agent_id, v.version) = (h.organization_id, h.id, h.current_version)"
        " WHERE h.organization_id=? AND h.id>? ORDER BY h.id LIMIT ?",
        (org,), after, "agent_id", ID_PATTERN,
    )


def versions(db, org, actor, agent_id, after):
    agent(db, org, actor, agent_id)
    return page(
        db, "SELECT * FROM agent_versions WHERE organization_id=? AND agent_id=? AND version>? ORDER BY version LIMIT ?",
        (org, agent_id), after, "version", r"[0-9]{1,19}", numeric=True,
    )


def store_version(db, record):
    db.execute(
        "INSERT INTO agent_versions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        tuple(record[column] for column in COLUMNS),
    )
    audit(db, record["recorded_at"], record["changed_by"], f"agent.{record['change']}",
          org=record["organization_id"], target=record["agent_id"])


def create(db, now, org, actor, name, description, declared_runtime_account):
    require_role(db, org, actor, ("owner", "editor"))
    record = {
        "organization_id": org, "agent_id": uuid.uuid4().hex, "version": 1,
        "owner_account": actor, "declared_runtime_account": account_key(declared_runtime_account),
        "name": name_field(name), "description": description_field(description),
        "state": "active", "changed_by": actor, "change": "created", "recorded_at": now,
    }
    db.execute("INSERT INTO agent_heads VALUES (?, ?, 1)", (org, record["agent_id"]))
    store_version(db, record)
    return record


def require_author(db, org, actor, agent_id, version):
    role = require_role(db, org, actor, ("owner", "editor"))
    record = current(db, org, agent_id)
    if role != "owner" and record["owner_account"] != actor:
        raise ApiError(403, "agent_owner_required", "Only this agent's owner or the organization owner can change it")
    if record["state"] == "revoked":
        raise ApiError(409, "agent_revoked", "Revoked agent metadata is immutable")
    if expected_version(version) != record["version"]:
        raise ApiError(409, "agent_version_conflict", "Agent metadata changed. Read the current version before retrying")
    if version == VERSION_MAX:
        raise ApiError(409, "agent_version_exhausted", "Agent metadata has reached its version limit")
    return record


def write_change(db, now, actor, record, change, updates):
    version = record["version"]
    next_record = {
        **record, **updates, "version": version + 1, "change": change,
        "changed_by": actor, "recorded_at": now,
    }
    updated = db.execute(
        "UPDATE agent_heads SET current_version=? WHERE organization_id=? AND id=? AND current_version=?",
        (next_record["version"], record["organization_id"], record["agent_id"], version),
    )
    if updated.rowcount != 1:
        raise ApiError(409, "agent_version_conflict", "Agent metadata changed. Read the current version before retrying")
    store_version(db, next_record)
    return next_record


def update(db, now, org, actor, agent_id, version, name, description):
    record = require_author(db, org, actor, agent_id, version)
    updates = {"name": name_field(name), "description": description_field(description)}
    return write_change(db, now, actor, record, "metadata_updated", updates)


def rotate(db, now, org, actor, agent_id, version, runtime_account):
    record = require_author(db, org, actor, agent_id, version)
    runtime_account = account_key(runtime_account)
    if runtime_account == record["declared_runtime_account"]:
        raise ApiError(409, "agent_key_unchanged", "Supply a different declared runtime public key")
    return write_change(db, now, actor, record, "key_rotated", {"declared_runtime_account": runtime_account})


def transfer(db, now, org, actor, agent_id, version, new_owner):
    record = require_author(db, org, actor, agent_id, version)
    new_owner = account_key(new_owner)
    if new_owner == record["owner_account"]:
        raise ApiError(409, "agent_owner_unchanged", "Supply a different agent owner")
    require_role(db, org, new_owner, ("owner", "editor"))
    return write_change(db, now, actor, record, "owner_transferred", {"owner_account": new_owner})


def revoke(db, now, org, actor, agent_id, version):
    record = require_author(db, org, actor, agent_id, version)
    return write_change(db, now, actor, record, "revoked", {"state": "revoked"})

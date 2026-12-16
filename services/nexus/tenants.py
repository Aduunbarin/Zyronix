"""Application resource queries scoped by current organization membership."""

import re
import uuid

from .auth import ApiError
from .store import audit

ID_PATTERN = "[0-9a-f]{32}"
PAGE_SIZE = 50


def name_field(value):
    if (
        not isinstance(value, str) or not 1 <= len(value) <= 100
        or value != value.strip() or not value.isprintable()
    ):
        raise ApiError(400, "invalid_name", "A trimmed printable name of 1–100 characters is required")
    return value


def require_role(db, org, actor, roles=()):
    row = db.execute(
        "SELECT role FROM memberships WHERE organization_id=? AND account=? AND revoked_at IS NULL",
        (org, actor),
    ).fetchone()
    if row is None:
        raise ApiError(404, "organization_not_found", "Organization is unavailable")
    if roles and row["role"] not in roles:
        raise ApiError(403, "insufficient_role", "Organization role does not permit this operation")
    return row["role"]


def page(db, sql, filters, after, cursor_key, pattern, *, numeric=False):
    if after and not re.fullmatch(pattern, after):
        raise ApiError(400, "invalid_cursor", "Cursor does not match this collection")
    # All callers use fixed SQL. Only values, including cursor and page size, vary.
    use_after = int(after or "0") if numeric else after
    if numeric and use_after > 2**63 - 1:
        raise ApiError(400, "invalid_cursor", "Cursor exceeds the collection range")
    rows = db.execute(sql, (*filters, use_after, PAGE_SIZE + 1)).fetchall()
    cursor = str(rows[PAGE_SIZE - 1][cursor_key]) if len(rows) > PAGE_SIZE else None
    return {"items": [dict(row) for row in rows[:PAGE_SIZE]], "next_cursor": cursor}


def organizations(db, actor, after):
    return page(
        db, "SELECT o.*, m.role FROM memberships m JOIN organizations o ON o.id=m.organization_id"
        " WHERE m.account=? AND m.revoked_at IS NULL AND m.organization_id>?"
        " ORDER BY m.organization_id LIMIT ?",
        (actor,), after, "id", ID_PATTERN,
    )


def create_organization(db, now, actor, name):
    org = uuid.uuid4().hex
    db.execute("INSERT INTO organizations VALUES (?, ?, ?)", (org, name, now))
    db.execute(
        "INSERT INTO memberships (organization_id, account, role) VALUES (?, ?, 'owner')",
        (org, actor),
    )
    audit(db, now, actor, "organization.created", org=org, target=org)
    return {"id": org, "name": name, "created_at": now, "role": "owner"}


def organization(db, org, actor):
    role = require_role(db, org, actor)
    row = db.execute("SELECT * FROM organizations WHERE id=?", (org,)).fetchone()
    return {**dict(row), "role": role}


def members(db, org, actor, after):
    require_role(db, org, actor, ("owner",))
    return page(
        db, "SELECT account, role, revoked_at FROM memberships WHERE organization_id=?"
        " AND account>? ORDER BY account LIMIT ?",
        (org,), after, "account", r"G[A-Z2-7]{55}",
    )


def set_member(db, now, org, actor, account, role):
    require_role(db, org, actor, ("owner",))
    if account == actor:
        raise ApiError(409, "owner_immutable", "The organization owner cannot change their own membership")
    if role not in ("editor", "viewer"):
        raise ApiError(400, "invalid_role", "Role must be editor or viewer")
    db.execute(
        "INSERT INTO memberships VALUES (?, ?, ?, NULL)"
        " ON CONFLICT (organization_id, account) DO UPDATE SET role=excluded.role, revoked_at=NULL",
        (org, account, role),
    )
    audit(db, now, actor, "membership.set", org=org, target=account, role=role)
    return {"account": account, "role": role, "revoked_at": None}


def revoke_member(db, now, org, actor, account):
    require_role(db, org, actor, ("owner",))
    if account == actor:
        raise ApiError(409, "owner_immutable", "The organization owner cannot revoke their own membership")
    updated = db.execute(
        "UPDATE memberships SET revoked_at=? WHERE organization_id=? AND account=? AND revoked_at IS NULL",
        (now, org, account),
    )
    if updated.rowcount == 0:
        raise ApiError(404, "membership_not_found", "Active membership is unavailable")
    audit(db, now, actor, "membership.revoked", org=org, target=account)
    return {"account": account, "revoked_at": now}


def projects(db, org, actor, after):
    require_role(db, org, actor)
    return page(
        db, "SELECT * FROM projects WHERE organization_id=? AND id>? ORDER BY id LIMIT ?",
        (org,), after, "id", ID_PATTERN,
    )


def create_project(db, now, org, actor, name):
    require_role(db, org, actor, ("owner", "editor"))
    project = uuid.uuid4().hex
    db.execute("INSERT INTO projects VALUES (?, ?, ?, ?)", (org, project, name, now))
    audit(db, now, actor, "project.created", org=org, target=project)
    return {"organization_id": org, "id": project, "name": name, "created_at": now}


def project(db, org, actor, project_id):
    require_role(db, org, actor)
    row = db.execute("SELECT * FROM projects WHERE organization_id=? AND id=?", (org, project_id)).fetchone()
    if row is None:
        raise ApiError(404, "project_not_found", "Project is unavailable")
    return dict(row)


def events(db, org, actor, after):
    require_role(db, org, actor, ("owner",))
    return page(
        db, "SELECT cursor, actor, action, target, role, recorded_at FROM audit_events"
        " WHERE organization_id=? AND cursor>? ORDER BY cursor LIMIT ?",
        (org,), after, "cursor", r"[0-9]{1,19}", numeric=True,
    )

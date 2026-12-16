"""SQLite schema and transaction boundary for application authorization."""

import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_VERSION = 2


class Store:
    def __init__(self, path: Path, origin: str, network_id: str):
        self.path = path.absolute()
        self.uri = self.path.as_uri()
        self.deployment = (origin, network_id)

    def connect(self):
        db = sqlite3.connect(
            f"{self.uri}?mode=rw", uri=True, timeout=2,
            isolation_level=None,
        )
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def migrate(self):
        # Reserve a private file before SQLite opens it. Existing database
        # permissions are the operator's responsibility.
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if not 0 <= version <= SCHEMA_VERSION:
                raise sqlite3.DatabaseError("Nexus schema version mismatch")
            if version:
                self.validate_deployment(db)
            for next_version in range(version + 1, SCHEMA_VERSION + 1):
                migration = Path(__file__).with_name("migrations") / f"{next_version:03}.sql"
                for statement in migration.read_text(encoding="utf-8").split(";"):
                    if statement.strip():
                        db.execute(statement)
                if next_version == 1:
                    db.execute(
                        "INSERT INTO deployment VALUES (1, ?, ?)", self.deployment
                    )
                db.execute(f"PRAGMA user_version = {next_version}")
            self.validate(db)
            db.commit()
            db.execute("PRAGMA journal_mode=WAL")

    def validate(self, db):
        if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise sqlite3.DatabaseError("Nexus schema version mismatch")
        self.validate_deployment(db)

    def validate_deployment(self, db):
        row = db.execute("SELECT origin, network_id FROM deployment WHERE singleton=1").fetchone()
        if row is None or tuple(row) != self.deployment:
            raise sqlite3.DatabaseError("Nexus deployment configuration mismatch")

    @contextmanager
    def transaction(self, *, write=False):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            self.validate(db)
            yield db


def audit(db, now, actor, action, *, org=None, target=None, role=None):
    db.execute(
        "INSERT INTO audit_events (organization_id, cursor, actor, action, target, role, recorded_at)"
        " VALUES (?, (SELECT coalesce(max(cursor), 0) + 1 FROM audit_events WHERE organization_id = ?),"
        " ?, ?, ?, ?, ?)",
        (org, org, actor, action, target, role, now),
    )

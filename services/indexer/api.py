"""Local read-only HTTP API for indexed Zyronix history, not an authorization oracle."""
import argparse
import json
import mimetypes
import shutil
import re
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from indexer import EVENT_PROFILES, history_filter

EVENT_ID = r"[0-9]{19}-[0-9]{10}"
STRKEY = r"[GC][A-Z2-7]{55}"
EVENT_PARAMS = {"certificate", "key", "subject", "after", "limit", "kind", "passport"}

OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "Zyronix read-only event index", "version": "2",
             "description": "Indexed contract history. Never authorization evidence; query Soroban for policy validity."},
    "paths": {
        "/v1/health": {"get": {"summary": "Index readability and continuity", "responses": {
            "200": {"description": "Readable index without a continuity gap"},
            "503": {"description": "Unreadable index, or a recorded continuity gap"}}}},
        "/v1/status": {"get": {"summary": "Pinned contract, network, event profile and indexed range",
                               "responses": {"200": {"description": "Index status (authoritative is always false)"}}}},
        "/v1/events": {"get": {
            "summary": "Indexed events in event-ID order with cursor pagination",
            "parameters": [
                {"name": "key", "in": "query", "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                 "description": "32-byte identifier the event is about: certificate, profile, policy, challenge round or gate action"},
                {"name": "certificate", "in": "query", "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                 "description": "v1 name for key; do not combine with key"},
                {"name": "subject", "in": "query", "schema": {"type": "string", "pattern": "^[GC][A-Z2-7]{55}$"}},
                {"name": "passport", "in": "query", "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                 "description": "Passport ID carried by a delegation grant_issued event"},
                {"name": "kind", "in": "query", "schema": {"type": "string"},
                 "description": "An event kind of the database's event profile (see status.events)"},
                {"name": "after", "in": "query", "schema": {"type": "string", "pattern": "^[0-9]{19}-[0-9]{10}$"}},
                {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100}},
            ],
            "responses": {"200": {"description": "A page of events; next_cursor null means no next page in this snapshot"},
                          "400": {"description": "Invalid or unknown query parameter"}}}},
        "/v1/delegations": {"get": {"summary": "Historical grant lifecycle, never live authorization",
                                      "responses": {"200": {"description": "Grant events with decoded fields and cursor"}}}},
        "/v1/delegations/{grant}": {"get": {"summary": "Historical state reconstructed from indexed grant events",
                                             "responses": {"200": {"description": "Observed grant timeline and state"},
                                                           "404": {"description": "No indexed grant issuance"}}}},
        "/v1/reviews": {"get": {"summary": "Historical review submissions, never live authorization",
                                  "responses": {"200": {"description": "Submitted reviews with decoded action and cursor"}}}},
        "/v1/openapi.json": {"get": {"summary": "This document", "responses": {"200": {"description": "OpenAPI 3.1"}}}},
    },
}


def connect_readonly(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    db.execute("PRAGMA query_only=ON")
    return db


def snapshot(db):
    meta = dict(db.execute("SELECT key,value FROM meta"))
    if meta.get("schema") not in ("1", "2", "3"):
        raise RuntimeError("Unsupported index schema")
    # Schema 1 predates event profiles (v1 only); the indexer migrates it on its next run.
    events = meta.get("events", "v1")
    if events not in EVENT_PROFILES:
        raise RuntimeError("Unsupported event profile")
    return {
        "contract": meta["contract"], "network": meta["network"], "events": events, "schema": int(meta["schema"]),
        "first_ledger": int(meta["first"]) if "first" in meta else None,
        "indexed_through": int(meta["last"]) if "last" in meta else None,
        "observed_latest": int(meta["observed_latest"]) if "observed_latest" in meta else None,
        "lag_ledgers": max(0, int(meta["observed_latest"]) - int(meta["last"]))
                       if "observed_latest" in meta and "last" in meta else None,
        "gap": meta.get("gap"),
        "event_count": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "authoritative": False,
    }


def dispatch(db, target):
    parsed = urlsplit(target)
    grant_path = re.fullmatch(r"/v1/delegations/([0-9a-f]{64})", parsed.path)
    if grant_path:
        if parsed.query:
            raise ValueError("grant lookup accepts no query parameters")
        status = snapshot(db)
        if status["events"] != "delegation-v1" or status["schema"] < 3:
            raise ValueError("grant lookup requires a delegation-v1 index")
        grant = grant_path[1]
        rows = db.execute(
            "SELECT id,ledger,kind,subject,passport,controller,action,tx_hash FROM events"
            " WHERE certificate=? ORDER BY id", (grant,)).fetchall()
        issued = next((row for row in rows if row[2] == "grant_issued"), None)
        if issued is None:
            return 404, {"error": "grant_not_indexed", "status": status}
        kinds = {row[2] for row in rows}
        return 200, {"status": status, "grant": grant, "subject": issued[3],
                     "passport": issued[4], "controller": issued[5],
                     "observed_state": ("consumed" if "review_submitted" in kinds else
                                        "revoked" if "grant_revoked" in kinds else "issued"),
                     "timeline": [{"id": eid, "ledger": ledger, "kind": kind, "subject": subject,
                                   "action": action, "tx_hash": tx}
                                  for eid, ledger, kind, subject, _, _, action, tx in rows],
                     "authoritative": False}
    if parsed.path not in ("/v1/status", "/v1/events", "/v1/delegations", "/v1/reviews", "/v1/health", "/v1/openapi.json"):
        return 404, {"error": "not_found"}
    query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=len(EVENT_PARAMS))
    if parsed.path not in ("/v1/events", "/v1/delegations", "/v1/reviews"):
        if query:
            raise ValueError(f"{parsed.path} accepts no query parameters")
        if parsed.path == "/v1/openapi.json":
            return 200, OPENAPI
        status = snapshot(db)
        if parsed.path == "/v1/health":
            healthy = status["gap"] is None
            return (200 if healthy else 503), {"healthy": healthy, "gap": status["gap"],
                                               "indexed_through": status["indexed_through"], "authoritative": False}
        return 200, status
    if set(query) - EVENT_PARAMS or any(len(v) != 1 for v in query.values()):
        raise ValueError("unknown or repeated query parameter")
    def param(name, default=None):
        return query.get(name, [default])[0]
    if "certificate" in query and "key" in query:
        raise ValueError("use key or certificate, not both")
    key, subject, passport = param("key", param("certificate")), param("subject"), param("passport")
    after, kind = param("after"), param("kind")
    if key is not None and not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("key must be 64 lowercase hex characters")
    if subject is not None and not re.fullmatch(STRKEY, subject):
        raise ValueError("subject must be a G or C StrKey")
    if passport is not None and not re.fullmatch(r"[0-9a-f]{64}", passport):
        raise ValueError("passport must be 64 lowercase hex characters")
    if after is not None and not re.fullmatch(EVENT_ID, after):
        raise ValueError("invalid event cursor")
    limit_text = param("limit", "100")
    if not re.fullmatch(r"[0-9]{1,3}", limit_text) or not 1 <= int(limit_text) <= 500:
        raise ValueError("limit must be 1..500")
    limit = int(limit_text)
    # Read status and rows from the same snapshot. Limit+1 distinguishes a full final page.
    status = snapshot(db)
    kinds = EVENT_PROFILES[status["events"]]
    if parsed.path in ("/v1/delegations", "/v1/reviews") and status["events"] != "delegation-v1":
        raise ValueError("delegation routes require a delegation-v1 database")
    if passport is not None and status["events"] != "delegation-v1":
        raise ValueError("passport filter requires delegation-v1")
    if kind is not None and kind not in kinds:
        raise ValueError(f"kind must be one of {', '.join(kinds)}")
    has_subject = status["schema"] >= 2
    subject_column = "subject" if has_subject else "NULL"
    where, values = history_filter(key, after, kind, subject, has_subject=has_subject)
    if passport is not None:
        where += (" AND " if where else " WHERE ") + "passport=?"
        values += (passport,)
    if parsed.path == "/v1/reviews":
        if kind is not None and kind != "review_submitted":
            raise ValueError("reviews require review_submitted kind")
        where += (" AND " if where else " WHERE ") + "kind=?"
        values += ("review_submitted",)
    rows = db.execute(
        f"SELECT id,kind,certificate,{subject_column},payload"
        + (",passport,controller,action" if status["schema"] >= 3 else ",NULL,NULL,NULL")
        + f" FROM events{where} ORDER BY id LIMIT ?",
        (*values, limit + 1)).fetchall()
    # `certificate` is kept for v1 clients; `key` names the same identifier for every profile.
    events = [{"id": eid, "kind": event_kind, "key": ident, "certificate": ident, "subject": subj,
               "passport": passport_id, "controller": controller, "action": action,
               "event": json.loads(payload)}
              for eid, event_kind, ident, subj, payload, passport_id, controller, action in rows[:limit]]
    next_cursor = rows[limit - 1][0] if len(rows) > limit else None
    return 200, {"status": status, "events": events, "next_cursor": next_cursor}


def server_for(path, host="127.0.0.1", port=8787, site=None):
    if host != "127.0.0.1":
        raise ValueError("workspace server is loopback-only")
    root = Path(site).resolve() if site is not None else None
    if root is not None and not (root / "index.html").is_file():
        raise ValueError("build the website before serving it")
    # Fail at startup if no usable database exists.
    with closing(connect_readonly(path)) as db:
        snapshot(db)

    class Handler(BaseHTTPRequestHandler):
        def valid_local_host(self):
            # Loopback binding alone does not stop browser DNS rebinding. Require
            # exactly one Host matching the actual local listener, for API and UI.
            port = self.server.server_port
            allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                allowed.update(("127.0.0.1", "localhost"))
            hosts = self.headers.get_all("Host", [])
            return len(hosts) == 1 and hosts[0].lower() in allowed

        def send_json(self, status, body):
            encoded = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def serve_site(self):
            # Serve only generated assets from the explicitly chosen directory.
            try:
                decoded = unquote(urlsplit(self.path).path, errors="strict")
                parts = decoded.split("/")
                if not decoded.startswith("/") or any(p.startswith(".") or "\\" in p or any(ord(c) < 32 for c in p) for p in parts):
                    raise ValueError("invalid path")
                target = (root / decoded.lstrip("/")).resolve()
                if target.is_dir():
                    target = (target / "index.html").resolve()
                if not target.is_relative_to(root) or not target.is_file():
                    raise ValueError("missing asset")
                with target.open("rb") as stream:
                    self.send_response(200)
                    self.send_header("Content-Type", mimetypes.guess_type(target.name)[0] or "application/octet-stream")
                    self.send_header("Content-Length", str(target.stat().st_size))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    shutil.copyfileobj(stream, self.wfile)
            except (ValueError, OSError, UnicodeError):
                self.send_error(404)

        def do_GET(self):
            if not self.valid_local_host():
                self.send_json(403, {"error": "invalid_host"})
                return
            try:
                if len(self.path) > 2048:
                    raise ValueError("request target too long")
                parsed = urlsplit(self.path)
                if not self.path.startswith("/") or parsed.scheme or parsed.netloc or parsed.fragment:
                    raise ValueError("origin-form request target required")
                if root is not None and not parsed.path.startswith("/v1/"):
                    self.serve_site()
                    return
                with closing(connect_readonly(path)) as db:
                    db.execute("BEGIN")
                    status, body = dispatch(db, self.path)
            except ValueError as exc:
                status, body = 400, {"error": "invalid_request", "message": str(exc)}
            except (sqlite3.Error, RuntimeError, KeyError):
                status, body = 503, {"error": "index_unavailable"}
            self.send_json(status, body)

        def log_message(self, fmt, *args):
            # Avoid writing certificate identifiers or user query strings to logs.
            pass

    return ThreadingHTTPServer((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--site", help="optional generated website directory for same-origin history")
    args = parser.parse_args()
    # Deliberately bind loopback only. Public access needs an authenticated/rate-limited reverse proxy.
    with server_for(args.db, port=args.port, site=args.site) as server:
        print(f"Zyronix read-only history API on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

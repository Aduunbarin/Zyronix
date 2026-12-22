"""Nexus JSON API and local WSGI entry point."""

import argparse
import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from wsgiref.simple_server import WSGIRequestHandler, make_server

from . import agents, auth, tenants
from .auth import ApiError
from .limits import SignInLimit, SignInWindow
from .store import Store, audit

STUDIO_ASSETS = {
    "/studio/agents": ("agents.html", "text/html; charset=utf-8"),
    "/studio/agents.js": ("agents.js", "text/javascript; charset=utf-8"),
    "/studio/agents.css": ("agents.css", "text/css; charset=utf-8"),
}

MAX_BODY = 4096
MAX_LIVE_CHALLENGES = 1024
MAX_LIVE_SESSIONS = 4096
LOGGER = logging.getLogger("nexus")


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    handler: str
    status: int = 200
    session: bool = True
    body: tuple = ()
    paginated: bool = False


ROUTES = (
    Route("POST", "/v1/auth/challenge", "challenge", 201, False, ("account",)),
    Route("POST", "/v1/auth/exchange", "exchange", 200, False, ("challenge_id", "signature")),
    Route("GET", "/v1/session", "session"),
    Route("POST", "/v1/session/rotate", "rotate"),
    Route("POST", "/v1/session/logout", "logout"),
    Route("POST", "/v1/session/logout-all", "logout_all"),
    Route("GET", "/v1/organizations", "list_orgs", paginated=True),
    Route("POST", "/v1/organizations", "new_org", 201, body=("name",)),
    Route("GET", "/v1/organizations/{org}", "org"),
    Route("GET", "/v1/organizations/{org}/members", "members", paginated=True),
    Route("PUT", "/v1/organizations/{org}/members/{account}", "set_member", body=("role",)),
    Route("DELETE", "/v1/organizations/{org}/members/{account}", "revoke_member"),
    Route("GET", "/v1/organizations/{org}/projects", "projects", paginated=True),
    Route("POST", "/v1/organizations/{org}/projects", "new_project", 201, body=("name",)),
    Route("GET", "/v1/organizations/{org}/projects/{project_id}", "project"),
    Route("GET", "/v1/organizations/{org}/audit", "events", paginated=True),
    Route("GET", "/v1/organizations/{org}/agents", "list_agents", paginated=True),
    Route("POST", "/v1/organizations/{org}/agents", "new_agent", 201,
          body=("name", "description", "declared_runtime_account")),
    Route("GET", "/v1/organizations/{org}/agents/{agent_id}", "agent"),
    Route("GET", "/v1/organizations/{org}/agents/{agent_id}/versions", "agent_versions", paginated=True),
    Route("PUT", "/v1/organizations/{org}/agents/{agent_id}", "update_agent",
          body=("expected_version", "name", "description")),
    Route("POST", "/v1/organizations/{org}/agents/{agent_id}/rotate", "rotate_agent",
          body=("expected_version", "declared_runtime_account")),
    Route("POST", "/v1/organizations/{org}/agents/{agent_id}/transfer", "transfer_agent",
          body=("expected_version", "owner_account")),
    Route("POST", "/v1/organizations/{org}/agents/{agent_id}/revoke", "revoke_agent", body=("expected_version",)),
)
PARAMS = {
    "org": tenants.ID_PATTERN, "project_id": tenants.ID_PATTERN,
    "agent_id": tenants.ID_PATTERN, "account": r"G[A-Z2-7]{55}",
}
MATCHERS = tuple(
    (route, re.compile(re.sub(r"\{(\w+)\}", lambda m: f"(?P<{m[1]}>{PARAMS[m[1]]})", route.path)))
    for route in ROUTES
)


def validate_origin(origin):
    try:
        parsed = urlsplit(origin)
        valid_host = re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", parsed.hostname or "")
        secure = parsed.scheme == "https"
        loopback = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}
        port = f":{parsed.port}" if parsed.port is not None else ""
        if (
            valid_host and (secure or loopback) and parsed.port != 0
            and origin == f"{parsed.scheme}://{parsed.hostname}{port}"
            and (parsed.scheme, parsed.port) not in {("https", 443), ("http", 80)}
        ):
            return parsed.netloc, secure
    except ValueError:
        pass
    raise ValueError("Use an exact HTTPS origin, or an HTTP localhost/127.0.0.1 origin for local development")


def request_cookie(environ, name):
    entries = [item.strip().partition("=") for item in environ.get("HTTP_COOKIE", "").split(";")]
    values = [value for key, delimiter, value in entries if key == name and delimiter]
    return values[0] if len(values) == 1 and auth.TOKEN.fullmatch(values[0]) else None


def strict_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate keys")
    return result


def request_body(environ, fields):
    if environ.get("CONTENT_TYPE") not in ("application/json", "application/json; charset=utf-8"):
        raise ApiError(415, "json_required", "Use application/json")
    length = environ.get("CONTENT_LENGTH", "")
    if not re.fullmatch(r"[0-9]{1,9}", length):
        raise ApiError(411, "length_required", "A valid Content-Length is required")
    size = int(length)
    if size > MAX_BODY:
        raise ApiError(413, "request_too_large", "JSON request exceeds 4096 bytes")
    try:
        raw = environ["wsgi.input"].read(size)
        if len(raw) != size:
            raise ValueError("truncated body")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
    except (ValueError, RecursionError, TimeoutError):
        raise ApiError(400, "invalid_json", "Request must contain a valid JSON object") from None
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ApiError(400, "invalid_fields", "JSON fields do not match this operation")
    return value


def response(status, body, start_response, extra=()):
    payload = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    headers = [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(payload))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ]
    start_response(f"{status} {HTTPStatus(status).phrase}", headers + list(extra))
    return [payload]


class Nexus:
    def __init__(self, db_path, origin, *, clock=time.time):
        self.host, self.secure = validate_origin(origin)
        self.origin = origin
        self.clock = clock
        self.sign_in = SignInWindow()
        self.store = Store(Path(db_path), origin, auth.NETWORK_ID)
        self.store.migrate()
        prefix = "__Host-" if self.secure else ""
        self.session_cookie = prefix + "nexus-session"
        self.challenge_cookie = prefix + "nexus-challenge"

    def cookie(self, name, value, max_age):
        flags = "Path=/; HttpOnly; SameSite=Strict"
        if self.secure:
            flags += "; Secure"
        return ("Set-Cookie", f"{name}={value}; Max-Age={max_age}; {flags}")

    def __call__(self, environ, start_response):
        try:
            status, result, headers = self.dispatch(environ)
        except ApiError as error:
            status = error.status
            result = {"error": {"code": error.code, "message": error.message}}
            headers = (("Retry-After", str(error.retry)),) if isinstance(error, SignInLimit) else ()
        except sqlite3.Error:
            LOGGER.error('{"event":"nexus_database_error"}')
            status = 503
            result = {"error": {"code": "database_unavailable", "message": "Nexus storage is unavailable"}}
            headers = ()
        if isinstance(result, bytes):
            start_response("200 OK", [*headers, ("Content-Length", str(len(result))),
                                     ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                                     ("Cross-Origin-Resource-Policy", "same-origin")])
            return [result]
        return response(status, result, start_response, headers)

    def dispatch(self, environ):
        if environ.get("HTTP_HOST") != self.host:
            raise ApiError(400, "invalid_host", "Host does not match this Nexus deployment")
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        origin = environ.get("HTTP_ORIGIN")
        if (method != "GET" or origin is not None) and origin != self.origin:
            raise ApiError(403, "untrusted_origin", "Request requires the configured Nexus origin")
        if environ.get("HTTP_TRANSFER_ENCODING") or environ.get("HTTP_CONTENT_ENCODING"):
            raise ApiError(400, "unsupported_encoding", "Request must use identity encoding and fixed length")
        if method == "GET" and environ.get("CONTENT_LENGTH", "") not in ("", "0"):
            raise ApiError(400, "unexpected_body", "GET requests do not accept a body")
        query = environ.get("QUERY_STRING", "")
        if len(path) > 256 or len(query) > 128:
            raise ApiError(414, "uri_too_long", "Request URI exceeds the Nexus limit")
        if method == "GET" and path in ("/healthz", "/readyz", "/v1/openapi.json"):
            if query:
                raise ApiError(400, "invalid_query", "This endpoint does not accept query parameters")
            return 200, self.status(path), ()
        if method == "GET" and path in STUDIO_ASSETS and not query:
            filename, mime = STUDIO_ASSETS[path]
            return 200, (Path(__file__).parent / "studio" / filename).read_bytes(), (
                ("Content-Type", mime),
                ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                 "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
                ("Referrer-Policy", "no-referrer"),
            )
        matches = ((r, regex.fullmatch(path)) for r, regex in MATCHERS if r.method == method)
        for route, match in matches:
            if match:
                break
        else:
            raise ApiError(404, "not_found", "No such Nexus operation")
        if route.handler in ("challenge", "exchange"):
            self.sign_in.check(route.handler, environ.get("REMOTE_ADDR", "unknown"))
        arguments = match.groupdict()
        if query:
            arguments["after"] = self.cursor(query, route)
        elif route.paginated:
            arguments["after"] = ""
        if method != "GET":
            arguments.update(request_body(environ, route.body))
        session_token = request_cookie(environ, self.session_cookie)
        browser_token = request_cookie(environ, self.challenge_cookie)
        with self.store.transaction(write=method != "GET") as db:
            now = int(self.clock())
            who = auth.require_session(db, now, session_token) if route.session else None
            if route.session and method != "GET":
                auth.require_csrf(session_token, environ.get("HTTP_X_NEXUS_CSRF", ""))
            ctx = Context(db, now, who, session_token, browser_token, self)
            result = getattr(ctx, route.handler)(**arguments)
        return route.status, result, ctx.headers

    @staticmethod
    def cursor(query, route):
        if route.paginated:
            try:
                arguments = parse_qs(query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            except ValueError:
                arguments = {}
            if set(arguments) == {"after"}:
                return arguments["after"][0]
        raise ApiError(400, "invalid_query", "This collection only accepts one after cursor")

    def status(self, path):
        if path == "/healthz":
            return {"alive": True}
        if path == "/readyz":
            with self.store.transaction() as db:
                # Fail closed if expected tables are unavailable.
                for table in (
                    "challenges", "sessions", "organizations", "memberships", "projects", "audit_events",
                    "agent_heads", "agent_versions",
                ):
                    db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
            return {"ready": True, "network_id": auth.NETWORK_ID}
        from .openapi import describe

        return describe(ROUTES, PARAMS, self.session_cookie)


class Context:
    def __init__(self, db, now, who, session_token, browser_token, app):
        self.db, self.now = db, now
        self.who = who
        self.actor = who["account"] if who else None
        self.session_token = session_token
        self.browser_token = browser_token
        self.app = app
        self.headers = []

    def set_cookie(self, name, value, ttl):
        self.headers.append(self.app.cookie(name, value, ttl))

    def challenge(self, account):
        account = auth.account_key(account)
        self.db.execute("DELETE FROM challenges WHERE expires_at <= ?", (self.now,))
        if self.browser_token:
            self.db.execute(
                "DELETE FROM challenges WHERE browser_digest = ?", (auth.digest(self.browser_token),)
            )
        count = self.db.execute("SELECT count(*) FROM challenges").fetchone()[0]
        if count >= MAX_LIVE_CHALLENGES:
            raise ApiError(429, "challenge_capacity", "Challenge capacity reached. Try again shortly")
        nonce, browser_token = auth.token(), auth.token()
        expire = self.now + auth.CHALLENGE_TTL
        self.db.execute(
            "INSERT INTO challenges (id, account, browser_digest, expires_at) VALUES (?, ?, ?, ?)",
            (nonce, account, auth.digest(browser_token), expire),
        )
        self.set_cookie(self.app.challenge_cookie, browser_token, auth.CHALLENGE_TTL)
        return {
            "challenge_id": nonce,
            "account": account,
            "origin": self.app.origin,
            "network_id": auth.NETWORK_ID,
            "expires_at": expire,
            "signing_method": "stellar-sep-53",
            "message": auth.challenge_message(self.app.origin, account, nonce, expire),
        }

    def exchange(self, challenge_id, signature):
        if not isinstance(challenge_id, str) or not auth.TOKEN.fullmatch(challenge_id):
            raise ApiError(400, "invalid_challenge_id", "A canonical challenge ID is required")
        raw_sig = auth.decode_signature(signature)
        actor = auth.verify_challenge(
            self.db, self.now, self.app.origin, challenge_id, self.browser_token, raw_sig
        )
        self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (self.now,))
        if self.session_token:
            self.db.execute("DELETE FROM sessions WHERE token_digest = ?", (auth.digest(self.session_token),))
        if self.db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= MAX_LIVE_SESSIONS:
            raise ApiError(429, "session_capacity", "Session capacity reached. Try again shortly")
        audit(self.db, self.now, actor, "session.created")
        self.set_cookie(self.app.challenge_cookie, "", 0)
        return self.issue_session(actor, self.now + auth.SESSION_MAX)

    def issue_session(self, actor, deadline):
        session_token, expire = auth.new_session(self.db, self.now, actor, deadline)
        self.set_cookie(self.app.session_cookie, session_token, expire - self.now)
        return {"account": actor, "expires_at": expire, "csrf_token": auth.csrf_token(session_token)}

    def session(self):
        return {
            "account": self.actor, "expires_at": self.who["expires_at"],
            "csrf_token": auth.csrf_token(self.session_token),
        }

    def rotate(self):
        self.db.execute("DELETE FROM sessions WHERE token_digest = ?", (auth.digest(self.session_token),))
        audit(self.db, self.now, self.actor, "session.rotated")
        return self.issue_session(self.actor, self.who["absolute_expiration"])

    def logout(self):
        self.db.execute("DELETE FROM sessions WHERE token_digest = ?", (auth.digest(self.session_token),))
        audit(self.db, self.now, self.actor, "session.revoked")
        self.set_cookie(self.app.session_cookie, "", 0)
        return {"logged_out": True}

    def logout_all(self):
        # The signed-in account may invalidate every browser session it owns.
        # The request's session and CSRF token are checked in the same write
        # transaction, so a concurrent rotation or revocation cannot race it.
        self.db.execute("DELETE FROM sessions WHERE account = ?", (self.actor,))
        self.db.execute("DELETE FROM challenges WHERE account = ?", (self.actor,))
        audit(self.db, self.now, self.actor, "session.revoked_all")
        self.set_cookie(self.app.challenge_cookie, "", 0)
        self.set_cookie(self.app.session_cookie, "", 0)
        return {"logged_out": True}

    def list_orgs(self, after):
        return tenants.organizations(self.db, self.actor, after)

    def new_org(self, name):
        return tenants.create_organization(self.db, self.now, self.actor, tenants.name_field(name))

    def org(self, org):
        return tenants.organization(self.db, org, self.actor)

    def members(self, org, after):
        return tenants.members(self.db, org, self.actor, after)

    def set_member(self, org, account, role):
        return tenants.set_member(self.db, self.now, org, self.actor, auth.account_key(account), role)

    def revoke_member(self, org, account):
        return tenants.revoke_member(self.db, self.now, org, self.actor, auth.account_key(account))

    def projects(self, org, after):
        return tenants.projects(self.db, org, self.actor, after)

    def new_project(self, org, name):
        return tenants.create_project(self.db, self.now, org, self.actor, tenants.name_field(name))

    def project(self, org, project_id):
        return tenants.project(self.db, org, self.actor, project_id)

    def events(self, org, after):
        return tenants.events(self.db, org, self.actor, after)


    def list_agents(self, org, after):
        return agents.agents(self.db, org, self.actor, after)

    def new_agent(self, org, name, description, declared_runtime_account):
        return agents.create(self.db, self.now, org, self.actor, name, description, declared_runtime_account)

    def agent(self, org, agent_id):
        return agents.agent(self.db, org, self.actor, agent_id)

    def agent_versions(self, org, agent_id, after):
        return agents.versions(self.db, org, self.actor, agent_id, after)

    def update_agent(self, org, agent_id, expected_version, name, description):
        return agents.update(self.db, self.now, org, self.actor, agent_id, expected_version, name, description)

    def rotate_agent(self, org, agent_id, expected_version, declared_runtime_account):
        return agents.rotate(self.db, self.now, org, self.actor, agent_id, expected_version, declared_runtime_account)

    def transfer_agent(self, org, agent_id, expected_version, owner_account):
        return agents.transfer(self.db, self.now, org, self.actor, agent_id, expected_version, owner_account)

    def revoke_agent(self, org, agent_id, expected_version):
        return agents.revoke(self.db, self.now, org, self.actor, agent_id, expected_version)


class LocalHandler(WSGIRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        # BaseHTTPRequestHandler logs the full request target and remote address.
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--origin", default="http://127.0.0.1:8090")
    options = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    app = Nexus(options.database, options.origin)
    with make_server("127.0.0.1", options.port, app, handler_class=LocalHandler) as server:
        LOGGER.info('{"event":"nexus_local_listening","port":%d}', server.server_port)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

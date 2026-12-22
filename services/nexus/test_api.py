import base64
import http.client
import json
import re
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

from stellar_sdk import Keypair, StrKey

from services.nexus import auth
from services.nexus.api import LocalHandler, Nexus


class ConcurrentTestServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class NexusTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        self.db_path = Path(temp.name) / "app.db"
        self.origin = "https://nexus.test"
        self.now = 100000
        self.app = Nexus(self.db_path, self.origin, clock=lambda: self.now)
        server = make_server(
            "127.0.0.1", 0, self.app, server_class=ConcurrentTestServer, handler_class=LocalHandler
        )
        self.addCleanup(server.server_close)
        self.port = server.server_port
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

    def request(self, method, path, *, body=None, raw=None, cookie=None, csrf=None, headers=None):
        options = {"Host": "nexus.test"}
        if method != "GET":
            options.update({"Origin": self.origin, "Content-Type": "application/json"})
            raw = json.dumps(body if body is not None else {}).encode() if raw is None else raw
        if cookie:
            options["Cookie"] = cookie
        if csrf:
            options["X-Nexus-CSRF"] = csrf
        options.update(headers or {})
        with_connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            with_connection.request(method, path, body=raw, headers=options)
            result = with_connection.getresponse()
            return result.status, json.loads(result.read()), result.getheaders()
        finally:
            with_connection.close()

    def test_sign_in_window(self):
        self.app.sign_in.clock = lambda: self.now
        for i in range(30):
            self.assertEqual(self.request("POST", "/v1/auth/challenge",
                                          headers={"X-Forwarded-For": f"192.0.2.{i}"})[0], 400)
        status, error, headers = self.request("POST", "/v1/auth/challenge")
        self.assertEqual((status, error["error"]["code"]), (429, "sign_in_limit"))
        self.assertIn(("Retry-After", "60"), headers)
        self.assertEqual(self.request("POST", "/v1/auth/exchange")[0], 400)
        self.now += 60
        self.challenge(self.keys())

    def test_sign_in_concurrency_and_global_bound(self):
        from services.nexus.limits import SignInLimit, SignInWindow
        limit = SignInWindow(lambda: self.now)

        def attempt(peer):
            try:
                limit.check("exchange", peer)
                return True
            except SignInLimit:
                return False

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt, ["same"] * 64)), 30)
        for i in range(270):
            self.assertTrue(attempt(str(i)))
        self.assertFalse(attempt("other"))
        self.now += 60
        self.assertTrue(attempt("other"))

    def keys(self):
        # In-memory disposable public key identities. No wallet/network state is used.
        return Keypair.random()

    def cookie_header(self, headers, name):
        matches = [v for k, v in headers if k == "Set-Cookie" and v.startswith(name + "=")]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def challenge(self, key):
        status, payload, headers = self.request("POST", "/v1/auth/challenge", body={"account": key.public_key})
        self.assertEqual(status, 201, payload)
        cookie = self.cookie_header(headers, "__Host-nexus-challenge")
        self.assertIn("HttpOnly; SameSite=Strict; Secure", cookie)
        self.assertIn("Path=/", cookie)
        self.assertNotIn("Domain=", cookie)
        return cookie.split(";", 1)[0], payload

    @staticmethod
    def signed(key, challenge, text=None):
        text = challenge["message"] if text is None else text
        return {
            "challenge_id": challenge["challenge_id"],
            "signature": base64.b64encode(key.sign_message(text)).decode("ascii"),
        }

    def login(self, key):
        browser, challenge = self.challenge(key)
        status, payload, headers = self.request(
            "POST", "/v1/auth/exchange", cookie=browser, body=self.signed(key, challenge)
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["account"], key.public_key)
        self.assertIn("Max-Age=0", self.cookie_header(headers, "__Host-nexus-challenge"))
        return self.cookie_header(headers, "__Host-nexus-session").split(";", 1)[0], payload["csrf_token"]

    def authorized(self, session, method, path, body=None):
        cookie, csrf = session
        return self.request(method, path, body=body, cookie=cookie, csrf=csrf)[:2]

    def create_org(self, session, name):
        result, payload = self.authorized(session, "POST", "/v1/organizations", {"name": name})
        self.assertEqual(result, 201, payload)
        return "/v1/organizations/" + payload["id"]

    def test_distinct_tenants_roles_and_live_revocation(self):
        a, b, c = self.keys(), self.keys(), self.keys()
        owner_a, owner_b, collaborator = self.login(a), self.login(b), self.login(c)
        org_a, org_b = self.create_org(owner_a, "Research"), self.create_org(owner_b, "Engineering")
        projects_a, projects_b = org_a + "/projects", org_b + "/projects"
        result, new = self.authorized(owner_a, "POST", projects_a, {"name": "Private model"})
        self.assertEqual(result, 201)
        self.assertEqual(self.authorized(owner_b, "GET", projects_a + "/" + new["id"])[0], 404)
        self.assertEqual(self.authorized(owner_b, "GET", projects_b + "/" + new["id"])[0], 404)
        self.assertEqual(self.authorized(owner_b, "POST", projects_a, {"name": "No access"})[0], 404)
        member_a = org_a + "/members/" + c.public_key
        self.assertEqual(self.authorized(owner_b, "PUT", member_a, {"role": "viewer"})[0], 404)
        self.assertEqual(self.authorized(owner_a, "PUT", member_a, {"role": "owner"})[0], 400)
        self.assertEqual(self.authorized(owner_a, "PUT", member_a, {"role": "viewer"})[0], 200)
        status, visible = self.authorized(collaborator, "GET", "/v1/organizations")
        self.assertEqual(status, 200)
        self.assertEqual([view["name"] for view in visible["items"]], ["Research"])
        self.assertEqual(self.authorized(collaborator, "GET", projects_a)[1]["items"], [new])
        self.assertEqual(self.authorized(collaborator, "POST", projects_a, {"name": "Denied"})[0], 403)
        self.assertEqual(self.authorized(collaborator, "GET", org_a + "/members")[0], 403)
        self.assertEqual(self.authorized(collaborator, "GET", org_a + "/audit")[0], 403)
        self.assertEqual(self.authorized(owner_a, "PUT", member_a, {"role": "editor"})[0], 200)
        self.assertEqual(self.authorized(collaborator, "POST", projects_a, {"name": "Editor project"})[0], 201)
        self.assertEqual(self.authorized(owner_a, "DELETE", member_a)[0], 200)
        self.assertEqual(self.authorized(collaborator, "GET", "/v1/session")[0], 200)
        self.assertEqual(self.authorized(collaborator, "POST", projects_a, {"name": "Revoked"})[0], 404)
        self.assertEqual(self.authorized(collaborator, "GET", projects_a)[0], 404)
        self.assertEqual(len(self.authorized(owner_a, "GET", projects_a)[1]["items"]), 2)
        self.assertEqual(self.authorized(owner_a, "DELETE", org_a + "/members/" + a.public_key)[0], 409)
        status, history = self.authorized(owner_a, "GET", org_a + "/audit")
        self.assertEqual(status, 200)
        self.assertEqual([e["action"] for e in history["items"]], [
            "organization.created", "project.created", "membership.set", "membership.set",
            "project.created", "membership.revoked",
        ])
        self.assertEqual([e["cursor"] for e in history["items"]], list(range(1, 7)))
        self.assertEqual(len(self.authorized(owner_b, "GET", org_b + "/audit")[1]["items"]), 1)

    def test_challenge_binding_and_denials_do_not_consume(self):
        key, outsider = self.keys(), self.keys()
        browser, challenge = self.challenge(key)
        self.assertEqual(challenge["network_id"], auth.NETWORK_ID)
        self.assertEqual(challenge["origin"], self.origin)
        message = challenge["message"]
        altered = [
            message.replace(self.origin, "https://another.invalid"),
            message.replace(auth.NETWORK_ID, "0" * 64),
            message.replace(key.public_key, outsider.public_key),
            message.replace(challenge["challenge_id"], "1" * 64),
            message + "\n",
        ]
        for text in altered:
            result, error, _ = self.request(
                "POST", "/v1/auth/exchange", cookie=browser, body=self.signed(key, challenge, text)
            )
            self.assertEqual((result, error["error"]["code"]), (401, "invalid_challenge"))
        correct = self.signed(key, challenge)
        self.assertEqual(self.request("POST", "/v1/auth/exchange", body=correct)[0], 401)
        self.assertEqual(self.request(
            "POST", "/v1/auth/exchange", body=self.signed(outsider, challenge), cookie=browser
        )[0], 401)
        raw = base64.b64encode(key.sign(message.encode())).decode()
        self.assertEqual(self.request(
            "POST", "/v1/auth/exchange", body={**correct, "signature": raw}, cookie=browser
        )[0], 401)
        # Toggle unused padding bits; the bytes still decode but the wire encoding is noncanonical.
        signature = correct["signature"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        malformed = signature[:85] + alphabet[alphabet.index(signature[85]) + 1] + "=="
        self.assertEqual(self.request(
            "POST", "/v1/auth/exchange", body={**correct, "signature": malformed}, cookie=browser
        )[0], 400)
        self.assertEqual(self.request("POST", "/v1/auth/exchange", body=correct, cookie=browser)[0], 200)
        self.assertEqual(self.request("POST", "/v1/auth/exchange", body=correct, cookie=browser)[0], 401)

    def test_expired_challenge_and_unsupported_addresses(self):
        key = self.keys()
        browser, challenge = self.challenge(key)
        self.now = challenge["expires_at"]
        self.assertEqual(self.request(
            "POST", "/v1/auth/exchange", body=self.signed(key, challenge), cookie=browser
        )[0], 401)
        for address in [
            StrKey.encode_contract(bytes(32)),
            StrKey.encode_med25519_public_key(bytes(40)),
            key.public_key[:-1] + ("A" if key.public_key[-1] != "A" else "B"),
            key.public_key.lower(),
        ]:
            self.assertEqual(self.request("POST", "/v1/auth/challenge", body={"account": address})[0], 400)

    def test_concurrent_exchange_and_rotation_have_one_winner(self):
        key = self.keys()
        browser, challenge = self.challenge(key)
        params = {"body": self.signed(key, challenge), "cookie": browser}
        with ThreadPoolExecutor(2) as executor:
            futures = [executor.submit(self.request, "POST", "/v1/auth/exchange", **params) for _ in range(2)]
            exchanged = sorted((job.result() for job in futures), key=lambda result: result[0])
        self.assertEqual([r[0] for r in exchanged], [200, 401])
        _, session, hdr = exchanged[0]
        cookie = self.cookie_header(hdr, "__Host-nexus-session").split(";", 1)[0]
        with ThreadPoolExecutor(2) as executor:
            futures = [
                executor.submit(self.request, "POST", "/v1/session/rotate", cookie=cookie, csrf=session["csrf_token"])
                for _ in range(2)
            ]
            rotated = sorted((job.result() for job in futures), key=lambda result: result[0])
        self.assertEqual([r[0] for r in rotated], [200, 401])
        self.assertEqual(self.request("GET", "/v1/session", cookie=cookie)[0], 401)
        with closing(sqlite3.connect(self.db_path)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM challenges WHERE consumed_at IS NOT NULL").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT group_concat(action, ',') FROM audit_events").fetchone()[0],
                             "session.created,session.rotated")

    def test_session_rotation_expiration_csrf_origin_and_logout(self):
        session = self.login(self.keys())
        old_cookie, old_csrf = session
        path = "/v1/organizations"
        self.assertEqual(self.request("POST", path, cookie=old_cookie, body={"name": "No CSRF"})[0], 403)
        self.assertEqual(self.request(
            "POST", path, cookie=old_cookie, csrf=old_csrf, body={"name": "No origin"}, headers={"Origin": ""}
        )[0], 403)
        self.assertEqual(self.request(
            "GET", "/v1/session", cookie=old_cookie, headers={"Origin": "https://foreign.invalid"}
        )[0], 403)
        self.assertEqual(self.request("GET", path, cookie=old_cookie)[1]["items"], [])
        start = self.now
        cookie, csrf = session
        for _ in range(34):
            self.now += 840
            code, new, hdr = self.request("POST", "/v1/session/rotate", cookie=cookie, csrf=csrf)
            self.assertEqual(code, 200, new)
            cookie = self.cookie_header(hdr, "__Host-nexus-session").split(";", 1)[0]
            csrf = new["csrf_token"]
        self.assertEqual(new["expires_at"], start + auth.SESSION_MAX)
        self.assertEqual(self.request("POST", path, cookie=cookie, csrf=old_csrf, body={"name": "No"})[0], 403)
        self.assertEqual(self.request("GET", path, cookie=old_cookie)[0], 401)
        self.now = start + auth.SESSION_MAX
        self.assertEqual(self.request("GET", path, cookie=cookie)[0], 401)
        cookie, csrf = self.login(self.keys())
        code, _, headers = self.request("POST", "/v1/session/logout", cookie=cookie, csrf=csrf)
        self.assertEqual(code, 200)
        self.assertIn("Max-Age=0", self.cookie_header(headers, "__Host-nexus-session"))
        self.assertEqual(self.request("GET", path, cookie=cookie)[0], 401)
        cookie, _ = self.login(self.keys())
        self.now += auth.SESSION_TTL
        self.assertEqual(self.request("GET", path, cookie=cookie)[0], 401)

    def test_logout_all_revokes_only_current_account(self):
        key, other_key = self.keys(), self.keys()
        first, second, other = self.login(key), self.login(key), self.login(other_key)
        pending_browser, pending = self.challenge(key)
        unrelated_browser, unrelated = self.challenge(other_key)
        path = "/v1/session/logout-all"
        self.assertEqual(self.request("POST", path, cookie=first[0])[0], 403)
        self.assertEqual(self.request("POST", path, cookie=first[0], csrf=first[1],
                                      headers={"Origin": "https://foreign.invalid"})[0], 403)
        self.assertEqual(self.request("GET", "/v1/session", cookie=second[0])[0], 200)
        status, payload, headers = self.request("POST", path, cookie=first[0], csrf=first[1])
        self.assertEqual((status, payload), (200, {"logged_out": True}))
        self.assertIn("Max-Age=0", self.cookie_header(headers, "__Host-nexus-session"))
        self.assertEqual(self.request("GET", "/v1/session", cookie=first[0])[0], 401)
        self.assertEqual(self.request("GET", "/v1/session", cookie=second[0])[0], 401)
        self.assertEqual(self.request("GET", "/v1/session", cookie=other[0])[0], 200)
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT action FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()[0],
                             "session.revoked_all")
        self.assertEqual(self.request("POST", path, cookie=second[0], csrf=second[1])[0], 401)
        self.assertIn("Max-Age=0", self.cookie_header(headers, "__Host-nexus-challenge"))
        self.assertEqual(self.request("POST", "/v1/auth/exchange", cookie=pending_browser,
                                      body=self.signed(key, pending))[0], 401)
        self.assertEqual(self.request("POST", "/v1/auth/exchange", cookie=unrelated_browser,
                                      body=self.signed(other_key, unrelated))[0], 200)
        self.login(key)  # A newly issued challenge remains usable.

        status, spec, _ = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        operation = spec["paths"][path]["post"]
        self.assertEqual(operation["operationId"], "logout_all")
        self.assertEqual(operation["security"], [{"SessionCookie": []}])

    def test_bounds_openapi_and_health(self):
        self.assertEqual(self.request("GET", "/healthz")[1], {"alive": True})
        self.assertEqual(self.request("GET", "/readyz")[1]["network_id"], auth.NETWORK_ID)
        self.assertEqual(self.request("GET", "/readyz", headers={"Host": "bad.invalid"})[0], 400)
        code, spec, _ = self.request("GET", "/v1/openapi.json")
        self.assertEqual(code, 200)
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertEqual(spec["components"]["securitySchemes"]["SessionCookie"]["name"], "__Host-nexus-session")
        path = "/v1/auth/challenge"
        self.assertEqual(self.request("POST", path, raw=b" " * 4097)[0], 413)
        self.assertEqual(self.request("POST", path, raw=b'{"account":"bad","account":"example"}')[0], 400)
        self.assertEqual(self.request("POST", path, headers={"Content-Type": "text/plain"})[0], 415)
        _, _, headers = self.request("POST", path, headers={"Origin": "https://foreign.invalid"})
        self.assertFalse(any(k.lower().startswith("access-control-allow") for k, _ in headers))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM challenges").fetchone()[0], 0)
            db.execute("UPDATE deployment SET network_id='different'")
        self.assertEqual(self.request("GET", "/healthz")[0], 200)
        with self.assertLogs("nexus", level="ERROR"):
            self.assertEqual(self.request("GET", "/readyz")[0], 503)
        with self.assertRaises(sqlite3.DatabaseError):
            Nexus(self.db_path, self.origin)

    def test_keyset_pages_are_scoped_and_non_overlapping(self):
        session = self.login(self.keys())
        endpoint = self.create_org(session, "Page") + "/projects"
        for i in range(51):
            self.assertEqual(self.authorized(session, "POST", endpoint, {"name": f"Project {i}"})[0], 201)
        first = self.authorized(session, "GET", endpoint)[1]
        self.assertEqual(len(first["items"]), 50)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{32}", first["next_cursor"]))
        last = self.authorized(session, "GET", endpoint + "?after=" + first["next_cursor"])[1]
        ids = [p["id"] for p in first["items"] + last["items"]]
        self.assertEqual(ids, sorted(set(ids)))
        self.assertEqual(len(ids), 51)
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(self.authorized(session, "GET", endpoint + "?after=x")[0], 400)

    def test_agent_registry_ownership_rotation_and_revocation(self):
        owner_key, manager_key, viewer_key, runtime_key, next_runtime = [self.keys() for _ in range(5)]
        owner, manager, viewer, runtime = [self.login(key) for key in (owner_key, manager_key, viewer_key, runtime_key)]
        org = self.create_org(owner, "Agent Lab")
        member_url = org + "/members/"
        self.assertEqual(self.authorized(owner, "PUT", member_url + manager_key.public_key, {"role": "editor"})[0], 200)
        self.assertEqual(self.authorized(owner, "PUT", member_url + viewer_key.public_key, {"role": "viewer"})[0], 200)
        agents_url = org + "/agents"
        data = {"name": "Triage helper", "description": "Public description", "declared_runtime_account": runtime_key.public_key}
        self.assertEqual(self.authorized(viewer, "POST", agents_url, data)[0], 403)
        self.assertEqual(self.authorized(manager, "POST", agents_url, {**data, "passport_valid": True})[0], 400)
        self.assertEqual(self.authorized(manager, "POST", agents_url, {**data, "description": "x" * 241})[0], 400)
        status, first = self.authorized(manager, "POST", agents_url, data)
        self.assertEqual(status, 201, first)
        self.assertEqual((first["owner_account"], first["version"], first["state"]), (manager_key.public_key, 1, "active"))
        record = agents_url + "/" + first["agent_id"]
        self.assertEqual(self.authorized(runtime, "GET", record)[0], 404)
        other_org = self.create_org(runtime, "Elsewhere")
        self.assertEqual(self.authorized(runtime, "GET", other_org + "/agents/" + first["agent_id"])[0], 404)
        self.assertEqual(self.authorized(viewer, "GET", agents_url)[1]["items"], [first])
        with_version = {"expected_version": 1}
        self.assertEqual(self.authorized(viewer, "POST", record + "/revoke", with_version)[0], 403)
        self.assertEqual(self.authorized(
            manager, "POST", record + "/transfer", {**with_version, "owner_account": viewer_key.public_key}
        )[0], 403)
        self.assertEqual(self.authorized(
            manager, "POST", record + "/rotate", {**with_version, "declared_runtime_account": runtime_key.public_key}
        )[0], 409)
        status, rotated = self.authorized(
            manager, "POST", record + "/rotate", {**with_version, "declared_runtime_account": next_runtime.public_key}
        )
        self.assertEqual((status, rotated["version"], rotated["declared_runtime_account"]),
                         (200, 2, next_runtime.public_key))
        self.assertEqual(self.authorized(manager, "POST", record + "/revoke", with_version)[0], 409)
        self.assertEqual(self.authorized(owner, "DELETE", member_url + manager_key.public_key)[0], 200)
        self.assertEqual(self.authorized(manager, "POST", record + "/revoke", {"expected_version": 2})[0], 404)
        status, transferred = self.authorized(
            owner, "POST", record + "/transfer", {"expected_version": 2, "owner_account": owner_key.public_key}
        )
        self.assertEqual((status, transferred["version"], transferred["owner_account"]),
                         (200, 3, owner_key.public_key))
        status, revoked = self.authorized(owner, "POST", record + "/revoke", {"expected_version": 3})
        self.assertEqual((status, revoked["version"], revoked["state"]), (200, 4, "revoked"))
        self.assertEqual(self.authorized(
            owner, "PUT", record, {"expected_version": 4, "name": "Replacement", "description": ""}
        )[0], 409)
        self.assertEqual(self.authorized(viewer, "GET", record)[1], revoked)
        history = self.authorized(owner, "GET", record + "/versions")[1]["items"]
        self.assertEqual(history, [first, rotated, transferred, revoked])
        self.assertEqual(self.authorized(owner, "GET", record + "/versions?after=2")[1]["items"], history[2:])
        audit = self.authorized(owner, "GET", org + "/audit")[1]["items"]
        self.assertEqual([e["action"] for e in audit if e["target"] == first["agent_id"]], [
            "agent.created", "agent.key_rotated", "agent.owner_transferred", "agent.revoked",
        ])

    def test_concurrent_agent_version_update_preserves_history(self):
        key = self.keys()
        owner = self.login(key)
        path = self.create_org(owner, "Agent Test") + "/agents"
        status, record = self.authorized(
            owner, "POST", path, {"name": "Reader", "description": "", "declared_runtime_account": key.public_key}
        )
        self.assertEqual(status, 201)
        path += "/" + record["agent_id"]
        self.assertEqual(self.authorized(
            owner, "PUT", path, {"expected_version": True, "name": "Reader", "description": ""}
        )[0], 400)
        with ThreadPoolExecutor(2) as executor:
            writes = [
                executor.submit(self.authorized, owner, "PUT", path,
                                {"expected_version": 1, "name": name, "description": ""})
                for name in ("Reader A", "Reader B")
            ]
            results = sorted((job.result() for job in writes), key=lambda result: result[0])
        self.assertEqual([r[0] for r in results], [200, 409])
        self.assertEqual(self.authorized(owner, "GET", path + "/versions")[1]["items"], [record, results[0][1]])

    def test_schema_1_migration_preserves_tenant_data(self):
        legacy = self.db_path.with_name("legacy.db")
        schema = Path(__file__).with_name("migrations") / "001.sql"
        key = self.keys()
        with closing(sqlite3.connect(legacy)) as db, db:
            db.executescript(schema.read_text(encoding="utf-8"))
            db.execute("INSERT INTO deployment VALUES (1, ?, ?)", (self.origin, auth.NETWORK_ID))
            db.execute("PRAGMA user_version = 1")
            db.execute("INSERT INTO organizations VALUES ('org', 'Legacy Lab', 100)")
            db.execute("INSERT INTO memberships VALUES ('org', ?, 'owner', NULL)", (key.public_key,))
            db.execute("INSERT INTO projects VALUES ('org', 'id', 'Legacy Project', 100)")
        with self.assertRaises(sqlite3.DatabaseError):
            Nexus(legacy, "https://different.invalid")
        with closing(sqlite3.connect(legacy)) as db, db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)
        migrated = Nexus(legacy, self.origin)
        with migrated.store.transaction() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT name FROM projects").fetchone()[0], "Legacy Project")
            self.assertEqual(db.execute("SELECT account FROM memberships").fetchone()[0], key.public_key)
            self.assertEqual(db.execute("SELECT count(*) FROM agent_heads").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])


class MessageVectorTest(unittest.TestCase):
    def test_public_sep53_vector(self):
        # Public verification vector from SEP-0053, without the sample private seed.
        address = "GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L"
        signature = "fO5dbYhXUhBMhe6kId/cuVq/AfEnHRHEvsP8vXh03M1uLpi5e46yO2Q8rEBzu3feXQewcQE5GArp88u6ePK6BA=="
        Keypair.from_public_key(address).verify_message("Hello, World!", auth.decode_signature(signature))


if __name__ == "__main__":
    unittest.main()

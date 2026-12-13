import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
import urllib.error
import urllib.request
from pathlib import Path

from api import connect_readonly, server_for
from indexer import Indexer
from test_indexer import CONTRACT, CERT, RPC


class APITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "events.db"
        with closing(sqlite3.connect(self.path)) as db:
            self.index = Indexer(db, CONTRACT)
            self.index.sync(RPC(), 10)
        self.server = server_for(self.path, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def request(self, path):
        url = f"http://127.0.0.1:{self.server.server_port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def request_with_hosts(self, hosts, target="/v1/status", port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.server.server_port, timeout=2)
        try:
            conn.putrequest("GET", target, skip_host=True)
            for host in hosts:
                conn.putheader("Host", host)
            conn.endheaders()
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_local_host_boundary(self):
        port = self.server.server_port
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"LOCALHOST:{port}"):
            with self.subTest(host=host):
                code, body = self.request_with_hosts([host])
                self.assertEqual(code, 200)
                self.assertFalse(body["authoritative"])
        for hosts in ([], [f"example.invalid:{port}"], ["localhost"],
                      [f"127.0.0.1:{port + 1}"], [f"localhost:{port}", f"localhost:{port}"],
                      [f"localhost:{port}, example.invalid"]):
            with self.subTest(hosts=hosts):
                self.assertEqual(self.request_with_hosts(hosts), (403, {"error": "invalid_host"}))

    def test_absolute_request_target_rejected(self):
        port = self.server.server_port
        code, body = self.request_with_hosts([f"localhost:{port}"], "http://example.invalid/v1/status")
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "invalid_request")

    def test_status_is_not_authoritative(self):
        code, body = self.request("/v1/status")
        self.assertEqual(code, 200)
        self.assertFalse(body["authoritative"])
        self.assertEqual(body["event_count"], 3)

    def test_pagination_and_filter(self):
        code, first = self.request(f"/v1/events?certificate={CERT}&limit=2")
        self.assertEqual(code, 200)
        self.assertEqual(len(first["events"]), 2)
        _, second = self.request(f"/v1/events?certificate={CERT}&after={first['next_cursor']}&limit=2")
        self.assertEqual(len(second["events"]), 1)
        self.assertIsNone(second["next_cursor"])
        _, revoked = self.request("/v1/events?kind=revoked")
        self.assertEqual([e["kind"] for e in revoked["events"]], ["revoked"])

    def test_gap_visible(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO meta VALUES ('gap','retention lost')")
        _, body = self.request("/v1/events")
        self.assertEqual(body["status"]["gap"], "retention lost")
        self.assertFalse(body["status"]["authoritative"])

    def test_invalid_parameters(self):
        for query in ("limit=0", "limit=501", "after=bad", "certificate=bad",
                      "kind=bad", "limit=1&limit=2", "foo=1"):
            with self.subTest(query=query):
                self.assertEqual(self.request("/v1/events?" + query)[0], 400)
        self.assertEqual(self.request("/missing")[0], 404)

    def test_same_origin_workspace(self):
        site = Path(self.tmp.name) / "site"
        site.mkdir()
        (site / "index.html").write_text("<h1>Workspace</h1>")
        (site / "asset.js").write_text("export {};")
        (site / "escape").symlink_to(self.path)
        with server_for(self.path, port=0, site=site) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                self.assertEqual(self.request_with_hosts(
                    [f"example.invalid:{server.server_port}"], target="/", port=server.server_port),
                    (403, {"error": "invalid_host"}))
                with urllib.request.urlopen(base + "/", timeout=2) as response:
                    self.assertEqual(response.read(), b"<h1>Workspace</h1>")
                with urllib.request.urlopen(base + "/v1/status", timeout=2) as response:
                    self.assertFalse(json.load(response)["authoritative"])
                for path in ("/%2e%2e/events.db", "/escape", "/.git/config", "/missing"):
                    with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(base + path, timeout=2)
                    self.assertEqual(error.exception.code, 404)
            finally:
                server.shutdown()
                thread.join()
        with self.assertRaises(ValueError):
            server_for(self.path, host="0.0.0.0", port=0, site=site)

    def test_database_readonly(self):
        db = connect_readonly(self.path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM events")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()

"""Isolated database coordinator, trusted configuration and unified discovery."""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from indexer import TESTNET, strkey
from multi import dispatch, events, load_config, server_for, status, sync
from test_indexer import CONTRACT, RPC, event as v1_event
from test_indexer_v2 import v2_event

OTHER = strkey(2 << 3, b"\x01" * 32)


class PartitionedRPC(RPC):
    def __init__(self):
        super().__init__()
        self.events = [v1_event(10, 1), v2_event(10, 2, "profile_admitted", contract=OTHER)]
        self.current = None

    def __call__(self, method, params=None):
        if method != "getEvents":
            return super().__call__(method, params)
        if "filters" in params:
            self.current = params["filters"][0]["contractIds"][0]
        saved = self.events
        try:
            self.events = [event for event in saved if event["contractId"] == self.current]
            return super().__call__(method, params)
        finally:
            self.events = saved


class MultiContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config_file = self.root / "contracts.json"
        self.rows = [
            {"contract": CONTRACT, "events": "v1", "db": "reference.db", "start_ledger": 10},
            {"contract": OTHER, "events": "core-v2", "db": "core.db", "start_ledger": 10},
        ]
        self.write_config()
        self.config = load_config(self.config_file)
        self.rpc = PartitionedRPC()

    def tearDown(self):
        self.tmp.cleanup()

    def write_config(self):
        self.config_file.write_text(json.dumps({"network": TESTNET, "contracts": self.rows}))

    def test_trusted_config_and_duplicate_rejection(self):
        self.assertEqual(len(self.config["contracts"]), 2)
        for duplicate in (dict(self.rows[0]), dict(self.rows[1], db="reference.db")):
            self.rows.append(duplicate)
            self.write_config()
            with self.assertRaises(ValueError):
                load_config(self.config_file)
            self.rows.pop()
        self.rows[1]["events"] = "unknown"
        self.write_config()
        with self.assertRaises(ValueError):
            load_config(self.config_file)

    def test_sync_restart_cursor_and_contract_isolation(self):
        result = sync(self.config, self.rpc, window=2, limit=1)
        self.assertTrue(result["healthy"])
        self.assertEqual([row["status"]["event_count"] for row in result["contracts"]], [1, 1])
        self.assertEqual(status(self.config)["contracts"][0]["indexed_through"], 11)
        self.assertEqual(status(self.config)["contracts"][1]["lag_ledgers"], 9)
        page = events(self.config, limit=1)
        self.assertEqual(page["events"][0]["contract"], CONTRACT)
        self.assertIsNotNone(page["next_cursor"])
        second = events(self.config, after=page["next_cursor"], limit=1)
        self.assertEqual(second["events"][0]["contract"], OTHER)
        self.assertIsNone(second["next_cursor"])
        self.assertEqual(len(events(self.config, profile="core-v2")["events"]), 1)
        self.assertEqual(len(events(self.config, contract=OTHER)["events"]), 1)
        with self.assertRaises(ValueError):
            events(self.config, contract=strkey(2 << 3, b"\x02" * 32))
        with self.assertRaises(ValueError):
            events(self.config, after=page["next_cursor"] + "!")
        self.assertTrue(sync(self.config, self.rpc, window=2)["healthy"])
        self.assertEqual([row["event_count"] for row in status(self.config)["contracts"]], [1, 1])

    def test_partial_contract_failure_does_not_advance_other(self):
        self.rpc.events[1] = dict(self.rpc.events[1], topic=[])
        result = sync(self.config, self.rpc, window=2, limit=1)
        self.assertFalse(result["healthy"])
        self.assertIn("status", result["contracts"][0])
        self.assertIn("error", result["contracts"][1])
        self.assertEqual(status(self.config)["contracts"][0]["event_count"], 1)
        self.assertEqual(status(self.config)["contracts"][1]["event_count"], 0)
        self.assertIsNone(status(self.config)["contracts"][1]["indexed_through"])

    def test_retention_gap_and_wrong_pinned_network(self):
        self.assertTrue(sync(self.config, self.rpc, window=2)["healthy"])
        self.rpc.oldest = 12
        result = sync(self.config, self.rpc, window=2)
        self.assertFalse(result["healthy"])
        self.assertTrue(all("error" in row for row in result["contracts"]))
        self.assertTrue(all(row["gap"] for row in status(self.config)["contracts"]))
        changed = dict(self.config, network="wrong network")
        with self.assertRaises(RuntimeError):
            status(changed)

    def test_resource_pages_and_health(self):
        sync(self.config, self.rpc, window=2)
        for path, expected in (("profiles", ["profile_admitted"]),
                               ("certificates", ["certified"]),
                               ("challenges", []), ("gate-receipts", [])):
            route = "/v1/" + path
            code, page = dispatch(self.config, route + "?limit=1")
            self.assertEqual(code, 200)
            self.assertEqual([row["kind"] for row in page["events"]], expected)
            self.assertFalse(page["authoritative"])
            self.assertIn(route, dispatch(self.config, "/v1/openapi.json")[1]["paths"])
        with self.assertRaises(ValueError):
            dispatch(self.config, "/v1/profiles?kind=certified")
        self.assertEqual(dispatch(self.config, "/v1/health")[0], 200)
        self.rpc.oldest = 12
        sync(self.config, self.rpc, window=2)
        code, report = dispatch(self.config, "/v1/health")
        self.assertEqual(code, 503)
        self.assertFalse(report["healthy"])
        self.assertFalse(report["authoritative"])

    def test_dispatch_and_loopback_http(self):
        sync(self.config, self.rpc, window=2)
        self.assertEqual(dispatch(self.config, "/v1/events?limit=1")[0], 200)
        self.assertEqual(dispatch(self.config, "/v1/contracts")[1]["authoritative"], False)
        self.assertIn("/v1/events", dispatch(self.config, "/v1/openapi.json")[1]["paths"])
        with self.assertRaises(ValueError):
            dispatch(self.config, "/v1/events?limit=1&limit=2")
        with server_for(self.config, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/v1/network/status"
                with urllib.request.urlopen(url) as response:
                    self.assertFalse(json.load(response)["authoritative"])
                request = urllib.request.Request(url, headers={"Host": "untrusted.example"})
                with self.assertRaises(urllib.error.HTTPError) as raised:
                    urllib.request.urlopen(request)
                self.assertEqual(raised.exception.code, 403)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

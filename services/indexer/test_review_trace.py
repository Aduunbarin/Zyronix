"""Synthetic joined review plus the original, pre-consumer delegation capture."""
import base64
import json
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode

from indexer import Indexer, TESTNET, strkey, symbol
from multi import dispatch, sync
from test_delegation_events import FIXTURE, GRANT
from test_indexer_v2 import REAL_SUBJECT_TOPIC, bytes32, contract_address
from test_multi import PartitionedRPC

PROFILES = ["core-v2", "passport-v1", "delegation-v1", "horizon-v1", "execution-v1"]
ISSUER, REGISTRY, DELEGATION, VERIFIER, APP = [strkey(16, bytes([i]) * 32) for i in range(1, 6)]
CERT, PASS, GRANT_ID, INFERENCE, ACTION, TX = [f"{i:02x}" * 32 for i in range(1, 7)]


def address(i):
    return contract_address(bytes([i]) * 32)


def data(**fields):
    raw = struct.pack(">III", 17, 1, len(fields))
    for key, value in sorted(fields.items()):
        raw += base64.b64decode(symbol(key))
        raw += struct.pack(">II", 3, value) if isinstance(value, int) else base64.b64decode(value)
    return base64.b64encode(raw).decode()


def event(i, contract, kind, key, value, subject=True):
    topics = [symbol(kind), bytes32(key)]
    if subject:
        topics.append(REAL_SUBJECT_TOPIC)
    return {"contractId": contract, "ledger": 10, "id": f"{10 << 32:019}-{i:010}",
            "type": "contract", "topic": topics, "value": value, "txHash": TX if i >= 6 else f"{i:064x}",
            "inSuccessfulContractCall": True, "debug": "do not export"}


def synthetic():
    refs = data(delegation=address(3), grant=bytes32(GRANT_ID), inference=bytes32(INFERENCE),
                issuer=address(1), passport=bytes32(PASS), policy=bytes32("ac" * 32),
                registry=address(2), verifier=address(4))
    positive = data(output=1, profile=bytes32("bc" * 32))
    return [
        event(1, ISSUER, "certified_v2", CERT, data()),
        event(2, REGISTRY, "passport_issued", PASS, data(controller=address(7), certificate=bytes32(CERT))),
        event(3, DELEGATION, "grant_issued", GRANT_ID, data(controller=address(7), passport=bytes32(PASS))),
        event(4, VERIFIER, "horizon_recorded", INFERENCE, positive),
        event(5, VERIFIER, "horizon_recorded", "ff" * 32, positive),  # same subject, unrelated
        event(6, VERIFIER, "horizon_consumed", INFERENCE, data(), False),
        event(7, DELEGATION, "review_submitted", GRANT_ID, data(action=bytes32(ACTION))),
        event(8, APP, "review_accepted_v1", ACTION, refs),
    ]


def lookup(config, contract=APP, **filters):
    url = "/v1/trace?" + urlencode(dict(network=TESTNET, contract=contract, **filters))
    return dispatch(config, url)[1]


def historical(root):
    entry = dict(contract=FIXTURE["contract"], events="delegation-v1", db=root / "old.db")
    with closing(sqlite3.connect(entry["db"])) as db, db:
        index = Indexer(db, entry["contract"], events=entry["events"])
        for row in FIXTURE["events"]:
            index._store(row)
        # Fixture bounds describe the recorded sample only. No fabricated tip.
        index.put("first", FIXTURE["events"][0]["ledger"])
        index.put("last", FIXTURE["events"][-1]["ledger"])
    return lookup(dict(network=TESTNET, contracts=[entry]), entry["contract"], key=GRANT)


class ReviewHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        entries = [dict(contract=addr, db=self.root / f"{i}.db", events=profile, start_ledger=10)
                   for i, (addr, profile) in enumerate(zip([ISSUER, REGISTRY, DELEGATION, VERIFIER, APP], PROFILES))]
        self.config = dict(network=TESTNET, contracts=entries)
        self.rpc = PartitionedRPC()
        self.rpc.events = synthetic()

    def ingest(self, window=11):
        self.assertTrue(sync(self.config, self.rpc, window=window, limit=2)["healthy"])
        return lookup(self.config, key=ACTION)

    def test_join_and_replay_duplicate_page(self):
        self.rpc.events.insert(2, self.rpc.events[1])
        report = self.ingest()
        self.assertEqual(report["application_action"], ACTION)
        for address, filters in [(DELEGATION, dict(key=GRANT_ID)), (VERIFIER, dict(key=INFERENCE)),
                                 (APP, dict(tx_hash=TX)), (DELEGATION, dict(tx_hash=TX))]:
            item = lookup(self.config, address, **filters)
            self.assertEqual(item["events"], report["events"])
            self.assertEqual(item["issues"], [])
            self.assertEqual(len(item["events"]), 7)
            self.assertFalse(item["authoritative"])
            self.assertEqual(item["live_authorization"], "unknown")
            self.assertNotIn("ff" * 32, json.dumps(item))
            self.assertNotIn("debug", json.dumps(item))
            self.assertNotIn(str(self.root), json.dumps(item))

    def test_historical_capture(self):
        item = historical(self.root)
        self.assertIsNone(item["application_action"])
        self.assertEqual([e["kind"] for e in item["events"]], ["grant_issued", "review_submitted"])
        self.assertEqual(item, json.loads((Path(__file__).parents[2] / "explorer/review-example.json").read_text()))

    def test_untrusted_and_ambiguous_requests(self):
        for params in ("", "network=x", "key=x&key=y", "key=x&unknown=", "key=" + ACTION + "&tx_hash=" + TX):
            with self.assertRaises(ValueError):
                dispatch(self.config, "/v1/trace?contract=" + APP + "&network=bad&" + params)
        with self.assertRaises(ValueError):
            lookup(self.config, strkey(16, bytes(32)), key=ACTION)

    def test_missing_and_wrong_transaction(self):
        self.rpc.events.pop(1)
        self.rpc.events[-2]["txHash"] = "ab" * 32
        item = self.ingest()
        self.assertIsNone(item["application_action"])
        self.assertIn("Missing passport_issued", item["issues"])
        self.assertIn("Execution transaction mismatch", item["issues"])

    def test_negative_and_mismatched_action(self):
        self.rpc.events[3]["value"] = data(output=0, profile=bytes32(CERT))
        self.rpc.events[6]["value"] = data(action=bytes32(CERT))
        item = self.ingest()
        self.assertIsNone(item["application_action"])
        self.assertIn("Inference was negative", item["issues"])
        self.assertIn("Action mismatch", item["issues"])

    def test_conflicting_action(self):
        self.rpc.events.append(dict(self.rpc.events[-1], id=f"{10 << 32:019}-0000000009", txHash="df" * 32))
        self.assertIsNone(self.ingest()["application_action"])
        self.assertIn("Conflicting application action", lookup(self.config, DELEGATION, key=GRANT_ID)["issues"])

    def test_gap_lag_and_missing_dependency(self):
        self.assertIsNone(self.ingest(window=1)["application_action"])
        self.rpc.oldest = 12
        self.assertFalse(sync(self.config, self.rpc)["healthy"])
        self.config["contracts"].pop(3)
        item = lookup(self.config, key=ACTION)
        self.assertIsNone(item["application_action"])
        self.assertIn("Missing pinned horizon-v1 dependency", item["issues"])
        self.assertIn("Coverage gap in execution-v1", item["issues"])

    def test_malformed_application_event(self):
        self.rpc.events[-1]["value"] = data(issuer=address(2))
        self.assertFalse(sync(self.config, self.rpc)["healthy"])
        self.assertFalse(lookup(self.config, key=ACTION)["events"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(historical(Path(directory)), indent=2))

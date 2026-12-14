"""Passport history discovery: synthetic event fixtures, never authorization."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from api import dispatch
from indexer import EVENT_PROFILES, Gap, Indexer, symbol
from test_indexer import CONTRACT, RPC
from test_indexer_v2 import REAL_SUBJECT, REAL_SUBJECT_TOPIC, bytes32, contract_address, CONTRACT_SUBJECT

PASSPORT = "ab" * 32
OTHER = "cd" * 32


def event(ledger, position, kind, passport=PASSPORT, subject=REAL_SUBJECT_TOPIC):
    return {
        "id": f"{ledger << 32:019}-{position:010}", "ledger": ledger,
        "type": "contract", "contractId": CONTRACT,
        "topic": [symbol(kind), bytes32(passport), subject],
        "value": "synthetic-event-data", "txHash": "ef" * 32,
        "inSuccessfulContractCall": True,
    }


class PassportHistory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "passport.db"
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT, events="passport-v1")
        self.rpc = RPC()
        self.rpc.events = [
            event(10, 1, "passport_issued"),
            event(10, 2, "passport_issued", OTHER, contract_address()),
            event(11, 1, "passport_revoked"),
        ]

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_profile_exact_topic_shapes(self):
        self.assertEqual(EVENT_PROFILES["passport-v1"], {
            "passport_issued": (3, 1, 2), "passport_revoked": (3, 1, 2)})
        status = self.idx.sync(self.rpc, 10, window=5)
        self.assertEqual(status["event_count"], 3)
        self.assertEqual(self.db.execute(
            "SELECT kind,certificate,subject FROM events ORDER BY id").fetchall(), [
                ("passport_issued", PASSPORT, REAL_SUBJECT),
                ("passport_issued", OTHER, CONTRACT_SUBJECT),
                ("passport_revoked", PASSPORT, REAL_SUBJECT)])
        request = next(p for m, p in self.rpc.calls if m == "getEvents")
        self.assertEqual(request["filters"][0]["contractIds"], [CONTRACT])
        self.assertEqual(request["filters"][0]["topics"], [
            [symbol("passport_issued"), "*", "*"],
            [symbol("passport_revoked"), "*", "*"]])

    def test_restart_preserves_history_and_profile(self):
        self.idx.sync(self.rpc, 10, window=1)
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT, events="passport-v1")
        self.assertEqual(self.idx.sync(self.rpc, window=5)["event_count"], 3)
        self.assertEqual(len(self.idx.history(certificate=PASSPORT, subject=REAL_SUBJECT)), 2)
        with self.assertRaises(ValueError):
            Indexer(self.db, CONTRACT, events="core-v2")
        with self.assertRaises(Gap):
            self.idx._store(dict(self.rpc.events[0], value="conflicting"))

    def test_malformed_topics_abort_window_without_checkpoint(self):
        good = self.rpc.events[0]
        invalid = [
            dict(event(10, 2, "passport_revoked"), topic=[symbol("passport_revoked"), bytes32(PASSPORT)]),
            event(10, 2, "passport_revoked", subject=bytes32(PASSPORT)),
            event(10, 2, "certified_v2"),
            dict(event(10, 2, "passport_issued"), contractId="C" + "B" * 55),
        ]
        for bad in invalid:
            with self.subTest(bad=bad):
                self.rpc.events = [good, bad]
                with self.assertRaises(RuntimeError):
                    self.idx.sync(self.rpc, 10, window=5)
                self.assertEqual(self.idx.status()["event_count"], 0)
                self.assertIsNone(self.idx.status()["indexed_through"])

    def test_failed_contract_events_are_not_indexed(self):
        self.rpc.events = [dict(self.rpc.events[0], inSuccessfulContractCall=False)]
        self.assertEqual(self.idx.sync(self.rpc, 10)["event_count"], 0)

    def test_read_api_filters_and_pagination_are_not_authority(self):
        self.idx.sync(self.rpc, 10, window=5)
        code, first = dispatch(self.db, f"/v1/events?key={PASSPORT}&subject={REAL_SUBJECT}&limit=1")
        self.assertEqual(code, 200)
        self.assertFalse(first["status"]["authoritative"])
        self.assertEqual(first["events"][0]["kind"], "passport_issued")
        code, second = dispatch(self.db, f"/v1/events?key={PASSPORT}&after={first['next_cursor']}")
        self.assertEqual(code, 200)
        self.assertEqual([e["kind"] for e in second["events"]], ["passport_revoked"])
        self.assertIsNone(second["next_cursor"])
        self.assertFalse(second["status"]["authoritative"])
        with self.assertRaises(ValueError):
            dispatch(self.db, "/v1/events?kind=certified_v2")


if __name__ == "__main__":
    unittest.main()

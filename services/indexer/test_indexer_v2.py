"""Core V2 and gate event profiles, schema migration and the v2 API surface (#21)."""
import base64
import json
import sqlite3
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

from api import connect_readonly, dispatch, server_for
from indexer import (
    EVENT_PROFILES, MAX_TOPIC_PATTERNS, TESTNET, Gap, Indexer, decode_address, strkey, symbol, topic_filters,
)
from test_indexer import CERT, CONTRACT, RPC, event as v1_event

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "testnet-observation.json").read_text())
# The recorded Certified event's subject topic, and the StrKey the docs record for that subject.
REAL_SUBJECT_TOPIC = FIXTURE["events"][0]["topic"][2]
REAL_SUBJECT = "GBZDITC2XBS3TYV5JSBPEH6BGU5FQLXGD6FB3XBSGCODSDMKAH3CN3RS"
ROUND = "34" * 32
ACTION = "56" * 32
CONTRACT_SUBJECT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"  # the all-zero contract hash


def bytes32(hex_value):
    return base64.b64encode(struct.pack(">II", 13, 32) + bytes.fromhex(hex_value)).decode()


def contract_address(raw32=b"\0" * 32):
    return base64.b64encode(struct.pack(">II", 18, 1) + raw32).decode()


def v2_event(ledger, number, kind, key=CERT, subject=REAL_SUBJECT_TOPIC, contract=CONTRACT):
    count, key_at, subject_at = {**EVENT_PROFILES["core-v2"], **EVENT_PROFILES["gate-v1"]}[kind]
    topics = [symbol(kind)] + [None] * (count - 1)
    topics[key_at] = bytes32(key)
    if subject_at is not None:
        topics[subject_at] = subject
    return {"id": f"{ledger << 32:019}-{number:010}", "ledger": ledger, "type": "contract",
            "contractId": contract, "topic": topics, "value": "raw-xdr", "txHash": "cd" * 32,
            "inSuccessfulContractCall": True}


class Encoding(unittest.TestCase):
    def test_account_subject_matches_recorded_testnet_strkey(self):
        self.assertEqual(decode_address(REAL_SUBJECT_TOPIC), REAL_SUBJECT)

    def test_contract_subject_matches_recorded_contract_id(self):
        # The fixture's instance ledger key embeds the contract hash of the recorded contract ID.
        instance = next(e for e in FIXTURE["storage"]["entries"] if e["kind"] == "instance")
        raw = base64.b64decode(instance["key"])
        self.assertEqual(decode_address(contract_address(raw[8:40])), FIXTURE["contract"])
        self.assertEqual(decode_address(contract_address()), CONTRACT_SUBJECT)

    def test_rejects_non_address_and_unsupported_address_kinds(self):
        for topic in (bytes32(CERT),                                                # bytes, not an address
                      base64.b64encode(struct.pack(">II", 18, 2) + b"\0" * 32).decode(),  # muxed/other kind
                      base64.b64encode(struct.pack(">III", 18, 0, 1) + b"\0" * 32).decode(),  # non-ed25519 key
                      contract_address()[:-4]):                                    # truncated
            with self.subTest(topic=topic), self.assertRaises((RuntimeError, ValueError)):
                decode_address(topic)

    def test_strkey_checksum(self):
        self.assertEqual(strkey(6 << 3, b"\0" * 32), "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")

    def test_core_v2_topic_names_are_the_contractevent_defaults(self):
        self.assertEqual(set(EVENT_PROFILES["core-v2"]), {
            "profile_admitted", "profile_disabled", "certified_v2", "revoked_v2", "policy_published",
            "challenge_created", "model_committed", "challenge_revealed", "challenge_closed", "challenge_certified"})
        self.assertEqual(symbol("certified_v2"), base64.b64encode(
            struct.pack(">II", 15, 12) + b"certified_v2").decode())

    def test_experimental_horizon_receipt_topic_shapes(self):
        self.assertEqual(EVENT_PROFILES["horizon-v1"], {
            "horizon_admitted": (2, 1, None),
            "horizon_recorded": (3, 1, 2),
            "horizon_consumed": (2, 1, None),
        })

    def test_filters_respect_rpc_limits_and_cover_every_kind(self):
        for profile, kinds in EVENT_PROFILES.items():
            chunks = topic_filters(profile)
            self.assertLessEqual(len(chunks), MAX_TOPIC_PATTERNS)
            self.assertTrue(all(1 <= len(chunk) <= MAX_TOPIC_PATTERNS for chunk in chunks))
            patterns = [pattern for chunk in chunks for pattern in chunk]
            self.assertEqual({p[0] for p in patterns}, {symbol(k) for k in kinds})
            for pattern in patterns:
                kind = next(k for k in kinds if symbol(k) == pattern[0])
                self.assertEqual(len(pattern), kinds[kind][0])


class CoreV2Sync(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "v2.db"
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT, events="core-v2")
        self.rpc = RPC()
        self.rpc.events = [
            v2_event(10, 1, "profile_admitted", key="aa" * 32),
            v2_event(10, 2, "certified_v2"),
            v2_event(11, 1, "challenge_created", key=ROUND),
            v2_event(11, 2, "model_committed", key=ROUND, subject=contract_address()),
            v2_event(12, 1, "challenge_certified", key=ROUND),
            v2_event(12, 2, "revoked_v2"),
        ]

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_indexes_every_kind_with_key_and_subject(self):
        status = self.idx.sync(self.rpc, 10, window=5)
        self.assertEqual(status["event_count"], 6)
        self.assertEqual(status["events"], "core-v2")
        rows = self.db.execute("SELECT kind,certificate,subject FROM events ORDER BY id").fetchall()
        self.assertEqual(rows, [
            ("profile_admitted", "aa" * 32, None),
            ("certified_v2", CERT, REAL_SUBJECT),
            ("challenge_created", ROUND, None),
            ("model_committed", ROUND, CONTRACT_SUBJECT),
            ("challenge_certified", ROUND, REAL_SUBJECT),
            ("revoked_v2", CERT, None),
        ])
        # The RPC request carries the split profile filters, all pinned to this contract.
        request = next(p for m, p in self.rpc.calls if m == "getEvents")
        self.assertEqual(len(request["filters"]), 2)
        self.assertTrue(all(f["contractIds"] == [CONTRACT] for f in request["filters"]))

    def test_history_filters_by_kind_subject_and_key(self):
        self.idx.sync(self.rpc, 10, window=5)
        self.assertEqual([e["topic"][0] for e in self.idx.history(subject=REAL_SUBJECT)],
                         [symbol("certified_v2"), symbol("challenge_certified")])
        self.assertEqual(len(self.idx.history(certificate=ROUND)), 3)
        self.assertEqual(len(self.idx.history(kind="revoked_v2")), 1)
        with self.assertRaises(ValueError):
            self.idx.history(kind="certified")  # a v1 kind is not part of this profile
        with self.assertRaises(ValueError):
            self.idx.history(subject="not-a-strkey")

    def test_v1_event_is_rejected_and_rolls_back(self):
        self.rpc.events.insert(1, v1_event(10, 3))
        with self.assertRaises(RuntimeError):
            self.idx.sync(self.rpc, 10, window=5)
        self.assertEqual(self.idx.status()["event_count"], 0)
        self.assertIsNone(self.idx.status()["indexed_through"])

    def test_malformed_events_roll_back(self):
        cases = {
            "missing subject topic": dict(v2_event(10, 3, "certified_v2"), topic=v2_event(10, 3, "certified_v2")["topic"][:2]),
            "extra topic": dict(v2_event(10, 3, "revoked_v2"), topic=v2_event(10, 3, "revoked_v2")["topic"] + [bytes32(CERT)]),
            "subject is not an address": v2_event(10, 3, "certified_v2", subject=bytes32(CERT)),
            "short identifier": dict(v2_event(10, 3, "revoked_v2"),
                                     topic=[symbol("revoked_v2"), base64.b64encode(struct.pack(">II", 13, 31) + b"\1" * 31).decode()]),
            "unknown event": dict(v2_event(10, 3, "revoked_v2"), topic=[symbol("challenge_opened"), bytes32(CERT)]),
        }
        for name, bad in cases.items():
            with self.subTest(name):
                self.rpc.events = [v2_event(10, 1, "certified_v2"), bad]
                with self.assertRaises(RuntimeError):
                    self.idx.sync(self.rpc, 10, window=5)
                self.assertEqual(self.idx.status()["event_count"], 0)

    def test_wrong_issuer_contract_is_rejected(self):
        other = "C" + "B" * 55
        self.rpc.events = [v2_event(10, 1, "certified_v2", contract=other)]
        with self.assertRaises(RuntimeError):
            self.idx.sync(self.rpc, 10, window=5)
        self.assertEqual(self.idx.status()["event_count"], 0)

    def test_failed_contract_call_events_are_skipped(self):
        self.rpc.events = [dict(v2_event(10, 1, "certified_v2"), inSuccessfulContractCall=False)]
        self.assertEqual(self.idx.sync(self.rpc, 10, window=5)["event_count"], 0)

    def test_restart_replay_is_deduplicated_and_conflicts_are_a_gap(self):
        self.idx.sync(self.rpc, 10, window=1)
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT, events="core-v2")
        # Replaying an already stored event identity is ignored.
        self.idx._store(self.rpc.events[0])
        self.assertEqual(self.idx.sync(self.rpc, window=5)["event_count"], 6)
        conflicting = dict(self.rpc.events[1], value="different-xdr")
        with self.assertRaises(Gap):
            with self.db:
                self.idx._store(conflicting)

    def test_profile_is_pinned_per_database(self):
        with self.assertRaises(ValueError):
            Indexer(self.db, CONTRACT, events="v1")
        with self.assertRaises(ValueError):
            Indexer(self.db, CONTRACT, events="unknown")


class GateSync(unittest.TestCase):
    def test_review_accepted_key_is_the_action_and_subject_is_first(self):
        with closing(sqlite3.connect(":memory:")) as db:
            idx = Indexer(db, CONTRACT, events="gate-v1")
            rpc = RPC()
            rpc.events = [v2_event(10, 1, "review_accepted", key=ACTION)]
            self.assertEqual(idx.sync(rpc, 10)["event_count"], 1)
            self.assertEqual(db.execute("SELECT kind,certificate,subject FROM events").fetchone(),
                             ("review_accepted", ACTION, REAL_SUBJECT))


class Migration(unittest.TestCase):
    def test_schema_1_database_migrates_in_place_and_keeps_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.db"
            with closing(sqlite3.connect(path)) as db:
                # The exact schema-1 layout written by the previous indexer.
                db.executescript("""
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE events (id TEXT PRIMARY KEY, ledger INTEGER NOT NULL, kind TEXT NOT NULL,
                        certificate TEXT NOT NULL, tx_hash TEXT NOT NULL, payload TEXT NOT NULL);
                    CREATE INDEX events_cert ON events(certificate,ledger,id);
                """)
                old = v1_event(10, 1)
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",
                           (old["id"], 10, "certified", CERT, old["txHash"], json.dumps(old)))
                db.executemany("INSERT INTO meta VALUES (?,?)", [("contract", CONTRACT), ("network", TESTNET),
                                                                ("schema", "1"), ("first", "10"), ("last", "10"),
                                                                ("hash", f"{10:064x}")])
                db.commit()
            with closing(connect_readonly(path)) as db:
                status, page = dispatch(db, f"/v1/events?key={CERT}")
                self.assertEqual(status, 200)
                self.assertEqual([(row["event"], row["subject"]) for row in page["events"]], [(old, None)])
                status, page = dispatch(db, f"/v1/events?key={CERT}&subject={REAL_SUBJECT}")
                self.assertEqual((status, page["events"], page["next_cursor"]), (200, [], None))
            with closing(sqlite3.connect(path)) as db:
                with self.assertRaises(ValueError):
                    Indexer(db, CONTRACT, events="core-v2")  # schema-1 data is v1 history
            with closing(sqlite3.connect(path)) as db:
                idx = Indexer(db, CONTRACT)
                self.assertEqual(idx.get("schema"), "3")
                self.assertEqual(idx.get("events"), "v1")
                self.assertEqual(idx.history(certificate=CERT)[0]["id"], old["id"])
                rpc = RPC()
                self.assertEqual(idx.sync(rpc, window=2)["indexed_through"], 12)

    def test_schema_2_replaces_key_index_and_preserves_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "schema-2.db"
            with closing(sqlite3.connect(path)) as db:
                idx = Indexer(db, CONTRACT)
                checkpoint = idx.sync(RPC(), 10)
                anchor = idx.get("hash")
                events = idx.history()
                db.executescript("""
                    DROP INDEX events_cert_id;
                    CREATE INDEX events_cert ON events(certificate,ledger,id);
                """)
            with closing(sqlite3.connect(path)) as db:
                idx = Indexer(db, CONTRACT)
                self.assertEqual(idx.get("schema"), "3")
                self.assertEqual(idx.status(), checkpoint)
                self.assertEqual(idx.get("hash"), anchor)
                self.assertEqual(idx.history(), events)
                indexes = {row[1] for row in db.execute("PRAGMA index_list(events)")}
                self.assertNotIn("events_cert", indexes)
                self.assertEqual([row[2] for row in db.execute("PRAGMA index_info(events_cert_id)")],
                                 ["certificate", "id"])


class V2API(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "v2.db"
        with closing(sqlite3.connect(self.path)) as db:
            idx = Indexer(db, CONTRACT, events="core-v2")
            rpc = RPC()
            rpc.events = [v2_event(10, 1, "certified_v2"), v2_event(10, 2, "challenge_created", key=ROUND),
                          v2_event(11, 1, "challenge_certified", key=ROUND)]
            idx.sync(rpc, 10)
        self.server = server_for(self.path, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def request(self, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.server.server_port}{path}", timeout=2) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def test_status_reports_profile_and_is_not_authoritative(self):
        code, body = self.request("/v1/status")
        self.assertEqual((code, body["events"], body["schema"], body["authoritative"]), (200, "core-v2", 3, False))

    def test_filters_and_pagination(self):
        code, body = self.request(f"/v1/events?subject={REAL_SUBJECT}&limit=1")
        self.assertEqual(code, 200)
        self.assertEqual([(e["kind"], e["subject"]) for e in body["events"]], [("certified_v2", REAL_SUBJECT)])
        code, body = self.request(f"/v1/events?subject={REAL_SUBJECT}&after={body['next_cursor']}")
        self.assertEqual([e["kind"] for e in body["events"]], ["challenge_certified"])
        self.assertIsNone(body["next_cursor"])
        code, body = self.request(f"/v1/events?key={ROUND}&kind=challenge_created")
        self.assertEqual([(e["key"], e["certificate"]) for e in body["events"]], [(ROUND, ROUND)])
        created = body["events"][0]["id"]
        code, body = self.request(f"/v1/events?key={ROUND}&subject={REAL_SUBJECT}"
                                  f"&kind=challenge_certified&after={created}&limit=1")
        self.assertEqual((code, body["next_cursor"]), (200, None))
        self.assertEqual([e["kind"] for e in body["events"]], ["challenge_certified"])

    def test_rejects_invalid_filters(self):
        for query in ("kind=certified", f"key={CERT}&certificate={CERT}", "subject=GBAD", "limit=0",
                      "limit=501", "limit=abc", "subject=x&subject=y", "unknown=1"):
            with self.subTest(query):
                self.assertEqual(self.request(f"/v1/events?{query}")[0], 400)

    def test_health_and_openapi(self):
        code, body = self.request("/v1/health")
        self.assertEqual((code, body["healthy"], body["authoritative"]), (200, True, False))
        code, spec = self.request("/v1/openapi.json")
        self.assertEqual(code, 200)
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertIn("/v1/events", spec["paths"])
        self.assertEqual(self.request("/v1/health?x=1")[0], 400)

    def test_health_reports_a_recorded_gap(self):
        with closing(sqlite3.connect(self.path)) as db:
            with db:
                db.execute("INSERT INTO meta VALUES ('gap','Checkpoint outside RPC retention')")
        code, body = self.request("/v1/health")
        self.assertEqual((code, body["healthy"], body["gap"]), (503, False, "Checkpoint outside RPC retention"))


if __name__ == "__main__":
    unittest.main()

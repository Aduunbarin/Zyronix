"""Transaction result lookups for events that arrive without a success flag. Synthetic RPC only."""
import io
import json
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import closing
from pathlib import Path
from unittest import mock

from indexer import Indexer, TESTNET, read_result, rpc_client
from multi import dispatch, sync
from test_indexer import CONTRACT, RPC, CERT, event as v1_event
from test_multi import PartitionedRPC
from test_review_trace import ACTION, APP, DELEGATION, GRANT_ID, ISSUER, PROFILES, REGISTRY, TX, VERIFIER, lookup, synthetic

UNCONFIRMED = "RPC omitted call success. Check the transaction result separately"
CONFLICT = "Event flag conflicts with transaction lookup"


def reply(tx_hash, status="SUCCESS", ledger=10, tip=20):
    return {"status": status, "txHash": tx_hash, "ledger": ledger, "latestLedger": tip}


class LookupRPC(PartitionedRPC):
    """`answers` maps a hash to a reply, an exception or a callable; others succeed."""

    def __init__(self, flags=False):
        super().__init__()
        self.events = synthetic()
        if not flags:
            for row in self.events:
                del row["inSuccessfulContractCall"]
        self.answers, self.asked = {}, []

    def __call__(self, method, params=None):
        if method != "getTransaction":
            return super().__call__(method, params)
        tx_hash = params["hash"]
        self.asked.append(tx_hash)
        answer = self.answers.get(tx_hash, reply(tx_hash))
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        entries = [dict(contract=addr, db=self.root / f"{i}.db", events=profile, start_ledger=10)
                   for i, (addr, profile) in enumerate(zip([ISSUER, REGISTRY, DELEGATION, VERIFIER, APP], PROFILES))]
        self.config = dict(network=TESTNET, contracts=entries)
        self.rpc = LookupRPC()

    def ingest(self, **options):
        result = sync(self.config, self.rpc, window=11, **options)
        self.assertTrue(result["healthy"])
        return result

    def stored(self, index):
        with closing(sqlite3.connect(self.config["contracts"][index]["db"])) as db:
            return db.execute("SELECT tx_hash,status,ledger,observed_latest FROM tx_results ORDER BY attempt").fetchall()

    def withheld(self, *issues):
        report = lookup(self.config, key=ACTION)
        self.assertIsNone(report["application_action"])
        for issue in issues:
            self.assertIn(issue, report["issues"])
        return report


class Confirmation(Base):
    def test_success_joins_and_names_its_source(self):
        result = self.ingest()
        self.assertEqual(result["contracts"][4]["lookups"], {"success": 1, "failed": 0, "unknown": 0, "unresolved": 0})
        self.assertEqual(self.stored(4), [(TX, "SUCCESS", 10, 20)])
        report = lookup(self.config, key=ACTION)
        self.assertEqual((report["application_action"], report["issues"]), (ACTION, []))
        self.assertEqual({row["success_source"] for row in report["events"]}, {"transaction_lookup"})
        self.assertFalse(any("call_status" in row for row in report["events"]))
        self.assertEqual((report["authoritative"], report["live_authorization"]), (False, "unknown"))

    def test_flagged_events_are_not_looked_up(self):
        self.rpc = LookupRPC(flags=True)
        self.ingest()
        self.assertEqual(self.rpc.asked, [])
        report = lookup(self.config, key=ACTION)
        self.assertEqual(report["application_action"], ACTION)
        self.assertEqual({row["success_source"] for row in report["events"]}, {"event_flag"})

    def test_disabled_lookups_leave_success_unknown(self):
        self.ingest(lookups=0)
        self.assertEqual(self.rpc.asked, [])
        self.withheld(UNCONFIRMED)
        for invalid in (-1, 101):
            with self.assertRaises(ValueError):
                sync(self.config, self.rpc, lookups=invalid)

    def test_failed_never_yields_acceptance(self):
        self.rpc.answers[TX] = reply(TX, "FAILED")
        self.ingest()
        report = self.withheld("Failed event excluded")
        self.assertNotIn(TX, [row["tx_hash"] for row in report["events"]])
        asked = self.rpc.asked.count(TX)
        sync(self.config, self.rpc)
        self.assertEqual(self.rpc.asked.count(TX), asked, "a final result is not requested again")

    def test_unusable_replies_stay_unknown(self):
        cases = {
            "not found": {"status": "NOT_FOUND", "txHash": TX, "latestLedger": 20},
            "wrong hash": reply("ee" * 32),
            "missing hash": {"status": "SUCCESS", "ledger": 10, "latestLedger": 20},
            "unknown status": reply(TX, "PENDING"),
            "string ledger": reply(TX, ledger="10"),
            "boolean ledger": reply(TX, ledger=True),
            "ledger beyond tip": reply(TX, ledger=21),
            "missing tip": {"status": "SUCCESS", "txHash": TX, "ledger": 10},
            "not an object": ["SUCCESS"],
            "rpc error": RuntimeError("synthetic"),
            "invalid JSON": json.JSONDecodeError("synthetic", "", 0),
        }
        for name, answer in cases.items():
            with self.subTest(name):
                self.setUp()
                self.rpc.answers[TX] = answer
                self.ingest()
                self.withheld(UNCONFIRMED)
                expected = "NOT_FOUND" if name == "not found" else "UNKNOWN"
                self.assertEqual(self.stored(4)[0][:3], (TX, expected, None))
                # A later good reply resolves it.
                self.rpc.answers.clear()
                self.ingest()
                self.assertEqual(lookup(self.config, key=ACTION)["application_action"], ACTION)

    def test_wrong_ledger_is_reported_and_retried(self):
        self.rpc.answers[TX] = reply(TX, ledger=11)
        self.ingest()
        self.withheld("Transaction lookup ledger disagrees with the event", UNCONFIRMED)
        self.assertEqual(self.stored(4), [(TX, "SUCCESS", 11, 20)])
        del self.rpc.answers[TX]
        self.ingest()
        self.assertEqual(lookup(self.config, key=ACTION)["application_action"], ACTION)

    def test_timeout_keeps_event_checkpoints_and_stops_that_pass(self):
        for failure in (TimeoutError("synthetic"), urllib.error.URLError("synthetic")):
            with self.subTest(failure=type(failure).__name__):
                self.setUp()
                self.rpc.answers = {tx: failure for tx in [TX, *[f"{i:064x}" for i in range(1, 6)]]}
                result = self.ingest()
                self.assertEqual([row["status"]["indexed_through"] for row in result["contracts"]], [20] * 5)
                self.assertEqual(len(self.rpc.asked), 5, "one failed request per contract, not one per hash")
                self.withheld(UNCONFIRMED)

    def test_bounded_calls_resume_after_restart(self):
        # The verifier holds three transactions. Its first one never resolves.
        first = f"{4:064x}"
        self.rpc.answers[first] = {"status": "NOT_FOUND", "txHash": first, "latestLedger": 20}
        asked = []
        for _ in range(3):
            self.rpc.asked = []
            row = self.ingest(lookups=1)["contracts"][3]
            asked.extend(tx for tx in self.rpc.asked if tx in (first, f"{5:064x}", TX))
        verifier = [tx for tx, *_ in self.stored(3)]
        self.assertEqual(sorted(verifier), sorted([first, f"{5:064x}", TX]))
        self.assertEqual(row["lookups"]["unresolved"], 1)
        self.rpc.asked = []
        self.ingest(lookups=1)
        self.assertEqual(self.rpc.asked, [first], "retried once every other hash was tried")


class NonObjectBodies(Base):
    def test_bad_body_stays_unknown_and_later_contracts_continue(self):
        """Through the real rpc_client: valid JSON that is not an object."""
        for body in (b"[]", b"null", b'"x"'):
            with self.subTest(body=body):
                self.setUp()
                # The first contract's only lookup gets the bad body.
                bad = f"{1:064x}"

                def urlopen(request, timeout, body=body, bad=bad):
                    sent = json.loads(request.data)
                    if sent["method"] == "getTransaction" and sent["params"]["hash"] == bad:
                        return io.BytesIO(body)
                    result = self.rpc(sent["method"], sent["params"])
                    return io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode())

                with mock.patch("urllib.request.urlopen", side_effect=urlopen):
                    client = rpc_client("http://rpc.invalid")
                    with self.assertRaisesRegex(RuntimeError, "invalid response"):
                        client("getTransaction", {"hash": bad})
                    result = sync(self.config, client, window=11)
                self.assertTrue(result["healthy"])
                self.assertEqual([row["status"]["indexed_through"] for row in result["contracts"]], [20] * 5)
                self.assertFalse(any("lookup_error" in row for row in result["contracts"]))
                self.assertEqual(self.stored(0), [(bad, "UNKNOWN", None, None)])
                self.assertEqual([row["lookups"]["success"] for row in result["contracts"][1:]], [1, 2, 3, 1])


class Conflicts(Base):
    def second_event(self, flag):
        """Another application event in the same transaction, carrying an explicit flag."""
        accepted = self.rpc.events[-1]
        self.rpc.events.append(dict(accepted, id=f"{10 << 32:019}-0000000009", inSuccessfulContractCall=flag,
                                    topic=[accepted["topic"][0], synthetic()[0]["topic"][1], accepted["topic"][2]]))

    def test_true_flag_against_failed_lookup(self):
        self.second_event(True)
        self.rpc.answers[TX] = reply(TX, "FAILED")
        self.ingest()
        report = lookup(self.config, tx_hash=TX)
        self.assertIsNone(report["application_action"])
        self.assertIn(CONFLICT, report["issues"])

    def test_false_flag_against_successful_lookup(self):
        self.second_event(False)
        self.ingest()
        self.withheld(CONFLICT)

    def test_conflict_across_contracts(self):
        next(row for row in self.rpc.events if row["contractId"] == DELEGATION and row["txHash"] == TX)[
            "inSuccessfulContractCall"] = True
        self.rpc.answers[TX] = reply(TX, "FAILED")
        self.ingest()
        report = lookup(self.config, DELEGATION, key=GRANT_ID)
        self.assertIsNone(report["application_action"])
        self.assertIn(CONFLICT, report["issues"])

    def test_indexes_that_observed_different_results(self):
        self.ingest()
        with closing(sqlite3.connect(self.config["contracts"][3]["db"])) as db, db:
            db.execute("UPDATE tx_results SET status='FAILED' WHERE tx_hash=?", (TX,))
        self.withheld("Transaction lookups disagree")


class ReadResult(unittest.TestCase):
    def test_only_the_requested_hash_with_a_tip(self):
        self.assertEqual(read_result(reply(TX), TX), ("SUCCESS", 10, 20))
        self.assertEqual(read_result(reply(TX, "FAILED"), TX), ("FAILED", 10, 20))
        self.assertEqual(read_result(reply(TX), "00" * 32), ("UNKNOWN", None, None))


class Migration(unittest.TestCase):
    def old_database(self, path, schema):
        """Layouts written before result lookups existed, holding one unflagged event."""
        row = v1_event(10, 1)
        del row["inSuccessfulContractCall"]
        extra = ", subject TEXT, passport TEXT, controller TEXT, action TEXT" if schema == "3" else ""
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("CREATE TABLE events (id TEXT PRIMARY KEY, ledger INTEGER NOT NULL, kind TEXT NOT NULL, "
                       f"certificate TEXT NOT NULL, tx_hash TEXT NOT NULL, payload TEXT NOT NULL{extra})")
            db.execute("INSERT INTO events (id,ledger,kind,certificate,tx_hash,payload) VALUES (?,?,?,?,?,?)",
                       (row["id"], 10, "certified", CERT, row["txHash"], json.dumps(row)))
            meta = [("contract", CONTRACT), ("network", TESTNET), ("schema", schema), ("first", "10"),
                    ("last", "10"), ("hash", f"{10:064x}")]
            if schema == "3":
                meta.append(("events", "v1"))
            db.executemany("INSERT INTO meta VALUES (?,?)", meta)
        return row

    def test_old_databases_serve_unmigrated_then_gain_lookups(self):
        for schema in ("1", "3"):
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "old.db"
                row = self.old_database(path, schema)
                config = dict(network=TESTNET, contracts=[dict(contract=CONTRACT, events="v1", db=path,
                                                                start_ledger=10)])
                url = f"/v1/events?key={CERT}"
                page = dispatch(config, url)[1]["events"]
                self.assertEqual([item["event"] for item in page], [row])
                self.assertNotIn("transaction_result", page[0])

                calls = []
                base = RPC()
                base.events = []

                def rpc(method, params=None):
                    if method != "getTransaction":
                        return base(method, params)
                    calls.append(params["hash"])
                    return reply(params["hash"])

                self.assertEqual(sync(config, rpc)["contracts"][0]["lookups"]["success"], 1)
                self.assertEqual(calls, [row["txHash"]])
                with closing(sqlite3.connect(path)) as db:
                    index = Indexer(db, CONTRACT)
                    self.assertEqual(index.history(), [row])
                    self.assertEqual(index.status()["first_ledger"], 10)
                page = dispatch(config, url)[1]["events"]
                self.assertEqual(page[0]["transaction_result"],
                                 {"status": "SUCCESS", "ledger": 10, "observed_latest": 20})

    def test_serving_makes_no_network_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.db"
            self.old_database(path, "3")
            config = dict(network=TESTNET, contracts=[dict(contract=CONTRACT, events="v1", db=path)])
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network request")):
                for url in (f"/v1/events?key={CERT}",
                            f"/v1/trace?network=Test+SDF+Network+%3B+September+2015&contract={CONTRACT}&key={CERT}"):
                    self.assertEqual(dispatch(config, url)[0], 200)


if __name__ == "__main__":
    unittest.main()

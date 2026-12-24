"""Replay the signed composite review from a separate RPC getEvents capture."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from indexer import Indexer, TESTNET
from test_indexer import RPC
from test_review_trace import lookup

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = json.loads((Path(__file__).parent / "fixtures/verified-review-testnet-events.json").read_text())
RUN = json.loads((ROOT / "docs/deployments/verified-review-testnet.json").read_text())
# Real getTransaction statuses, captured read-only: hash, status and ledger.
RESULTS = {row["hash"]: row for row in json.loads(
    (Path(__file__).parent / "fixtures/verified-review-testnet-transactions.json").read_text())["transactions"]}
CONFIG = RUN["trust"]["config"]
APP = RUN["trust"]["application"]
PINS = {APP: "execution-v1", CONFIG["verifier"]["address"]: "horizon-v1",
        CONFIG["delegation"]["address"]: "delegation-v1", CONFIG["registry"]["address"]: "passport-v1",
        CONFIG["issuer"]["address"]: "core-v2"}
UNCONFIRMED = "RPC omitted call success. Check the transaction result separately"


class ResultRPC(RPC):
    def __init__(self, results):
        super().__init__()
        self.results = results

    def __call__(self, method, params=None):
        if method != "getTransaction":
            return super().__call__(method, params)
        row = self.results.get(params["hash"])
        found = {"status": row["status"], "ledger": row["ledger"]} if row else {"status": "NOT_FOUND"}
        return found | {"txHash": params["hash"], "latestLedger": self.latest}


def replay(root, confirmed=False, omit=(), results=None):
    """The capture has no success flag. `confirmed` simulates an RPC that supplies it;
    `results` answers transaction lookups, as a later sync does."""
    ledgers = [tx["ledger"] for tx in RUN["transactions"].values()]
    contracts = []
    for contract, profile in PINS.items():
        entry = dict(contract=contract, events=profile, db=root / f"{profile}.db")
        rpc = ResultRPC(results or {})
        rpc.oldest, rpc.latest = min(ledgers), max(ledgers)
        rpc.events = [event | ({"inSuccessfulContractCall": True} if confirmed else {})
                      for event in CAPTURE["events"] if event["contractId"] == contract and event["id"] not in omit]
        with closing(sqlite3.connect(entry["db"])) as db:
            index = Indexer(db, contract, events=profile)
            index.sync(rpc, rpc.oldest, window=rpc.latest - rpc.oldest + 1, limit=7)
            if results is not None:
                index.confirm(rpc)
            with db:
                # The fixture cannot establish a current RPC tip.
                db.execute("DELETE FROM meta WHERE key='observed_latest'")
        contracts.append(entry)
    return dict(network=TESTNET, contracts=contracts)


def example(root):
    return lookup(replay(root, results=RESULTS), APP, key=RUN["requests"]["accepted"]["action"])


class VerifiedReviewEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.accepted = RUN["requests"]["accepted"]

    def test_capture_covers_only_recorded_successful_transactions(self):
        by_hash = {tx["hash"]: name for name, tx in RUN["transactions"].items()}
        names = {by_hash[event["txHash"]] for event in CAPTURE["events"]}
        self.assertNotIn("execute_rolled_back", names)
        self.assertLessEqual({"execute", "consume_direct", "grant_revoke", "revoke_passport", "revoke_certificate"}, names)
        self.assertEqual({event["contractId"] for event in CAPTURE["events"]}, set(PINS))

    def test_captured_results_match_the_signed_receipt(self):
        recorded = {tx["hash"]: (tx["status"], tx["ledger"]) for tx in RUN["transactions"].values()}
        for tx_hash, row in RESULTS.items():
            self.assertEqual(set(row), {"hash", "status", "ledger"})
            self.assertEqual((row["status"], row["ledger"]), recorded[tx_hash])

    def test_transaction_lookups_establish_the_signed_acceptance(self):
        report = example(self.root)
        self.assertEqual(report, json.loads((ROOT / "explorer/composite-example.json").read_text()))
        self.assertEqual((report["application_action"], report["issues"]), (self.accepted["action"], []))
        self.assertEqual({row["success_source"] for row in report["events"]}, {"transaction_lookup"})
        self.assertFalse(report["authoritative"])
        self.assertEqual(report["live_authorization"], "unknown")

    def test_any_unresolved_or_failed_result_withholds_acceptance(self):
        needed = {row["tx_hash"] for row in example(self.root)["events"]}
        failed = RESULTS[RUN["transactions"]["execute_rolled_back"]["hash"]]
        self.assertEqual(failed["status"], "FAILED")
        for tx_hash in needed:
            for name, results in (("unresolved", {k: v for k, v in RESULTS.items() if k != tx_hash}),
                                  ("failed", RESULTS | {tx_hash: RESULTS[tx_hash] | {"status": "FAILED"}})):
                with self.subTest(name, tx=tx_hash), tempfile.TemporaryDirectory() as tmp:
                    report = lookup(replay(Path(tmp), results=results), APP, key=self.accepted["action"])
                    self.assertIsNone(report["application_action"])

    def test_signed_history_links_every_contract_without_claiming_success(self):
        report = lookup(replay(self.root), APP, key=self.accepted["action"])
        self.assertEqual(report["issues"], [UNCONFIRMED])
        self.assertIsNone(report["application_action"])
        self.assertFalse(report["authoritative"])
        self.assertEqual(report["live_authorization"], "unknown")
        self.assertEqual({row["profile"] for row in report["events"]}, set(PINS.values()))
        executed = [row["kind"] for row in report["events"]
                    if row["tx_hash"] == RUN["transactions"]["execute"]["hash"]]
        self.assertEqual(executed, ["horizon_consumed", "review_submitted", "review_accepted_v1"])

    def test_acceptance_joins_from_any_side_once_call_success_is_reported(self):
        config = replay(self.root, confirmed=True)
        action = self.accepted["action"]
        for contract, key in ((APP, action), (CONFIG["verifier"]["address"], self.accepted["inference"]["receipt"]),
                              (CONFIG["delegation"]["address"], self.accepted["grants"]["main"]["id"])):
            report = lookup(config, contract, key=key)
            self.assertEqual((report["application_action"], report["issues"]), (action, []))
        report = lookup(config, APP, tx_hash=RUN["transactions"]["execute"]["hash"])
        self.assertEqual(report["application_action"], action)

    def test_direct_consumption_failure_and_withdrawal_never_become_acceptance(self):
        config = replay(self.root, confirmed=True)
        direct = RUN["requests"]["direct"]
        spent = lookup(config, CONFIG["verifier"]["address"], key=direct["inference"]["receipt"])
        self.assertIsNone(spent["application_action"])
        self.assertEqual([row["kind"] for row in spent["events"]], ["horizon_recorded", "horizon_consumed"])
        withdrawn = lookup(config, CONFIG["delegation"]["address"], key=self.accepted["grants"]["withdrawn"]["id"])
        self.assertIsNone(withdrawn["application_action"])
        self.assertEqual([row["kind"] for row in withdrawn["events"]], ["grant_issued", "grant_revoked"])
        failed = lookup(config, APP, tx_hash=RUN["transactions"]["execute_rolled_back"]["hash"])
        self.assertEqual((failed["application_action"], failed["events"]), (None, []))

    def test_any_missing_dependency_event_withholds_acceptance(self):
        report = lookup(replay(self.root, confirmed=True), APP, key=self.accepted["action"])
        needed = {"certified_v2", "passport_issued", "grant_issued", "horizon_recorded", "horizon_consumed", "review_submitted"}
        rows = [row for row in report["events"] if row["kind"] in needed]
        self.assertEqual({row["kind"] for row in rows}, needed)
        for row in rows:
            with self.subTest(row["kind"]), tempfile.TemporaryDirectory() as tmp:
                partial = lookup(replay(Path(tmp), confirmed=True, omit={row["id"]}), APP, key=self.accepted["action"])
                self.assertIsNone(partial["application_action"])
                self.assertIn("Missing " + row["kind"], partial["issues"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(example(Path(directory)), indent=2))

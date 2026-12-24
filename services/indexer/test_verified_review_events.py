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
CONFIG = RUN["trust"]["config"]
APP = RUN["trust"]["application"]
PINS = {APP: "execution-v1", CONFIG["verifier"]["address"]: "horizon-v1",
        CONFIG["delegation"]["address"]: "delegation-v1", CONFIG["registry"]["address"]: "passport-v1",
        CONFIG["issuer"]["address"]: "core-v2"}
UNCONFIRMED = "RPC omitted call success. Check the transaction result separately"


def replay(root, confirmed=False, omit=()):
    """The capture has no success flag. `confirmed` simulates an RPC that supplies it."""
    ledgers = [tx["ledger"] for tx in RUN["transactions"].values()]
    contracts = []
    for contract, profile in PINS.items():
        entry = dict(contract=contract, events=profile, db=root / f"{profile}.db")
        rpc = RPC()
        rpc.oldest, rpc.latest = min(ledgers), max(ledgers)
        rpc.events = [event | ({"inSuccessfulContractCall": True} if confirmed else {})
                      for event in CAPTURE["events"] if event["contractId"] == contract and event["id"] not in omit]
        with closing(sqlite3.connect(entry["db"])) as db:
            Indexer(db, contract, events=profile).sync(rpc, rpc.oldest, window=rpc.latest - rpc.oldest + 1, limit=7)
            with db:
                # The fixture cannot establish a current RPC tip.
                db.execute("DELETE FROM meta WHERE key='observed_latest'")
        contracts.append(entry)
    return dict(network=TESTNET, contracts=contracts)


def example(root):
    return lookup(replay(root), APP, key=RUN["requests"]["accepted"]["action"])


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

    def test_signed_history_links_every_contract_without_claiming_success(self):
        report = example(self.root)
        self.assertEqual(report, json.loads((ROOT / "explorer/composite-example.json").read_text()))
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

"""Cross-check the signed Horizon exercise against a separate RPC getEvents capture."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from indexer import Indexer, TESTNET, event_fields
from test_indexer import RPC
from test_review_trace import lookup

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = json.loads((Path(__file__).parent / "fixtures/horizon-testnet-events.json").read_text())
RUN = json.loads((ROOT / "docs/deployments/horizon-testnet.json").read_text())
VERIFIER = RUN["trust"]["verifier"]


def replay(root):
    entry = dict(contract=VERIFIER, events="horizon-v1", db=root / "horizon.db")
    first, last = RUN["transactions"]["admit"]["ledger"], RUN["transactions"]["disable"]["ledger"]
    rpc = RPC()
    rpc.oldest, rpc.latest = first, last
    rpc.events = CAPTURE["events"]
    with closing(sqlite3.connect(entry["db"])) as db:
        index = Indexer(db, VERIFIER, events=entry["events"])
        index.sync(rpc, first, window=last-first+1, limit=3)
        rows = db.execute("SELECT kind,certificate,subject,tx_hash,ledger,payload FROM events ORDER BY id").fetchall()
        # The fixture only observes matching events within these bounds.
        # A replay cannot establish a current RPC tip.
        with db:
            db.execute("DELETE FROM meta WHERE key='observed_latest'")
    return dict(network=TESTNET, contracts=[entry]), rows


def example(root):
    config, _ = replay(root)
    return lookup(config, VERIFIER, key=RUN["requests"]["accepted"]["receipt"])


class HorizonEvents(unittest.TestCase):
    def test_public_ids_ledgers_decisions_and_consumption(self):
        self.assertTrue(RUN["completed"])
        self.assertEqual(RUN["network"], TESTNET)
        self.assertEqual(CAPTURE["contract"], VERIFIER)
        expected = {"admit", "consume"} | {k for k in RUN["transactions"] if k.startswith("record_")}
        with tempfile.TemporaryDirectory() as tmp:
            config, rows = replay(Path(tmp))
            self.assertEqual(len(rows), len(expected))
            by_hash = {RUN["transactions"][name]["hash"]: name for name in expected}
            for kind, ref, actor, tx, ledger, payload in rows:
                name = by_hash.pop(tx)
                self.assertEqual(ledger, RUN["transactions"][name]["ledger"])
                if name == "admit":
                    self.assertEqual((kind, ref), ("horizon_admitted", RUN["trust"]["profile"]))
                elif name == "consume":
                    self.assertEqual((kind, ref), ("horizon_consumed", RUN["requests"]["accepted"]["receipt"]))
                else:
                    request = RUN["requests"][name.removeprefix("record_")]
                    self.assertEqual((kind, actor, ref), ("horizon_recorded", RUN["subject"], request["receipt"]))
                    self.assertEqual(event_fields(kind, json.loads(payload)["value"]),
                                     {"output": request["output"], "profile": RUN["trust"]["profile"]})
            self.assertFalse(by_hash)
            zero = lookup(config, VERIFIER, key=RUN["requests"]["zero"]["receipt"])
            self.assertIsNone(zero["application_action"])
            self.assertEqual(zero["events"][0]["fields"]["output"], 0)

    def test_exported_inference_history_is_not_application_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = example(Path(tmp))
        self.assertEqual(report, json.loads((ROOT / "explorer/inference-example.json").read_text()))
        self.assertEqual([row["kind"] for row in report["events"]], ["horizon_recorded", "horizon_consumed"])
        self.assertIsNone(report["application_action"])
        self.assertFalse(report["authoritative"])
        self.assertEqual(report["live_authorization"], "unknown")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(example(Path(directory)), indent=2))

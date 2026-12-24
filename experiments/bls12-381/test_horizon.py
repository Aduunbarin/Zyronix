import copy
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import sqlite3
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

import horizon
import poseidon
from verify import curve_order, load, verify

FIXTURES = Path(__file__).parent / "fixtures"


class HorizonTests(unittest.TestCase):
    relation, folder, table, evidence = horizon.RELATION, FIXTURES / "horizon-v1", "horizon_v1", 4013

    def setUp(self):
        self.request = load(self.folder / "request1.json")
        self.vector = load(self.folder / "vector1.json")

    def verify(self, vector):
        return horizon.verify(vector, self.relation)

    def test_other_relation_is_rejected(self):
        """Both relations have six-point keys, so only the caller's expectation separates them."""
        other = next(name for name in horizon.RELATIONS if name != self.relation)
        with self.assertRaises(ValueError):
            horizon.verify(self.vector, other)
        self.assertNotEqual(horizon.digest_key(self.vector["key"], self.relation),
                            horizon.digest_key(self.vector["key"], other))
        relabelled = {**self.vector, "relation": other}
        request = {**self.request, "relation": other}
        self.assertNotEqual(horizon.context(request), horizon.context(self.request))
        with TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            horizon.decide(relabelled, request, Path(tmp) / "decisions.db")
        with self.assertRaises(ValueError):
            horizon.context({**self.request, "relation": "horizon4-signed"})

    def test_evidence_matches_independent_poseidon(self):
        for output in (0, 1):
            claim = load(self.folder / f"vector{output}.json")["inference"]
            values = [int(claim[k], 16) for k in ("model_commitment", "input_commitment", "context")]
            digest = poseidon.hash_fields(self.evidence, [*values, claim["output"]])
            self.assertEqual(f"{digest:064x}", claim["evidence"])

    def test_pairing_and_mutations(self):
        start = perf_counter()
        self.assertTrue(self.verify(self.vector))
        print(f"py_ecc verification {perf_counter() - start:.4f} seconds")
        for field in ("model_commitment", "input_commitment", "context", "output", "evidence"):
            bad = copy.deepcopy(self.vector)
            claim = bad["inference"]
            if field == "output":
                claim[field] ^= 1
            else:
                claim[field] = f"{int(claim[field], 16) ^ 1:064x}"
            self.assertFalse(self.verify(bad), field)
        with self.assertRaises(ValueError):
            verify(self.vector, "atlas16-bls12-381-threshold-v1")

    def test_malformed(self):
        for field, value in (("output", True), ("output", 2), ("output", 1.0),
                             ("threshold", 1), ("context", "01" + "00" * 31),
                             ("input_commitment", f"{curve_order:064x}")):
            bad = copy.deepcopy(self.vector)
            bad["inference"][field] = value
            with self.assertRaises(ValueError):
                self.verify(bad)
        bad = copy.deepcopy(self.vector)
        bad["relation"] = "atlas16-bls12-381-threshold-v1"
        with self.assertRaises(ValueError):
            self.verify(bad)

    def test_ephemeral_replay_state_denied(self):
        for database in ("", ":memory:"):
            with self.assertRaisesRegex(ValueError, "persistent replay database"):
                horizon.decide(self.vector, self.request, database)

    def test_concurrent_consumers_share_one_nonce(self):
        with TemporaryDirectory() as tmp:
            db = Path(tmp) / "decisions.db"
            start = Barrier(2)

            def consume():
                start.wait(timeout=10)
                try:
                    return horizon.decide(self.vector, self.request, db)["accepted"]
                except sqlite3.IntegrityError:
                    return False

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(consume) for _ in range(2)]
                self.assertCountEqual([r.result() for r in results], [True, False])
            conn = sqlite3.connect(db)
            try:
                self.assertEqual(conn.execute(f"SELECT output FROM {self.table}").fetchall(), [(1,)])
            finally:
                conn.close()

    def test_admission_and_atomic_consumption(self):
        with TemporaryDirectory(dir=".") as tmp:
            db = Path(tmp) / "decisions.db"
            for field in self.request:
                bad = self.request.copy()
                bad[field] = "ab" * 32
                with self.assertRaises(ValueError, msg=field):
                    horizon.decide(self.vector, bad, db)
            bad = copy.deepcopy(self.vector)
            bad["inference"]["output"] = 0
            with self.assertRaises(ValueError):
                horizon.decide(bad, self.request, db)
            self.assertFalse(db.exists())
            for output in (1, 0):
                request = load(self.folder / f"request{output}.json")
                vector = load(self.folder / f"vector{output}.json")
                self.assertEqual(horizon.decide(vector, request, db)["accepted"], bool(output))
                with self.assertRaises(sqlite3.IntegrityError):
                    horizon.decide(vector, request, db)
            conn = sqlite3.connect(db)
            try:
                self.assertEqual(conn.execute(f"SELECT output FROM {self.table} ORDER BY output").fetchall(),
                                 [(0,), (1,)])
            finally:
                conn.close()


class SignedHorizonTests(HorizonTests):
    relation, folder = horizon.SIGNED, FIXTURES / "horizon4-signed-v1"
    table, evidence = "horizon4_signed_v1", 4023


if __name__ == "__main__":
    if len(sys.argv) == 3:
        relation, folder = sys.argv.pop(), Path(sys.argv.pop())
        case = SignedHorizonTests if relation == horizon.SIGNED else HorizonTests
        case.folder = folder
        unittest.main(defaultTest=case.__name__)
    unittest.main()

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
from verify import curve_order, load, verify

FIXTURES = Path(__file__).parent / "fixtures/horizon-v1"


class HorizonTests(unittest.TestCase):
    def setUp(self):
        self.request = load(FIXTURES / "request1.json")
        self.vector = load(FIXTURES / "vector1.json")

    def test_pairing_and_mutations(self):
        start = perf_counter()
        self.assertTrue(horizon.verify(self.vector))
        print(f"py_ecc verification {perf_counter() - start:.4f} seconds")
        for field in ("model_commitment", "input_commitment", "context", "output", "evidence"):
            bad = copy.deepcopy(self.vector)
            claim = bad["inference"]
            if field == "output":
                claim[field] ^= 1
            else:
                claim[field] = f"{int(claim[field], 16) ^ 1:064x}"
            self.assertFalse(horizon.verify(bad), field)
        with self.assertRaises(ValueError):
            verify(self.vector, "atlas16-bls12-381-threshold-v1")

    def test_malformed(self):
        for field, value in (("output", True), ("output", 2), ("output", 1.0),
                             ("threshold", 1), ("context", "01" + "00" * 31),
                             ("input_commitment", f"{curve_order:064x}")):
            bad = copy.deepcopy(self.vector)
            bad["inference"][field] = value
            with self.assertRaises(ValueError):
                horizon.verify(bad)
        bad = copy.deepcopy(self.vector)
        bad["relation"] = "atlas16-bls12-381-threshold-v1"
        with self.assertRaises(ValueError):
            horizon.verify(bad)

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
                self.assertEqual(conn.execute("SELECT output FROM horizon_v1").fetchall(), [(1,)])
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
                request = load(FIXTURES / f"request{output}.json")
                vector = load(FIXTURES / f"vector{output}.json")
                self.assertEqual(horizon.decide(vector, request, db)["accepted"], bool(output))
                with self.assertRaises(sqlite3.IntegrityError):
                    horizon.decide(vector, request, db)
            conn = sqlite3.connect(db)
            try:
                self.assertEqual(conn.execute("SELECT output FROM horizon_v1 ORDER BY output").fetchall(),
                                 [(0,), (1,)])
            finally:
                conn.close()


if __name__ == "__main__":
    if len(sys.argv) == 2:
        FIXTURES = Path(sys.argv.pop())
    unittest.main()

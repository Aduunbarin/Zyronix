"""Small benchmark regression. Durations are observations, never CI thresholds."""
import unittest

from benchmark_multi import measure


class MultiBenchmark(unittest.TestCase):
    def test_backfill_restart_and_parallel_queries(self):
        report = measure(2, 1000, samples=4)
        self.assertEqual(report["checkpoint_lag_ledgers"], [0, 0])
        self.assertGreater(report["database_bytes"], 0)
        self.assertEqual(report["samples_per_mode"], 4)

    def test_bound_work_before_creating_databases(self):
        for count, rows in [(17, 1000), (1, 1000), (2, 1001), (2, 0)]:
            with self.assertRaises(ValueError):
                measure(count, rows)

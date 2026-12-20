import unittest

from benchmark_indexer import benchmark


class BenchmarkTests(unittest.TestCase):
    def test_smallest_workload_restarts_and_reads(self):
        result = benchmark(1_000)
        self.assertEqual(result["events"], 1_000)
        self.assertEqual(result["restart_checkpoint"], 1049)
        self.assertEqual(result["final_checkpoint"], 1099)
        self.assertGreater(result["duplicate_events_replayed"], 0)
        self.assertGreater(result["database_bytes"], 0)
        self.assertEqual({name: read["rows_per_read"] for name, read in result["reads"].items()}, {
            "head_page": 100,
            "tail_cursor_page": 100,
            "tail_key_lookup": 2,
        })

    def test_event_count_is_bounded(self):
        for rows in (990, 1001, 1_000_010):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                benchmark(rows)


if __name__ == "__main__":
    unittest.main()

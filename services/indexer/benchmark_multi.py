"""Synthetic multi-index backfill, restart and read measurements. No network I/O."""
import argparse
import json
import platform
import resource
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median
from time import perf_counter

from benchmark_indexer import FIRST_LEDGER, RPC_LIMIT, SyntheticRPC, TESTNET, WINDOW_LEDGERS
from indexer import strkey
from multi import MAX_CONTRACTS, events, load_config, status, sync


class MultiRPC(SyntheticRPC):
    """Repeat cursors across contracts to exercise tie breaking."""

    def __call__(self, method, params=None):
        response = super().__call__(method, params)
        if method == "getEvents":
            for row in response["events"]:
                row["contractId"] = params["filters"][0]["contractIds"][0]
        return response


def measure(count, rows, samples=15):
    if not 2 <= count <= MAX_CONTRACTS or not 1000 <= rows <= 1_000_000 or rows % 1000:
        raise ValueError("Use 2..16 contracts and 1,000..1,000,000 rows each in steps of 1,000")
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "contracts.json"
        entries = [{"contract": strkey(16, i.to_bytes(32, "big")), "db": f"{i}.db",
                    "events": "core-v2", "start_ledger": FIRST_LEDGER} for i in range(1, count + 1)]
        file.write_text(json.dumps({"network": TESTNET, "contracts": entries}))
        config = load_config(file)
        rpc = MultiRPC(rows)
        start = perf_counter()
        for _ in range(rows // 1000):
            if not sync(config, rpc, window=WINDOW_LEDGERS, limit=RPC_LIMIT)["healthy"]:
                raise RuntimeError("Backfill failed")
        backfill = perf_counter() - start

        start = perf_counter()
        config = load_config(file)
        result = sync(config, MultiRPC(rows), window=WINDOW_LEDGERS, limit=RPC_LIMIT)
        states = status(config)["contracts"]
        if not result["healthy"] or any(s["event_count"] != rows or s["lag_ledgers"] != 0 for s in states):
            raise RuntimeError("Restart lost a checkpoint")
        restart = perf_counter() - start

        def query(i):
            start = perf_counter()
            first = events(config, limit=101)
            second = events(config, after=first["next_cursor"], limit=101)
            latency = (perf_counter() - start) * 1000
            pairs = [(r["id"], r["contract"]) for r in first["events"] + second["events"]]
            if len(pairs) != 202 or sorted(set(pairs)) != pairs:
                raise RuntimeError("Unstable page boundary")
            start = perf_counter()
            selected = events(config, tx_hash=f"{(i * 97) % rows:064x}")
            filtered = (perf_counter() - start) * 1000
            if len(selected["events"]) != count:
                raise RuntimeError("Incorrect filtered result")
            return latency, filtered

        serial = [query(i) for i in range(samples)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            concurrent = list(pool.map(query, range(samples)))
        return {
            "synthetic": True, "contracts": count, "rows_each": rows,
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "backfill_seconds": round(backfill, 4), "restart_ms": round(restart * 1000, 3),
            "checkpoint_lag_ledgers": [s["lag_ledgers"] for s in states],
            "database_bytes": sum(row["db"].stat().st_size for row in config["contracts"]),
            "samples_per_mode": samples, "page_size": 101,
            "two_page_median_ms": round(median(t[0] for t in serial), 3),
            "filtered_median_ms": round(median(t[1] for t in serial), 3),
            "four_worker_two_page_median_ms": round(median(t[0] for t in concurrent), 3),
            "four_worker_filtered_median_ms": round(median(t[1] for t in concurrent), 3),
            "process_peak_rss_platform_units": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contracts", type=int, default=4)
    parser.add_argument("--rows", type=int, default=10000)
    args = parser.parse_args()
    print(json.dumps(measure(args.contracts, args.rows), indent=2))

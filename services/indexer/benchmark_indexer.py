"""Measure bounded SQLite indexing and history queries with synthetic Core V2 events."""

import argparse
import base64
import hashlib
import json
import math
import platform
import sqlite3
import struct
import tempfile
from contextlib import closing
from pathlib import Path
from statistics import median
from time import perf_counter

from api import connect_readonly, dispatch
from indexer import TESTNET, Indexer, strkey, symbol


FIRST_LEDGER = 1000
EVENTS_PER_LEDGER = 10
MIN_EVENTS = 1_000
MAX_EVENTS = 1_000_000
WINDOW_LEDGERS = 100
RPC_LIMIT = 250
HISTORY_LIMIT = 100
READ_SAMPLES = 25
SUBJECT_COUNT = 128
CONTRACT = strkey(2 << 3, b"\0" * 32)
CERTIFIED = symbol("certified_v2")
REVOKED = symbol("revoked_v2")


def encoded(raw):
    return base64.b64encode(raw).decode("ascii")


SUBJECTS = tuple(encoded(struct.pack(">III", 18, 0, 0) + i.to_bytes(32, "big"))
                 for i in range(SUBJECT_COUNT))


def ledger_hash(ledger):
    return hashlib.sha256(f"synthetic-ledger:{ledger}".encode("ascii")).hexdigest()


def event_id(number):
    ledger, position = divmod(number, EVENTS_PER_LEDGER)
    return f"{(FIRST_LEDGER + ledger) << 32:019d}-{position:010d}"


def event(number):
    revoked = number % 5 == 4
    key = number - int(revoked)
    key_topic = encoded(struct.pack(">II", 13, 32) + key.to_bytes(32, "big"))
    topics = [REVOKED, key_topic] if revoked else [CERTIFIED, key_topic, SUBJECTS[number % SUBJECT_COUNT]]
    return {"id": event_id(number), "ledger": FIRST_LEDGER + number // EVENTS_PER_LEDGER,
            "type": "contract", "contractId": CONTRACT, "topic": topics,
            "value": encoded(struct.pack(">I", 1)), "txHash": f"{number:064x}",
            "inSuccessfulContractCall": True}


class SyntheticRPC:
    """Generate at most one page at a time and repeat each continuation boundary."""

    def __init__(self, rows):
        self.rows = rows
        self.tip = FIRST_LEDGER + rows // EVENTS_PER_LEDGER - 1
        self.pages = 0
        self.duplicates = 0
        self.fail_continuation = False

    def __call__(self, method, params=None):
        if method == "getNetwork":
            return {"passphrase": TESTNET}
        history = {"oldestLedger": FIRST_LEDGER, "latestLedger": self.tip}
        if method == "getHealth":
            return {**history, "status": "healthy"}
        if method == "getLedgers":
            ledger = params["startLedger"]
            return {"ledgers": [{"sequence": ledger, "hash": ledger_hash(ledger)}]}
        if method != "getEvents":
            raise ValueError(f"Unexpected synthetic RPC method {method}")

        pagination = params["pagination"]
        cursor = pagination.get("cursor")
        if cursor is None:
            start = (params["startLedger"] - FIRST_LEDGER) * EVENTS_PER_LEDGER
            end = (params["endLedger"] - FIRST_LEDGER) * EVENTS_PER_LEDGER
        else:
            if self.fail_continuation:
                self.fail_continuation = False
                raise RuntimeError("Synthetic continuation failure")
            order, position = map(int, cursor.split("-"))
            start = ((order >> 32) - FIRST_LEDGER) * EVENTS_PER_LEDGER + position
            end = self.rows
            self.duplicates += 1
        page = [event(i) for i in range(start, min(end, start + pagination["limit"]))]
        self.pages += 1
        return {**history, "events": page, "cursor": page[-1]["id"] if page else None}


def check_checkpoint(indexer, status, ledger, rows):
    if (status["first_ledger"] != FIRST_LEDGER or status["indexed_through"] != ledger
            or status["event_count"] != rows or status["gap"] is not None
            or status["authoritative"] is not False or indexer.get("hash") != ledger_hash(ledger)):
        raise RuntimeError(f"Unexpected checkpoint at ledger {ledger}: {status}")


def check_rollback(indexer, rpc):
    rpc.fail_continuation = True
    try:
        indexer.sync(rpc, window=WINDOW_LEDGERS, limit=RPC_LIMIT)
    except RuntimeError as exc:
        if str(exc) != "Synthetic continuation failure":
            raise
    else:
        raise RuntimeError("Benchmark failed to interrupt a resumed window")


def read_page(db, target):
    with db:
        db.execute("BEGIN")
        return dispatch(db, target)


def measure_reads(path, rows):
    target = f"/v1/events?limit={HISTORY_LIMIT}"
    tail_start = rows - HISTORY_LIMIT
    cases = {
        "head_page": (target, range(HISTORY_LIMIT), event_id(HISTORY_LIMIT - 1)),
        "tail_cursor_page": (f"{target}&after={event_id(tail_start - 1)}", range(tail_start, rows), None),
        "tail_key_lookup": (f"{target}&key={rows - 2:064x}", range(rows - 2, rows), None),
    }
    results = {}
    with closing(connect_readonly(path)) as db:
        for label, (query, numbers, next_cursor) in cases.items():
            status, body = read_page(db, query)
            if (status != 200 or body["status"]["event_count"] != rows
                    or body["next_cursor"] != next_cursor
                    or [item["event"] for item in body["events"]] != [event(i) for i in numbers]):
                raise RuntimeError(f"Unexpected synthetic result for {label}")
            milliseconds = []
            for _ in range(READ_SAMPLES):
                start = perf_counter()
                page = read_page(db, query)
                milliseconds.append((perf_counter() - start) * 1000)
                # Release each response outside the measured interval.
                del page
            results[label] = {
                "rows_per_read": len(numbers),
                "p50_ms": median(milliseconds),
                "p95_ms": sorted(milliseconds)[math.ceil(0.95 * READ_SAMPLES) - 1],
            }
    return results


def benchmark(rows):
    if not MIN_EVENTS <= rows <= MAX_EVENTS or rows % EVENTS_PER_LEDGER:
        raise ValueError(f"--events must be {MIN_EVENTS}..{MAX_EVENTS} in multiples of {EVENTS_PER_LEDGER}")

    rpc = SyntheticRPC(rows)
    initial_window = min(WINDOW_LEDGERS, rows // EVENTS_PER_LEDGER // 2)
    first_checkpoint = FIRST_LEDGER + initial_window - 1
    first_rows = initial_window * EVENTS_PER_LEDGER
    with tempfile.TemporaryDirectory(prefix="zyronix-indexer-bench-") as directory:
        path = Path(directory) / "events.db"
        with closing(sqlite3.connect(path)) as db:
            indexer = Indexer(db, CONTRACT, events="core-v2")
            journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
            synchronous = db.execute("PRAGMA synchronous").fetchone()[0]
            started = perf_counter()
            status = indexer.sync(rpc, FIRST_LEDGER, window=initial_window, limit=RPC_LIMIT)
            elapsed = perf_counter() - started
            check_checkpoint(indexer, status, first_checkpoint, first_rows)
        with closing(sqlite3.connect(path)) as db:
            indexer = Indexer(db, CONTRACT, events="core-v2")
            check_checkpoint(indexer, indexer.status(), first_checkpoint, first_rows)
            first_pages, first_duplicates = rpc.pages, rpc.duplicates
            check_rollback(indexer, rpc)
            # Exclude the deliberately failed window from throughput and page counters.
            rpc.pages, rpc.duplicates = first_pages, first_duplicates
        with closing(sqlite3.connect(path)) as db:
            indexer = Indexer(db, CONTRACT, events="core-v2")
            check_checkpoint(indexer, indexer.status(), first_checkpoint, first_rows)
            started = perf_counter()
            for _ in range(math.ceil((rpc.tip - first_checkpoint) / WINDOW_LEDGERS)):
                status = indexer.sync(rpc, window=WINDOW_LEDGERS, limit=RPC_LIMIT)
            elapsed += perf_counter() - started
            check_checkpoint(indexer, status, rpc.tip, rows)
        if rpc.duplicates == 0:
            raise RuntimeError("Benchmark did not exercise duplicate events")
        reads = measure_reads(path, rows)
        database_bytes = path.stat().st_size

    return {
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "journal_mode": journal_mode, "synchronous": synchronous,
        "events": rows, "events_per_ledger": EVENTS_PER_LEDGER, "initial_window_ledgers": initial_window,
        "window_ledgers": WINDOW_LEDGERS, "rpc_page_limit": RPC_LIMIT, "rpc_pages": rpc.pages,
        "duplicate_events_replayed": rpc.duplicates, "restart_checkpoint": first_checkpoint,
        "final_checkpoint": rpc.tip, "database_bytes": database_bytes,
        "ingestion_seconds": elapsed, "unique_events_per_second": rows / elapsed,
        "read_samples_per_query": READ_SAMPLES, "reads": reads,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=10_000,
                        help=f"unique synthetic events, {MIN_EVENTS}..{MAX_EVENTS} in multiples of {EVENTS_PER_LEDGER}")
    args = parser.parse_args()
    try:
        result = benchmark(args.events)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

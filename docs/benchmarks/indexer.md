# SQLite event indexer benchmark

Run from the repository root with Python 3.10 or later. The benchmark uses the standard library and creates a temporary database for each run. It accepts 1,000 through 100,000 unique events in multiples of 10.

```sh
python3 services/indexer/benchmark_indexer.py --events 10000
python3 services/indexer/benchmark_indexer.py --events 100000
```

The generator makes ten synthetic Core V2 events per ledger across 128 account subjects. Each group of five contains four certifications and a revocation of the fourth certification's key. Events carry synthetic XDR topics and a void XDR data value. A callable supplies deterministic ledger hashes and up to 250 rows per RPC page. Each continuation replays its boundary event to exercise deduplication. The indexer uses its normal SQLite schema and 100-ledger sync windows for these workloads.

After the first window, the benchmark closes and reopens the database and checks the persisted checkpoint, hash and row count. It interrupts the next window after one page, closes the database again and verifies that the original checkpoint and count survived. It then retries from that checkpoint, checks the final status and compares sample history payloads and cursors to the generated events.

Ingestion timing covers successful `Indexer.sync` calls, including page generation, event decoding, SQLite writes and commits. Schema initialization, reopen and the intentionally failed window are outside that timing. The read benchmark uses the read-only API dispatcher in-process on one warm connection. Each query has one checked warm-up and 25 timed samples. Page timings include status, SQL and payload decoding. The measurements are for a single local writer followed by a single local reader. They exclude HTTP, live RPC latency and concurrent traffic.

## Observed run on 2026-12-14 UTC

The source was based on `8612eca5f35dd78078a801b5d1dda30d136bdaaf`, with benchmark script blob `a9662e3fb5f1819704b768d922ba3f5583c78c78`. The host ran Linux 7.2.13-200.fc44.x86_64 on an Intel Core i5-8365U with four physical cores and eight logical CPUs. The database was on `/tmp` backed by tmpfs. The run used Python 3.14.8 and SQLite 3.51.2 with `journal_mode=delete` and `synchronous=FULL`. Each workload ran once, sequentially, with a 60-second wall limit and affinity to logical CPU 2. Peak RSS is the process measurement reported by GNU `time`. Database bytes describe the final SQLite file separately.

```sh
/usr/bin/time -f 'wall_seconds=%e peak_rss_kib=%M' timeout 60s taskset -c 2 python3 services/indexer/benchmark_indexer.py --events 10000
/usr/bin/time -f 'wall_seconds=%e peak_rss_kib=%M' timeout 60s taskset -c 2 python3 services/indexer/benchmark_indexer.py --events 100000
```

| Metric | 10,000 events | 100,000 events |
| --- | ---: | ---: |
| Successful sync time | 1.520 s | 17.254 s |
| Unique events per second | 6,579 | 5,796 |
| Successful RPC event pages | 50 | 500 |
| Duplicate events replayed | 40 | 400 |
| Checkpoint after first window | 1,099 | 1,099 |
| Final checkpoint | 1,999 | 10,999 |
| Final database bytes | 9,474,048 | 94,842,880 |
| Full command wall time | 2.02 s | 19.31 s |
| Peak RSS | 29,740 KiB | 29,800 KiB |

| History query | Returned rows | 10,000 p50 / p95 | 100,000 p50 / p95 |
| --- | ---: | ---: | ---: |
| First page | 100 | 1.08 / 2.04 ms | 2.82 / 4.20 ms |
| Last page with event-ID cursor | 100 | 2.35 / 3.96 ms | 16.67 / 27.44 ms |
| Key with the last certification and its revocation | 2 | 4.95 / 6.84 ms | 47.35 / 53.87 ms |

The deepest cursor and selective key queries took longer as the local fixture grew. These measurements establish one synthetic baseline for the checked-in indexer and database configuration. Indexed history provides discovery under the [indexer's trust and continuity limits](../../services/indexer/README.md).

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

## Optimized follow-up on LAUGHTER — 2026-12-14 UTC

The keyset-query implementation replaces optional OR predicates with fixed SQL
fragments and bound values; composite indexes support certificate/id and
subject/id seeks. The exact local test revision was
`e07f4e76437c7b90d2657076baa83488338c2b60` (including the passport event profile).
All 53 indexer tests passed. The same benchmark commands above ran sequentially
on logical CPU 2 with Python 3.14.8, SQLite 3.51.2, DELETE journal and FULL
synchronous. These are separate single runs, not a controlled statistical
comparison or live RPC capacity test.

| Metric | 10,000 events | 100,000 events |
| --- | ---: | ---: |
| Successful sync time | 1.742 s | 8.502 s |
| Unique events per second | 5,740 | 11,762 |
| Duplicate events replayed | 40 | 400 |
| Final checkpoint | 1,999 | 10,999 |
| Final database bytes | 9,437,184 | 94,482,432 |
| Full command wall time | 2.12 s | 9.09 s |
| Peak RSS | 29,884 KiB | 29,876 KiB |

| History query | 10,000 p50 / p95 | 100,000 p50 / p95 |
| --- | ---: | ---: |
| First page | 1.009 / 1.140 ms | 1.717 / 2.370 ms |
| Last page with event-ID cursor | 1.019 / 1.114 ms | 1.760 / 2.124 ms |
| Selective key lookup | 0.153 / 0.175 ms | 1.146 / 1.496 ms |

The 100,000-row selective lookup median was approximately 41 times lower than
the historical run; deep pagination was approximately 9.5 times lower. The
10,000-event ingestion run was slower, and different process load/caching may
influence the comparison. These measurements do not imply equivalent HTTP
throughput, public Stellar ingestion throughput or production concurrency.

## Indexed seeks — measured 2026-12-15

Commit `463ebc6` replaces optional `OR` predicates with parameterized predicates
for the active filters. It adds `(certificate,id)` on writable database open and
removes the old `(certificate,ledger,id)` index in the same migration transaction.
Event rows, metadata, checkpoint and schema version are preserved. Read-only old
databases remain readable; run the writer to install the improved index.

The same capped commands above were rerun on LAUGHTER at integrated revision
`d05a6bf` with Python 3.14.8/SQLite 3.51.2 and the same tmpfs configuration. A Rust
build was also running, so this is a practical observation, not a controlled claim
that ingestion improved. Each workload still checks duplicate prevention,
transaction rollback, restart continuity and returned history content.

| Metric | 10,000 events | 100,000 events |
| --- | ---: | ---: |
| Successful sync time | 1.733 s | 18.490 s |
| Full command wall time | 2.12 s | 18.97 s |
| Peak RSS | 29,592 KiB | 29,520 KiB |
| Final database bytes | 9,437,184 | 94,482,432 |
| First page p50 / p95 | 2.04 / 2.19 ms | 3.13 / 4.00 ms |
| Last cursor page p50 / p95 | 1.08 / 1.96 ms | 3.19 / 3.91 ms |
| Two-row key lookup p50 / p95 | 0.15 / 0.16 ms | 2.15 / 2.58 ms |

At 100,000 events, the observed tail cursor p95 decreased from 27.44 to 3.91 ms
and selective key p95 from 53.87 to 2.58 ms. Ingestion was slightly slower in this
run. No timing threshold is imposed on heterogeneous CI machines. Migration and
combined-filter regression tests protect behavior; broader concurrent HTTP and
million-event workloads remain unmeasured.

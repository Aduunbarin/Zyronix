# Trace a review on Stellar Testnet

Open **Trace a review across contracts** in the verification explorer.
**Signed delegation** replays the public grant and review from the
[delegation capture](../services/indexer/fixtures/delegation-testnet-events.json).
It predates the application consumer. The result must say **Historical
delegation · No application execution**. The stored example can be rebuilt
with `python3 services/indexer/test_review_trace.py > explorer/review-example.json`.

## Search a local index

Build with `npm ci && npm run explorer:build`. Follow the
[coordinator instructions](../services/indexer/README.md) to synchronize
one SQLite database per contract. Use the exact Testnet passphrase.
Pin the application as `execution-v1`, the verifier as `horizon-v1`, the
delegation contract as `delegation-v1`, the passport registry as
`passport-v1` and issuer as `core-v2`. Start at or before deployment and
repeat synchronization until each index catches up.

Run `python3 services/indexer/multi.py --config contracts.json serve` and open
[the local timeline](http://127.0.0.1:8788/reviews.html). Supply a pinned
contract and a lowercase 32-byte hex ID or transaction hash. A shared link
requires the same trusted index. Static hosting serves the captured example
and needs a same-origin coordinator for other lookups. No public site needs
access to your loopback server.

`GET /v1/trace` requires `network`, `contract` and exactly one of `key`
or `tx_hash`. Use an application action, inference receipt or grant ID to
follow a combined execution. Other record IDs show their own event history.
A transaction spanning multiple IDs on the selected contract needs a more
specific lookup. Each lookup reads at most 16 matching rows per dependency
plus a bounded pagination check. The UI shows four events at a time and
exports the entire bounded report. No raw RPC data or database paths are
included in that report.

## Where call success comes from

Each confirmed event in a trace names its `success_source`:

- `event_flag`: `getEvents` supplied `inSuccessfulContractCall: true`.
- `transaction_lookup`: the flag was absent, and a later sync read
  `getTransaction` for that hash and got `SUCCESS` at the event's ledger.

Anything else leaves the event `unconfirmed`: no lookup yet, `NOT_FOUND`
(including a transaction older than RPC retention), an unreadable or timed
out reply, a different hash, or a different ledger. A `FAILED` result excludes
the event. An explicit flag that contradicts a lookup, or two indexes holding
different results, is listed as an issue. Each of these withholds acceptance.

Treating a successful transaction as standing in for the missing flag assumes
that events from rolled-back calls are not served as contract events. The
[Stellar events documentation](https://developers.stellar.org/docs/learn/encyclopedia/contract-development/events)
lists events from failed contract calls among diagnostic events, and the index
requests `contract` events only. The result is only as trustworthy as the RPC
used during sync.

## Interpreting the result

- **Linked application acceptance · Indexed history** requires the pinned
  application's `review_accepted_v1` event, confirmed call success and exact
  contract and ID links.
  The recorded output must be positive. Consumption, submission and acceptance
  must share a transaction and occur in that order. Passport, controller,
  subject and certificate links must agree.
- **Incomplete evidence** means a missing event, coverage gap, observed lag,
  negative output, conflict or inconsistent order. A standalone grant use
  cannot establish application acceptance. **History unavailable** clears
  prior evidence when the API cannot answer.
- The index reports its last observed tip. It makes no live network call.
  It cannot establish current authorization, independently verify proof
  mathematics, validate a setup ceremony or guarantee RPC completeness.
  Later revocations remain visible and do not rewrite earlier history.

Run `python3 -m unittest discover -s services/indexer`, then
`npx playwright install chromium --only-shell` and
`node explorer/reviews-smoke.mjs`. The browser regression starts a temporary
loopback coordinator with synthetic linked events and an unrelated receipt
for the same subject. It tests keyboard interaction, filters, deep links,
download, missing evidence, an unavailable endpoint and six viewport sizes.
It writes screenshots under `dist/browser-review/`.

## Synthetic multi-contract benchmark

Run `python3 services/indexer/benchmark_multi.py --contracts 4 --rows 10000`
on Linux. Each database indexes a separate synthetic Core V2 contract.
Identical cursors exercise tie breaking. The test reopens the databases,
resumes from the checkpoint and verifies exact counts. It checks ordering
and uniqueness across two pages of 101 events and one transaction hash
lookup per sample. Latencies include opening read-only databases and
decoding the returned events.

One December 22 run used Linux, an Intel i5-8365U with 14 GiB available
physical memory, Python 3.14.8 and SQLite 3.51.2 during other development.
The 40,000-event backfill took 4.4268 seconds. Restart took 12.51 ms.
Each index ended at the synthetic tip. The four databases used 46,120,960
bytes and process peak RSS was 35,248 KiB.

| Median latency, 15 samples per mode | Serial | Four workers |
| --- | ---: | ---: |
| Two merged pages | 25.641 ms | 111.903 ms |
| Transaction hash filter | 4.171 ms | 9.283 ms |

These figures exclude network I/O and live chain lag. Each mode uses
one process. Four readers increase contention on this workload.

## Signed composite review

**Signed composite review** loads events from the
[composite exercise](verified-review-testnet.md). Testnet `getEvents` omitted
the call success flag, so the index confirmed success with `getTransaction`
for each transaction. All links and ordering agree, and the timeline says
**Accepted in past ledgers · Current authorization unknown**. The passport was
revoked after the acceptance, and the profiles were later disabled.

The example is built offline from the event capture and a
[status capture](../services/indexer/fixtures/verified-review-testnet-transactions.json)
holding only hash, status and ledger. It includes the rolled-back transaction,
which is `FAILED` and emitted no events. Rebuild it with
`python3 services/indexer/test_verified_review_events.py > explorer/composite-example.json`.

## Signed inference history

**Signed inference** loads a separate Testnet capture from the
[Horizon exercise](horizon-testnet.md). Its successful recording and
consumption are independent of the historical delegation. Neither the inference nor the delegation example
establishes a combined application execution.

The RPC capture omits the call success flag. The timeline shows these
events as unconfirmed and keeps the transaction links available. The
offline test compares public IDs, profile, decisions, hashes and ledgers
against the signed runner's saved results. Rebuild this timeline with
`python3 services/indexer/test_horizon_events.py > explorer/inference-example.json`.
The contract does not emit a disablement event. See the separate disable
transaction in the exercise receipt.

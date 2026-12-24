# Zyronix event indexer

Optional SQLite indexer for versioned Soroban event profiles, with single-contract databases and a multi-contract discovery coordinator. Python 3.10+; standard library only. No wallet, signing key or third-party dependency needed.

## Multi-contract discovery coordinator

`multi.py` coordinates up to 16 trusted contracts over isolated existing SQLite
databases. This choice preserves schema-1/2/3 migrations and each contract's
checkpoint without rewriting its event history. An operator-owned JSON file
pins the network, contract address, event profile, database path and first
ledger for each contract. Use real independently verified addresses and a
retained starting ledger; keep the file and databases outside version control.

```json
{
  "network": "Test SDF Network ; September 2015",
  "contracts": [
    {"contract": "REPLACE_WITH_CORE_V2_CONTRACT", "events": "core-v2", "db": "core.db", "start_ledger": 100},
    {"contract": "REPLACE_WITH_DELEGATION_CONTRACT", "events": "delegation-v1", "db": "delegation.db", "start_ledger": 100}
  ]
}
```

```sh
python services/indexer/multi.py --config /path/to/contracts.json sync
python services/indexer/multi.py --config /path/to/contracts.json status
python services/indexer/multi.py --config /path/to/contracts.json serve --port 8788
```

`sync` processes one bounded window per contract and reports failures without
advancing other contract checkpoints.

### Transaction result lookups

Testnet `getEvents` can omit the call success flag. After the event windows are
committed, `sync` calls `getTransaction` on the same network-checked RPC for
hashes of events without a flag, and stores the status, ledger and RPC tip
observed. The API never makes network requests; it serves what sync stored.

- `--lookups N` bounds calls per contract per sync (default 8, maximum 100,
  `0` disables). Hashes never tried go first, then the least recently tried, so
  repeated syncs resume after a restart.
- `SUCCESS` and `FAILED` at the event's ledger are final. `NOT_FOUND`, a
  different ledger or hash, and unreadable replies remain unknown and are
  retried. A connection failure or timeout ends that contract's pass.
- Lookup failures never move or block an event checkpoint. The sync report
  lists `lookups` counts, including `unresolved` hashes.
- Run sync while transactions are still within RPC retention. An expired
  transaction stays unknown.

Lookups are stored in two new tables, `tx_results` and `failed_flags`. The
schema number stays 3 and existing rows are unchanged: the next sync adds the
tables to an old database, and the API still reads a database without them.
`indexer.py ... sync` accepts the same `--lookups` option. The read-only loopback API provides
`GET /v1/events` (filters for contract, profile, key, subject, passport, kind,
transaction hash and ledger range with a bounded opaque cursor),
`GET /v1/contracts`, `GET /v1/network/status` and `GET /v1/openapi.json`.
The coordinator also exposes `/v1/profiles`, `/v1/certificates`,
`/v1/challenges` and `/v1/gate-receipts`, which apply fixed event-kind allowlists
before paging. They accept the same filters, including `kind` only when it
belongs to the selected resource. `/v1/health` returns 200 for gap-free
initialized checkpoints and 503 for missing checkpoints or retention gaps.
A 200 response does not mean the index is at the current ledger tip.
Synchronization lag compares each indexed ledger to the last RPC tip observed
during sync. A retention gap stays visible until an operator investigates it.
Separate databases mean there is no cross-contract atomic snapshot; each page
includes its contract checkpoints so consumers can judge freshness. Neither
indexed events nor coordinator health establish live authorization.

The existing [synthetic ingestion benchmark](benchmark_indexer.py) accepts
10,000, 100,000 and 1,000,000 events via `--events`. It measures one Core V2
database's strict event decoding, restart, duplicate-page replay and read
queries; it does not benchmark a live RPC or the multi-contract HTTP layer.
Run `python services/indexer/benchmark_indexer.py --events 1000000` to repeat
the largest workload. Current measured results and hardware are recorded in
the [engineering checkpoint](../../docs/development/EXECUTION_STATUS.md).

From repository root:

    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync --start-ledger 6113850
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR status

The example ledger is historical and may be outside RPC retention; select a currently available deployment and explicit starting ledger. Run sync repeatedly or from an external scheduler; each execution processes one bounded window. Override --rpc for a compatible trusted provider. The network passphrase is checked; use --network before the subcommand for another network.

History uses event ID pagination: history --certificate HEX --after EVENT_ID --limit 100. Raw XDR is preserved. Indexed history is not a certificate validity check; use the on-chain policy interface.

The event rows and checkpoint commit atomically. A retained ledger hash anchors continuity even if a Testnet reset reuses sequence numbers. Missing retained checkpoints or conflicting hashes record a sticky gap, including retention changes discovered during a failed page request. Event IDs must encode the ledger reported by RPC; no automatic history deletion or silent fast-forward. Preserve the old database as evidence, then start a separate database at a known retained ledger or use a history-capable provider to investigate. A gap can also result from an RPC lagging behind, not necessarily a reset. The operator must resolve it explicitly. RPC is trusted for returned history; this is not a consensus verifier. Single writer, bounded windows; keep databases outside version control.

## Repeatable live Core V2 ingestion (read-only)

On December 22, 2026, the official Testnet RPC retained the issuer used in the
[delegation exercise](../../docs/deployments/delegation-testnet.json).
Using a fresh local database, the following bounded sync was executed twice:

    python services/indexer/indexer.py --db /tmp/zyronix-review-issuer.db --contract CBBYRB5RL7GQIF2YWFXBA5S2CRMNOQ5SG2YAP6KW6E3Y6TV6CR6RCOEB --events core-v2 sync --start-ledger 6335902
    python services/indexer/indexer.py --db /tmp/zyronix-review-issuer.db --contract CBBYRB5RL7GQIF2YWFXBA5S2CRMNOQ5SG2YAP6KW6E3Y6TV6CR6RCOEB --events core-v2 sync

The first run indexed seven events through ledger 6336001; the second
advanced to 6336101 with the same seven rows and no gap. At the second
checkpoint the observed tip was 6387715 (lag 51614). The coordinator returned
two profile events, four certificate events, empty challenge and gate pages,
and HTTP 200 health, all explicitly non-authoritative. The earlier challenge
issuer backfill at 6230769 was refused because the RPC's oldest retained
ledger was 6266742. These numbers are historical observations, not a guarantee
that the same ledgers remain available. No new transactions were submitted.

Keep one database per pinned contract and do not silently move a checkpoint
when retention changes. Use bounded windows and pagination (100 events by
default, max 500 per discovery page); provider limits and latency vary.
SQLite is local storage, not an archival service: monitor available disk,
retain backups outside version control, and do not delete a gap to imply
complete history. The synthetic benchmark below is not an RPC throughput claim.

## Event profiles

Each database is pinned to one event profile with `--events` (before the subcommand). The default `v1` keeps the existing Certified/Revoked behaviour; a different profile against the same database is refused.

| Profile | Events (topic 0) | Key topic | Subject topic |
|---|---|---|---|
| `v1` | `certified`, `revoked` | certificate | — |
| `core-v2` | `profile_admitted`, `profile_disabled`, `policy_published`, `revoked_v2`, `challenge_created`, `challenge_revealed`, `challenge_closed` | topic 1 | — |
| `core-v2` | `certified_v2`, `model_committed`, `challenge_certified` | topic 1 | topic 2 (address) |
| `gate-v1` | `review_accepted` | action (topic 2) | subject (topic 1) |
| `passport-v1` | `passport_issued`, `passport_revoked` | passport (topic 1) | subject (topic 2) |
| `delegation-v1` | `grant_issued`, `grant_revoked`, `review_submitted` | grant (topic 1) | subject (topic 2) |
| `horizon-v1` | `horizon_admitted`, `horizon_consumed` | inference profile or receipt (topic 1) | — |
| `horizon-v1` | `horizon_recorded` | inference receipt (topic 1) | subject (topic 2) |

Topic names are the default `#[contractevent]` snake_case struct names from `experiments/bls12-381`. Topic counts are checked exactly; an unknown event, wrong topic count, non-address subject or non-32-byte key aborts the window without advancing the checkpoint. RPC filters are split into groups of at most five topic patterns. Subjects are stored as G/C StrKeys; `history --subject G...` and `--kind` filter local history.

For Agent Passport V1, initialize a separate database with `--events passport-v1` and the
independently selected registry contract address. Filter history by passport ID via
`key` (the legacy `certificate` alias is retained), by subject, or by event kind.
The controller and certificate are in the original issuance event data, not indexed
topics. These events are historical discovery only: an issued passport may expire,
be revoked, or lose issuer-policy validity. Neither the index nor its health endpoint
authorizes an agent. Use the pinned registry's live authorization method.
The profile is tested with synthetic RPC event fixtures; no signed live passport
deployment is asserted here.

Schema-1 databases are migrated in place to schema 2 (a nullable `subject` column) and pinned to `v1`; existing rows are preserved.

The `delegation-v1` profile pins one trusted review contract per database. It
strictly decodes the SDK 25 event value map. `grant_issued` carries the
controller address and passport ID. `review_submitted` carries the action
digest. `grant_revoked` has an empty value map. Unsupported fields, malformed
XDR, incorrect topics and a mismatched contract abort the whole window. Schema
3 adds nullable `passport`, `controller` and `action` columns. Existing schema
1 and 2 databases migrate without deleting their historical events.

The [public Testnet fixture](fixtures/delegation-testnet-events.json) contains
eight events observed through Stellar RPC for the signed review exercise.
Replaying the retained ledger window indexed eight events through ledger
6,335,948 with no continuity gap. RPC retention may later prevent repeating
that live backfill. The fixture remains available for deterministic tests.

Tests: python -m unittest discover -s services/indexer -v

API reference: https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getEvents and https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgers

## Read-only API

After initializing and syncing a database, run `python services/indexer/api.py --db /tmp/zyronix.db`.

- `GET /v1/status`: contract, network, indexed ledger range, continuity gap, event count.
- `GET /v1/events?key=HEX&subject=STRKEY&kind=KIND&after=EVENT_ID&limit=100`: optional filters (`certificate` is accepted as an alias of `key`, not both), event-ID pagination and raw XDR metadata. `kind` must belong to the database's profile; `limit` is 1–500. `next_cursor: null` means no next page in the current snapshot.
- `GET /v1/health`: 200 with no recorded gap, 503 otherwise. Indexer health only, never authorization.
- `GET /v1/openapi.json`: OpenAPI 3.1 description of these endpoints.
- `GET /v1/delegations?key=GRANT&subject=G...&passport=HEX`: bounded historical event discovery.
- `GET /v1/delegations/GRANT`: historical grant timeline and observed state (`issued`, `consumed` or `revoked`).
- `GET /v1/reviews?key=GRANT`: historical review submission events and action digest.

These routes query one pinned delegation index. The observed state only covers
successfully indexed history up to `indexed_through`. Current grant, passport,
certificate and policy validity require live contract reads.

The API opens SQLite in read-only mode and binds to loopback only. Both API and optional static workspace require exactly one HTTP Host header matching the listener (`127.0.0.1:PORT` or `localhost:PORT`; the port may be omitted only for port 80). This is a browser DNS-rebinding defense, not authentication. Use the displayed local URL; other hostnames are intentionally refused. It does not expose a signing or transaction endpoint. A deployment that exposes it publicly needs appropriate reverse-proxy rate limits, TLS and operational controls. A stale or incomplete index is never authorization evidence; query Soroban for policy validity.

## Observed Testnet fixture

`fixtures/testnet-observation.json` preserves a public `Certified` event retrieved from the reference deployment and a read-only storage observation. It is historical evidence, not a current status oracle. The regression suite replays the actual RPC event shape without network access. On 2026-12-07 the indexer successfully resumed through ledger 6113852; all seven receipt-derived storage keys were live at ledger 6126689. The independent CLI policy read returned true for the recorded subject. Live revocation and archived-state recovery are not claimed.

## Serve the local developer workspace

After `npm run site:build`, run `python3 services/indexer/api.py --db /path/to/events.db --site dist/site --port 3001` from repository root. The optional site directory is served on loopback with the existing read-only API. No authentication or public hosting is provided. The browser history view reports gaps and never performs authorization from indexed data.

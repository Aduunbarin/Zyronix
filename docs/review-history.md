# Trace a review on Stellar Testnet

Open **Trace a review across contracts** in the verification explorer.
**Signed example** replays the public grant and review from the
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

## Interpreting the result

- **Linked application acceptance · Indexed history** requires the pinned
  application's `review_accepted_v1` event and exact contract and ID links.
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

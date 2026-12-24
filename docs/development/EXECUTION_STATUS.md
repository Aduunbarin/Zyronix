# Engineering checkpoint — December 24, 2026

## December 24 — Signed composite review

The [run](../verified-review-testnet.md) used runner source `e0667c4`. Two earlier
attempts stopped on inconsistent RPC responses, so reads now require the last
confirmed ledger, a lost response resends only the identical envelope, and an
aborted run disables its profiles. The first attempt left active profiles whose
addresses are listed as untrusted.

Run `node experiments/bls12-381/validate-review.mjs`, `python
experiments/bls12-381/check_review.py`, `npm test` and `python3 -m unittest
discover -s services/indexer`. RPC omitted the call success flag for these
events, so the explorer example reports the acceptance as unconfirmed even
though the receipt check confirms it. Next, let the indexer confirm
transaction results, and exercise actual wallet extension consent.

## December 22 — Independent reconstruction from public transactions

Starting from [54451f1](https://github.com/Zyronix-protocol/Zyronix/commit/54451f1b7eaada1650bd32470e15a254985b5d27)
([CI](https://github.com/Zyronix-protocol/Zyronix/actions/runs/51035889180)),
the [history checker](../horizon-testnet.md#verify-the-historical-proofs)
matched 11 Testnet transaction signatures, hashes, ledger results and fees.
Six record calls yielded the original proof hashes. The SDK Python check
verified the reconstructed proofs and contexts independently. Only public
proofs and the public verification key were added to the fixture. The
Node regression covers altered calls, fees, signatures and absent history.
No live submission is required for these checks. Next, capture a signed
composite review with fresh credentials and separately reviewed pins.

## December 22 — Signed inference, recovery and event replay

The [second upstream build](https://github.com/Zyronix-protocol/Zyronix/actions/runs/51032552408)
passed all four jobs at `b398439`. RPC visibility lag, a high upload fee,
nested constructor consent and a saturated preflight queue required runner
changes. See [earlier attempts](../horizon-testnet.md#earlier-attempts-on-december-22).
The successful run used `371acbc`, signed 11 transactions, disabled the
profile and recorded eight simulations separately. The [Testnet report](../horizon-testnet.md)
includes hashes, resource budgets, charges and executable provenance.

The [recovery runner](../archival-recovery.md) exercised a separate local
ledger. All 16 entries retained their value hashes. The restore cost 62,696
local stroops. Five denial cases persisted and the active control worked once.
The [multi-index benchmark](../review-history.md#synthetic-multi-contract-benchmark)
backfilled 40,000 synthetic events in 4.4268 seconds across four databases.

Run `npm test`, `npm run explorer:build && node explorer/reviews-smoke.mjs`,
`python3 -m unittest discover -s services/indexer` and
`node scripts/check-delegation-archival.mjs`. The 75 indexer tests now replay
eight Testnet Horizon events by contract, hash and ledger. RPC omitted
the success flag so traces retain those observations as unconfirmed.
Next, exercise a signed combined application, actual wallet extension
consent and independent review before any production use.

## December 22 — Horizon and verified review

Starting from [08a7f6a](https://github.com/Zyronix-protocol/Zyronix/commit/08a7f6a0a3503da4da41f2e76f301c32caca992d)
with [four green jobs](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50969177844),
the TypeScript suite passed all 59 tests. Rust and Python checked the same
two genuine [Horizon vectors](../horizon-sdk.md). The [composite consumer](../verified-review.md)
passed native and release host checks including rollback, retry, replay,
revocation and exact subject authorization. The composite host sample used
6,367,248 instructions and five writes. It used mocked host authorization
and real proof verification. A signed composite deployment remains open.

## December 22 — Studio and event discovery

Started from `1311977bb365058990e7e02f3495860c37e299ab`. Studio owns
role review and wallet approval. The indexer follows application references
and the explorer renders public history. The browser checks cover 360, 390,
768, 1024, 1280 and 1440 px. The recorded Testnet grant stays historical.
The joined case uses synthetic events. No browser extension signed a live
transaction. The next checks require real extension consent and a signed
combined application event.

Reproduce with `npm ci`, `npm run explorer:build`,
`node explorer/reviews-smoke.mjs` and
`node --test apps/website/passport-handoff.test.mjs` with Chromium installed.
The 71 indexer tests include eight review trace tests. The SDK, Nexus and
independent verifier Python suites passed 33, 14 and 13 tests respectively.
See [review history](../review-history.md) and [passport signing](../passport-handoff.md).

## Experimental Horizon, multi-contract discovery and passport workspace

Starting upstream revision: `687d0a2f05c2f809ad1a4a365f952eddbfe321da`.
The separate Horizon Soroban interface preserves the five public inputs of
`horizon2-bls12-381-inference-v1`, admits a relation-specific key and pinned
model, reconstructs the network/verifier/subject/action request, records a
one-use receipt, and denies expired nonce deadlines or disabled profiles.
The same newly generated genuine proof passed the native contract test and
independent Python supplied-key verification. A dedicated release WASM passed
the local host test. It measured 28,506 bytes (SHA-256
`1876bc7e15babae7eb4a016ff53420f66f3bc5da7c8404da6ea14f7109f9a01b`),
64,643,084 host instructions, 1,725,203 memory bytes, one disk read entry,
five memory read entries, two writes and 664 write bytes for the recorded
invocation. The separate default Core V2 WASM built at 50,623 bytes.
Measurements used protocol 25 host simulation, Rust 1.94.0, three exposed
Xeon Platinum 8573C CPUs, 9.7 GiB RAM, no swap and one Cargo build job. The
proof generation samples printed 0.37–0.78 seconds on this host; these are
not Testnet fee or production latency measurements.

The multi-contract coordinator preserves isolated database migrations and
checkpoints, pins a trusted allowlist, synchronizes contracts independently,
and serves bounded merged event queries with per-contract lag/status. The
indexer suite passed 63 tests. Historical delegation backfill remains the
only new live chain observation from this session. Passport Studio built and
its 53 TypeScript tests and browser checks passed. The browser inspection
and issuance preparation use synthetic RPC responses and no extension
signature. A local SDK snapshot drill preserved denied states for consumed
and revoked review grants and a revoked passport; it is not a signed network
restore transaction. New signed Testnet inference, passport issuance and
archival recovery were not attempted with the disabled historical profile.

The synthetic **single-contract Core V2** indexer benchmark used Python
3.12.14, SQLite 3.53.1, the hardware above, 10 events per ledger, 100-ledger
windows, 250 events per RPC page, 25 read samples per query, SQLite DELETE
journal mode and synchronous level 2. It replayed duplicate pages and checked
a restart. Results: 10,000 events in 0.580 s (10.35 MB database; 100-row head
page p50 0.329 ms), 100,000 in 5.762 s (103.57 MB; p50 1.324 ms), and
1,000,000 in 62.789 s (1.035 GB; p50 8.540 ms). These are synthetic local
measurements, not multi-contract API latency or live network throughput.

Remaining gates: independent security review, fresh signed Testnet proof and
wallet flows, full multi-party issuance UX, operational storage restoration,
and production approval. Mainnet remains disabled.

## Delegation event discovery follow-up

Starting head `0b8f7567338d090de917adfe17fd2094875fdc28` passed all four jobs
in [run 50602415507](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50602415507).
The indexer now validates and decodes the actual SDK 25 delegation event
topics and values, including grant, subject, controller, passport and action.
Schema 3 migrates existing databases without discarding event history. The
read-only API exposes grant timelines and review discovery. The indexer suite
passed 57 tests. A disposable live backfill from the public Testnet delegation
contract indexed six grants, one withdrawal and one review submission across
ledgers 6,335,914–6,335,948. This remains historical discovery, with current
authorization determined by pinned contract reads.
This work was integrated at `687d0a2f05c2f809ad1a4a365f952eddbfe321da`;
all four jobs passed in [run 50642171220](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50642171220).

## Current starting point

Upstream `main` was `0b8f7567338d090de917adfe17fd2094875fdc28` at the
start of this work. [CI run 50602415507](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50602415507)
passed Rust, TypeScript, Python and BLS jobs. Fourteen issues and no pull
requests were open. The signed delegation and Studio changes below are
integrated. Sections labeled as earlier follow-ups preserve historical
observations and should not be read as current pending integration work.

## Signed Testnet review delegation

At [d3ddde7](https://github.com/Zyronix-protocol/Zyronix/commit/d3ddde7783ac43a50a5ae822207ddb5e249b992c)
five disposable accounts completed 26 transactions and 17 negative simulations
on protocol 30. The [review submission](https://stellar.expert/explorer/testnet/tx/28d001c5b3b65c072a02abf4044d4b3d162f227d663a061367bc79344fb8007e)
consumed one grant at ledger 6,335,915 and cost 194,683 stroops.
The delegation WASM measured 21,048 bytes. All three public Atlas16 proofs
passed independent Python verification against the supplied key.
The run ended with a disabled profile. Use the historical example in Studio
at `/#delegation` for inspection only. Use fresh active credentials for writes.
See the [public receipt](../deployments/delegation-testnet.json) and
[reproduction instructions](../delegation-v1.md#reproduce-the-signed-testnet-exercise).
The runner signed the live transactions. Browser checks used synthetic wallet
flows and live historical reads via a local RPC relay. Freighter signing with
a real extension, archival recovery and independent review remain open.


## Historical local follow-up to 61924e5

Starting upstream head: `61924e57d1a80f3a3ed686a3c01b32f673135384`.
The connected desktop checkout at `/home/laughter/Projects/Zyronix` is a clean,
older fork checkout; this work uses an isolated Cloud workspace. No account or
remote configuration was changed. The local Nexus API now has an authenticated
account-wide logout that revokes all sessions for that G address in one
transaction, clears the calling browser cookie and audits the action. Real HTTP
tests cover CSRF, Origin, a second browser, unrelated accounts and stale tokens.
The local Agent Studio now restores keyboard focus to a status message after
failed actions or DOM updates that remove the focused control. Its browser
smoke includes keyboard sign-in and mobile/desktop focus assertions.

Local verification: Nexus discovery 14/14 passed in an isolated Python
environment; the Chromium Studio smoke passed at 390 and 1280 pixels; `npm test`
passed 49/49; website/explorer source tests passed 17/17; `compileall` and
`git diff --check` passed. The WASM-dependent website Studio test could not run
here because the Rust toolchain and built `dist/site/prover.wasm` are absent.
The prior upstream CI result applies only to the starting revision; these
unreleased changes have no GitHub CI result yet.

This follow-up also reconciles the capability matrix and roadmap with the
current upstream state. Its feature tests are local; no Testnet transaction,
release WASM build, independent review or production deployment was performed.

## Historical 61924e5 upstream checkpoint

Upstream `main` advanced to `61924e57d1a80f3a3ed686a3c01b32f673135384`.
Its [CI run 50372258488](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50372258488)
completed successfully in all four jobs: BLS experiment, TypeScript, Rust and
Python. Fourteen issues and no pull requests remain open. The Horizon2, Nexus
and Agent Studio work described below is integrated; the older pending
integration statements are historical checkpoints. No signed delegation,
passport archival recovery, independent audit or production approval follows
from these CI results.

## Follow-up to 5e61e84

[All four CI jobs](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50370158634)
passed at 5e61e84. Priorities remain signed delegation and archival recovery.

- Studio changes cover metadata, key rotation and ownership transfer. Real
  Chromium 143 exercised five registry versions, a stale second tab, a
  second organization and logout at 390 and 1280 pixels. This used a temporary
  Nexus database and disposable keys, with no public deployment.
- Throttling precedes JSON decoding for challenge and exchange. Thirteen
  Nexus tests passed, including concurrent callers, expiry, forwarded-header
  isolation and global capacity. Test database connections now close explicitly.
- The Horizon private input loader rejects positional arrays. The proof smoke
  tests arrays and duplicate fields before proving. An earlier local verifier
  run lacked the generated vector. Generating it first as in CI yielded 12
  passing verifier tests. A shared Cargo target also reused an older executable.
  Rebuild in separate target directories when comparing different revisions.
- No contract changes, signer transactions or new deployment receipts.

## December 18 integration from upstream 2faf567

- Prior CI 49799606194 passed all four jobs. Recovered Horizon from local
  015ed9f and 4cdaa68 in a detached worktree. The existing checkout and four
  unrelated edits were left intact. Checked the 28 transferred file hashes.
- Circuit review covered request binding and arithmetic. Five Python fixture
  tests passed including two simultaneous consumers and exactly one stored
  decision. CI runs these checks against static vectors and fresh proofs.
- Agent Studio uses the local Nexus service. Eleven Nexus tests passed.
  Chromium 143 passed sign-in through revocation, two-version history and
  logout at 390 and 1280 pixels with ephemeral SEP-53 keys.
- Python SDK specialist added the unsigned delegation CLI. 33 SDK tests
  passed with synthetic RPC responses and real Stellar SDK assembly.
- No new deployment, on-chain inference, signed delegation receipt, archival
  recovery or audit. Next verify distinct-role delegation on Testnet and
  integrate pinned passport and delegation reads into Studio.

## Baseline and isolation

Current-session starting upstream revision:
`c146f64d69f6b9b6217cbe7d7aa770f8d9ede227`.
Fetched origin and fast-forwarded the existing checkout from `98e6d8e` to that
revision. Four pre-existing modified files were preserved through a scoped stash
and restored: website README/browser proof smoke, development status and Stellar
guide. The original patch is retained locally outside the tracked release files.
Existing worktrees were inventoried without inspecting their contents; no branch,
worktree, PR or fork was created. This checkout remains on its pre-existing
`integration/readiness-milestone` branch. Only the coordinator integrates.

Upstream inspection found fourteen open issues and zero open PRs. The four jobs
in [baseline CI run 49582253546](https://github.com/Zyronix-protocol/Zyronix/actions/runs/49582253546)
passed at the starting revision. Local gh account `Oluwa-Laughter` has read-only
upstream access. The connected GitHub integration is already authenticated as
`phemysam1`, with administrator permission. No accounts or credentials were
changed or exported. Any upstream changes must use that integration with an
expected-head check and ordinary fast-forward semantics.

## Active milestone and ownership

| Owner | Files / responsibility |
| --- | --- |
| Coordinator | Integration, CI, overview documentation, regression checks and evidence |
| zk-inference specialist | New isolated BLS Horizon relation, Rust prover/CLI, Python verifier/decision consumer, schema and smoke |
| backend specialist | `services/nexus`, `docs/nexus.md`: authenticated local application vertical slice |
| SDK specialist | Python delegation module/tests/manual; additional read-only backend review |

The available four slots are used conservatively with one Cargo compiler job.
The machine has about 15 GiB RAM and 8 GiB swap; swap is full and available RAM
has been approximately 1.4–1.7 GiB. No unrelated processes were stopped.
The principal model was not changed; specialist roles use their installed model
configuration. No downloaded skills or new root dependency versions were used.

## Fresh baseline results

- `npm ci --ignore-scripts`: completed, 54 packages installed. Audit reports two
  moderate findings in the existing Freighter/semver chain; no forced downgrade.
- TypeScript serial regression: **49/49 passed** with unchanged test deadlines.
  The earlier parallel `npm test` run was 47/49: two existing passport CLI subprocess tests exceeded
  their fixed 10-second deadline and were SIGTERM-terminated without output.
  Isolated rerun under continued memory pressure also timed out. These are actual
  failures; no timeout was raised and no tests removed.
- Python SDK baseline: 23 passed; with delegation additions: 30 passed.
- Indexer: 53 passed; ML: 11 passed; independent reference verifier: 13 passed;
  provenance: 10 passed; storage/inventory: 14 passed.
- Root Rust workspace: 23 passed, one ignored resource test; release contract WASM built. Explorer build passed.
- Serial TypeScript regression rerun: 49/49 passed with unchanged test deadlines.
- Fresh reference ML and Atlas smoke scripts passed genuine proofs and independent verification.
- Nexus base: eight real HTTP tests passed; with agent registry/migration: eleven passed.
- Root release-WASM resource test passed: protocol 25, 36,379 bytes; register_profile 24,585,254 instructions and certify 37,372,013. Local synthetic BN254 host measurements only.
- Existing public website returned HTTP 200 on December 16. This is an HTTP
  availability observation, not a browser usability check or deployment receipt.

## Evidence boundaries and pending tasks

[Capability matrix](CAPABILITY_MATRIX.md) separates local implementation, WASM,
independent mathematical verification, signed Testnet evidence, audit and approval.
Historical receipts in the repository were inspected; no new signed Testnet
transactions, archival drill or public deployment have been performed this session.
No independent audit, ceremony, production release, Mainnet deployment or real-fund
transaction is claimed or authorized. All eighteen Mainnet gates remain subject
to their existing acceptance requirements.

Implementation and targeted testing are complete for Horizon, Nexus, the agent
registry and Python delegation. The former Nexus/Horizon integration work was
completed by `5e61e84` and `61924e5`; see the current upstream state above.
Do not close #23/#25/#26 based on partial acceptance evidence. Studio management,
fee-capped delegation CLI, signed delegation, archival recovery, larger Atlas/Veil,
provenance/governance and PQ interoperability remain subsequent milestones.

## Completed local commits and upstream integration

- `062eeac`: Python delegation client/tests/manual, 30 SDK tests passed.
  Integrated via the connected GitHub integration as upstream `cedab1c62e96d14310e450d19e3a35c6cda905de`,
  whose tree exactly matches the tested local commit. No force push or PR.
  [CI run 49797998870](https://github.com/Zyronix-protocol/Zyronix/actions/runs/49797998870)
  completed successfully: all four jobs passed.
- `886e0dc`: Nexus signed key-possession authentication and tenant API plus CI.
- `972503e`: tenant-owned agent registry, schema v2 migration, append-only
  versions, ownership transfer, declared runtime key rotation and terminal
  revocation. Metadata confers no Stellar or proof authority. Eleven HTTP and
  migration tests passed. Both backend commits were integrated as upstream `2faf567d985300e8c86e33695f075745c4a4254a` with the exact tested tree and expected-head checking. [CI run 49799606194](https://github.com/Zyronix-protocol/Zyronix/actions/runs/49799606194) completed successfully in all four jobs.
- Horizon2: new separately versioned off-chain relation and genuine native proofs,
  independent Python verification, wire schema, public cross-language fixtures,
  trusted request/key pinning and a persistent one-use decision consumer. Local
  measurement: 1,760 constraints, 1,757 witness variables, 521,856-byte compressed
  proving key, 1,248 verifying-key point bytes, 384 proof point bytes. Two measured
  proving samples: 13.367/13.485 s. Full method in `docs/horizon-inference.md`.

Security review found and fixed acceptance of ephemeral SQLite paths in the
inference decision consumer; actual CLI and regression tests reject them.
Rust also rejects contexts wider than the relying application's 248-bit encoding.
Read-only specialist review found no remaining blocker within the documented
local scope. This AI review is not an independent audit. Request/key trust and
persistent database integrity remain operator responsibilities.

## Final local inference/regression milestone

Local Horizon commit `015ed9f` includes the CI smoke gate. Ten Rust prover tests,
four public Horizon fixture tests, four fresh-proof tests, seven independent BLS
reference verifier tests, fresh BLS Atlas and all three Veil metric smoke paths
passed. Both malformed witness/context checks and the historical challenge/two
passport proof vectors passed their intended accept/reject checks. No lockfile
or root dependency changes. New Rust files and root workspace formatting pass.
The isolated BLS whole-workspace format check reports pre-existing formatting
in unrelated tests/metrics files; those files were not reformatted in this slice.

A second fresh Horizon run measured setup 13.454 s, prove 10.567/13.003 s,
native verification 162.898/223.720 ms, Python verification 1.5383 s and child peak
23,416 KiB. These are individual loaded-host observations; the manual preserves
the separate earlier complete run rather than combining them into percentiles.

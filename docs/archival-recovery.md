# Recover review grants and agent passports on a disposable ledger

The drill runs an isolated protocol 30 Stellar validator with an accelerated
clock. It emulates the Testnet passphrase to exercise the contracts' network
guards. All accounts, funds, shortened retention settings and signatures
are confined to this local chain. Its transactions cannot be looked up in
a public explorer.

## Run

Install the repository Rust toolchain with the wasm32v1-none target, Node
22.12 or later, Python 3, jq, curl, Stellar Core 30.0.0, Stellar RPC 30.0.1
and Stellar XDR 30.0.0. Use a clean checkout. Run `npm ci --ignore-scripts`
once. From the repository root, choose a new output file and run

```sh
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 bash scripts/test-archival-local.sh --delegation > recovery.json &&
node scripts/check-delegation-archival.mjs recovery.json
```

The runner fetches a pinned Quickstart protocol 30 settings file and checks
its digest. For offline operation set `ZYRONIX_P30_SETTINGS` to a local copy
of that exact file. The process starts its own Core, history server and RPC.
Never point a shared validator at this configuration. The temporary directory
contains synthetic witnesses, disposable signing material and setup data.
Leave automatic cleanup enabled. Share only the checked recovery JSON.

## What to inspect

1. Verify the issuer, registry and delegation executable hashes under
   `trust`. The harness builds the release artifacts and compares each
   live executable against its local bytes. It prepares three independently
   certified passports using synthetic Atlas16 proofs.
2. Check the six grant outcomes before expiry of storage. The first
   passport is revoked. The second certificate is revoked. A third passport
   supports an already consumed grant, a withdrawn grant, a short-lived
   expired grant and an unused positive control. An alternate disabled
   profile provides an independent check while the primary profile stays
   active.
3. Check the three code and instance renewal transactions. The 16 separate
   persistent records must all be live initially, then unavailable past
   their individual live-until ledgers. The SDK must demand restoration
   for an archived passport and an already consumed grant. This distinguishes
   archival from an isolated missing record.
4. Check the signed, explicit `restoreFootprint` operation. Simulation must
   cover exactly the intended read-write keys. A 25,000-stroop rent buffer
   is included under a 100,000,000-stroop cap. Compare key and value XDR
   hashes before and after. A second restoration request should be a no-op.
5. Compare authorization outcomes after recovery. The positive control must
   still be valid and submit successfully once. A second submission must
   fail and preserve its original receipt. Expiration, revocation and
   earlier consumption must still deny the five other cases.

## Troubleshooting

If the footprint is only partly archived or any recovered key remains
unavailable, the exercise fails. Check the recorded ledger, retention
window, executable pins and failing record labels before investigating
fees. Never replace missing state with a newly issued passport or grant.
A fresh command starts an independent network. An empty output file or a
failed command provides no evidence of recovery.

The offline checker verifies consistency and ordering of reported public
fields. It cannot authenticate ledger consensus, verify signatures from
hashes alone or establish current permission.

## Recorded local exercise

The [public evidence](deployments/local-delegation-archival-p30.json) was
generated on December 22, 2026, with Core 30.0.0, RPC 30.0.1, XDR 30.0.0,
Rust 1.94.0 and Node 26.8.1. Its source identifier refers to local commit
`3b628068b1715401f7ea7e0afe53d0dacb6d5197` on top of `1311977`, with tree
`b6ed156afdc3a3606c1421512535694d0545f5eb`. The integration commit can
differ. The receipt includes the actual WASM hashes.

| Observation | Local ledger | Result |
| --- | ---: | --- |
| Initial inventory | 129 | 16 live records, last TTL 283 |
| Archival | 286 | All 16 unavailable, SDK requests restoration |
| Explicit restore | 288 | All 16 key and value digests preserved |
| Positive control | 293 | One accepted review, subsequent replay denied |

The restore charged 62,696 stroops on a bid of 79,129. Simulation specified
11,808 bytes each for disk reads and writes. These values apply to the
disposable network configuration. The follow-up restore was a no-op.

From the repository root run `node scripts/check-delegation-archival.mjs`
to check the saved fixture. The checker reconstructs 15 ledger keys from
public IDs and checks the review key digest across snapshots. Run
`node --test sdk/typescript/test/archival-receipt.test.mjs` for mutation
checks against changes to identity, continuity, fees and denial outcomes.

# Storage maintenance

Soroban persistent entries and contract code/instance have limited ledger lifetimes. Expiry is not certificate revocation and must not be interpreted as a negative trust verdict. The authoritative policy read must fail closed if ledger restoration is required.

The `archival_passport_delegation` test exercises passport revocation, consumed
review receipts and revoked grants across a local SDK snapshot whose persistent
TTLs are shortened. The SDK restores those entries automatically when the
snapshot is loaded. This checks the preserved values and denial rules; it is
not a signed `restoreFootprint` transaction, a fee measurement, or Testnet
recovery evidence. Any live restoration still needs a separate pinned-footprint
simulation and a fresh authorization check afterward.
Because a fresh SDK environment does not carry native Rust function
registrations, the test harness reattaches the same native contract code at
the saved addresses before checking those preserved records.

A separate [signed local recovery drill](archival-recovery.md) exercises
an explicit restore transaction for 16 records across the issuer, registry
and delegation contracts. It includes a valid control and replay checks.

## Inspect and plan

From the repository root:

    python scripts/storage_maintenance.py docs/deployments/testnet.json --offline
    python scripts/storage_maintenance.py docs/deployments/testnet.json --threshold 10000 --target 100000

The receipt identifies the WASM, instance and one model, benchmark, profile, policy and certificate. Use an updated receipt for a fresh deployment; a historic Testnet receipt may be unavailable. The command verifies the Testnet passphrase, queries getLedgerEntries and reports remaining TTL in ledger units. It generates separate unsigned Stellar CLI build commands for entries below threshold or explicitly reported non-live. It never executes those commands, reads signing secrets or submits transactions. An absent entry is ambiguous; investigate reset, wrong contract, retention or archival with the provider. Do not recreate certificate state to hide missing history.

## Operator procedure

1. Pin the network and reviewed verifier deployment. Retain the receipt, current registry IDs and pre-operation certificate record (including revocation).
2. Inspect the seven keys. Investigate unknown results. For additional certificates, repeat with their actual identifiers.
3. Review each proposed build-only command. Use a controlled public source account and inspect the generated unsigned transaction and simulated resource fee. The network maximum TTL may constrain target values; adjust against actual simulation and current network parameters.
4. If needed, restore persistent entries first, then re-inspect and extend their lifetimes. Never attempt to restore temporary state with these commands.
5. Authorize and submit maintenance transactions separately through your approved signer. Record actual ledger, transaction hash and cost.
6. Re-read the certificate by its original ID and confirm all original fields and revocation are unchanged. Re-run the policy gate against the exact subject. Restoration must not bypass policy age or revocation.
7. Schedule regular inspections and retain the results; investigate gaps immediately.

## Simulate and authorize renewal or recovery

The TypeScript CLI adds receipt checks, transaction simulation, fee limits and optional submission. Use the Python planner above for an unsigned operator workflow. For the current Testnet reference deployment:

```sh
node dist/cli/main.js maintenance check docs/deployments/testnet.json
ZYRONIX_SOURCE_ACCOUNT="$SOURCE_ACCOUNT" \
  node dist/cli/main.js maintenance renew docs/deployments/testnet.json 130000 1000000
ZYRONIX_SOURCE_ACCOUNT="$SOURCE_ACCOUNT" \
  node dist/cli/main.js maintenance restore docs/deployments/testnet.json 1000000
```

The positional fee argument caps the transaction in stroops. If a validator reports insufficient refundable rent for a restore, pass `--rent-buffer STROOPS` before `--submit` and review the new simulation. The CLI adds the buffer to the refundable resource fee while enforcing the original total fee cap and exact footprint. Renewal takes a desired remaining ledger lifetime. Check the estimate and selected keys before adding `--submit` with an authorized `ZYRONIX_SOURCE_SECRET` in the environment. The CLI checks the RPC passphrase, matches a live instance to the receipt's executable, and accepts a simulation only when its read-only or read-write footprint exactly matches the requested keys. It re-reads the selected keys after a successful submission and identifies unresolved records.

Unavailable persistent entries can be expired, archived or absent. Verify the receipt before spending restoration fees. A restored certificate keeps the original identity, issuance and revocation flag. Recovery does not extend policy age. Maintenance submissions are limited to Testnet and loopback Standalone.

A governance-enabled receipt can opt into `"policy_head": true` and `"policy_versions": [1, 2, 3]` alongside its `policy` ID. Include every pinned version your consumers need. The immutable rule records have independent TTLs.

## Core V2 challenge storage

The TypeScript CLI accepts the completed `receipt.json` produced by the [Core V2 Testnet challenge runner](challenges-v2.md#run-the-challenge-lifecycle-on-stellar-testnet):

```sh
node dist/cli/main.js maintenance check /tmp/new-zyronix-challenge/receipt.json
ZYRONIX_SOURCE_ACCOUNT="$SOURCE_ACCOUNT" \
  node dist/cli/main.js maintenance renew /tmp/new-zyronix-challenge/receipt.json 150000 1000000
ZYRONIX_SOURCE_ACCOUNT="$SOURCE_ACCOUNT" \
  node dist/cli/main.js maintenance restore /tmp/new-zyronix-challenge/receipt.json 1000000
```

The footprint covers issuer code and instance, the admitted profile and issued certificate, both rounds, both model commitments and the successful submission. Each model or submission key binds its round and subject. The replay round has no submission key in the footprint because the runner verifies that no submission exists for that round. Inspection checks the deployed WASM and reports unavailable entries when RPC omits their TTL. Maintenance requires RPC to return the issuer executable that matches the receipt and verifies the exact simulated footprint before offering a fee-capped submission.

After a restoration, re-read each existing round, model commitment, submission and certificate from the pinned issuer. Check that round phase, transcript, certificate identity, revocation and policy age still match their original meanings. The [Core V2 archival exercise](#exercise-core-v2-archival-recovery-locally) uses a disposable protocol 30 ledger.

### Exercise Core V2 archival recovery locally

Install Stellar Core 30.0.0, Stellar RPC 30.0.1 and Stellar XDR 30.0.0, along with Node, the pinned Rust toolchain, Python 3 and jq. Run `npm ci --ignore-scripts` in the repository root and then run `./scripts/test-archival-local.sh --core-v2`.

The RPC, HTTP service and history server bind to loopback. The local network uses the Testnet passphrase because the Core V2 contract checks it. The ledger and transactions stay local. The script shortens persistent TTL, runs both challenge rounds with synthetic data, revokes the certificate and renews the surrounding issuer entries. After the target persistent entries expire, it restores their exact keys, compares the original and recovered XDR, and checks that the certificate stays revoked and a repeated certification remains denied. The program prints a local recovery receipt.

The [Core V2 local receipt](deployments/local-bls-challenge-archival-p30.json) records a certificate issued at ledger 102, revoked at 149, and recovered along with five challenge entries at ledger 214. The recovered keys and values matched their original XDR. The certificate stayed revoked and a second certification using its nonce was denied. Ledger 215 renewed the recovered entries. Restoration charged 21,949 stroops under the disposable configuration. The restore transaction set a 5,000-stroop refundable rent buffer within its total fee cap.

## Local protocol 30 reproduction

Install Stellar Core 30.0.0, Stellar RPC 30.0.1 and a compatible Stellar XDR CLI, plus the normal Rust and Node dependencies, Python 3 and jq. Run `./scripts/test-archival-local.sh` in a disposable development environment. The script starts loopback-only Core, a history server and RPC, uses a short persistent TTL and deploys the synthetic reference contract. It revokes the certificate, renews the surrounding entries, waits for expiry, restores the certificate, compares its key and value byte-for-byte, and verifies its policy still denies access. The local Standalone signing identity is derived from that network's public development passphrase. Logs and temporary state are removed by default.

## Validation status

Unit tests cover receipt keys, XDR shape, StrKey checksum, network mismatch, live/near-expiry/unknown/archived fixtures and unsigned planning. When the Stellar CLI is present, tests independently decode and re-encode each LedgerKey. The [local protocol 30 receipt](deployments/local-archival-p30.json) records a genuine issuance at ledger 79, revocation at ledger 80, renewal at ledger 82, archival observed at ledger 114, and restoration at ledger 115. The restored certificate's ledger key and value are byte-for-byte identical, its revoked flag remains true, and its policy continues to deny access. The confirmed restore charged 3,824 stroops and its simulation reported 440 bytes each for disk reads and writes. These fees and estimates refer to the disposable local configuration. A live Testnet read separately confirmed the seven base entries were accessible.

References: [getLedgerEntries](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgerEntries), [Stellar state archival](https://developers.stellar.org/docs/build/guides/archival).

## Agent Passport V1 registry storage (experimental)

The TypeScript maintenance CLI accepts a registry-only selector prepared from
independently verified deployment and issuance evidence. Use these fields:
`exercise: "agent_passport_v1"`, `network: "testnet"`, `completed: true`,
`contract` (passport registry address), `wasm_sha256` (registry WASM digest),
and `passport` (32-byte passport ID). These fields are selection inputs, not
proof that a deployment occurred. The [signed passport receipt](deployments/agent-passport-testnet.json) selects the first passport. For the second, create a reviewed selector using its exact ID and the same pinned registry fields.

Use the existing maintenance check, renew and restore commands with the selector.
The footprint contains registry code, instance and `Storage::Passport(id)`.
The pinned issuer's certificate, profile and policy are distinct contract entries
and must be inspected separately. The registry executable must be returned and
match its pin before a transaction is planned. Unknown TTLs are unavailable.
Duplicate or unrelated ledger responses are rejected, and the simulated
footprint and fee cap must match the requested operation. Do not recreate a
missing credential or infer issuance from a storage selector.

After recovery, compare the original persistent key and value XDR, confirm
revocation and expiry are unchanged, and repeat a pinned live authorization
check. Storage renewal does not renew a credential. If the registry instance
cannot be pinned, investigate with trusted deployment evidence.

The unit tests use synthetic RPC fixtures. The signed passport Testnet lifecycle and the [protocol 30 local archival drill](archival-recovery.md) use separate networks.

### Offline two-passport storage inventory

The signed synthetic Passport V1 receipt contains two passports plus a shared issuer
profile and policy. The standard-library planner independently reconstructs both
passport IDs and emits ten distinct LedgerKey XDR values, separated into registry
and issuer groups. Four individual selectors are compatible with the TypeScript
maintenance CLI. It never contacts RPC, reads secrets, or prepares or submits a
transaction. It only checks internal receipt consistency, not actual deployment,
proof validity, TTL or authorization. Authenticate both contract pins independently.

```sh
python3 scripts/passport_storage_inventory.py docs/deployments/agent-passport-testnet.json
python3 scripts/passport_storage_inventory.py docs/deployments/agent-passport-testnet.json --select registry-second > /tmp/passport-second-selector.json
node dist/cli/main.js maintenance check /tmp/passport-second-selector.json
```

Use a new output path for each selector. The corresponding `issuer-first` and
`issuer-second` selectors include the shared profile, policy and each certificate.
Do not restore or renew the issuer using a registry selector. Review each exact
footprint and fee estimate. The offline inventory is preparation for the separate
local archival drill, not evidence that recovery or renewal occurred.

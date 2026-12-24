# Agent capability passports v1 (experimental)

An agent passport binds a Stellar subject and controller to a specific, proven Core V2 evaluation. It is a separate Testnet-only contract and does not alter the issuer ABI. It is not a runtime attestation, digital identity for a human, arbitrary transaction proxy or delegation grant.

## Trust model

A deployer pins a trusted BLS issuer address and an immutable policy ID. Integrators independently authenticate the registry address, issuer WASM, network and policy before accepting any passport. The issuer's policy binds the admitted model, benchmark and verification key. A lookalike issuer can lie; a positive passport is not evidence of a trustworthy benchmark or setup ceremony.

Issuance requires subject, controller and admitted model-owner authorization. The contract reads the pinned issuer's policy, certificate and profile, checks the model and benchmark commitments against that profile, and requires a live positive `satisfies` result. It stores the subject, controller, certificate, profile, model and benchmark commitments, issuance ledger and exclusive expiration ledger. The expiration must fit within the certificate's policy age. Only one passport per subject/certificate per registry is allowed. The ID is SHA-256 of the Soroban XDR tuple (ZPASSV1, network ID, registry address, subject, certificate).

## Contract interface

| Method | Purpose |
| --- | --- |
| binding | Read immutable issuer and policy pointers |
| issue(subject, controller, certificate, model, benchmark, expires_at) | Issue with explicit authorization; returns passport ID |
| get(id) | Read historical passport, not an authorization verdict |
| authorized(id, subject, controller, model, benchmark) | Check expected identities and commitments, local expiry/revocation and live pinned issuer policy |
| revoke(id, actor) | Irreversibly revoke with subject or controller authorization |

A downstream consumer must supply independently expected values, require the actor's Soroban authorization for its own operation, and deny on false, errors, unknown contracts, missing state or archival. Never use indexer data or a historical issuance event to authorize an operation. There is no transferable credential or permission to move funds.

Rotation deliberately uses a new certificate and passport; revoke the old passport separately. No atomic rotation or account recovery is implemented. The subject or controller may revoke. The issuer administrator may revoke the underlying certificate or disable the profile, immediately invalidating the passport at the next live check. Model owners who need to withdraw evaluation approval must coordinate with the issuer administrator. There is no state deletion or automatic renewal; receipt-selected storage maintenance exists, and a [local archive/restore drill](#storage-recovery-evidence) has been recorded; archived entries and contract failures are not positive authorizations. Operators must preserve state and restore existing entries before use.

## Reproduce locally

From `experiments/bls12-381`:

    cargo test --locked --test agent_passport
    cargo build --locked --release --target wasm32v1-none --lib
    cargo build --locked --release --target wasm32v1-none -p zyronix-agent-passport
    ZYRONIX_BLS_WASM="$PWD/target/wasm32v1-none/release/zyronix_bls_experiment.wasm" ZYRONIX_PASSPORT_WASM="$PWD/target/wasm32v1-none/release/zyronix_agent_passport.wasm" cargo test --locked --test agent_passport release_wasm_passport -- --ignored --nocapture

The test generates a fresh genuine synthetic Atlas16 proof, admits the key, certifies the subject and exercises a separate passport contract. The same test can run against compiled release WASM. The test registers distinct subject, controller and model-owner authorization entries and checks that omitting any one denies issuance. It also issues a replacement passport with a fresh certificate and verifies denial after profile disabling. The account authorization harness is mocked. The proof and live issuer policy execute in Soroban.

## Storage recovery evidence

The [recorded local exercise](archival-recovery.md#recorded-local-exercise) of December 22, 2026 ran on an isolated, disposable protocol 30 network with an accelerated clock and an emulated Testnet passphrase. Sixteen persistent records, including three passports and their certificates, became unavailable past their TTL. One signed `restoreFootprint` transaction restored them with identical key and value digests. Afterwards the revoked passport, the revoked certificate and the other denial cases still denied, and the positive control was accepted once.

This is not a Testnet restore. It does not show Testnet fees or retention settings, restoration of any published Testnet passport, or current permission for any record. The offline checker verifies the consistency of the reported fields, not ledger consensus or signatures.

## Outstanding

Issue #24 remains open: independent authorization review, a Testnet archive/restore drill, a recorded TTL renewal of passport records, and additional integration examples. The signed Testnet lifecycle below is complete. No independent audit, production safety or Mainnet support is claimed. Scope is a credential for a precisely defined evaluation, not a proof of ongoing execution.


## TypeScript SDK (experimental)

Build with `npm ci --ignore-scripts && npm run build` at the repository root. Import `PassportClient` and `passportId` from `dist/sdk/typescript/src/passport.js`. Provide the registry and issuer addresses, both reviewed WASM digests and the immutable policy ID from an independent deployment configuration, not from an untrusted credential. The historical synthetic registry is published in the [receipt](deployments/agent-passport-testnet.json); do not treat it as a production trust anchor.

```ts
import { PassportClient, passportId } from "./dist/sdk/typescript/src/passport.js";

// Obtain trust and expected identity/model/benchmark from your application policy.
const client = new PassportClient(trust, simulationAccount);
const id = await passportId(trust.registry, expected.subject, certificateId);
const record = await client.get(id); // inspection only
let permitted = false;
try { permitted = await client.authorized(id, expected); }
catch { permitted = false; }
// This is only an off-chain simulation, not a grant to execute a transaction.
```

The SDK checks exact Testnet, both pinned live contract instances, immutable issuer/policy binding, canonical record fields and derived passport ID. It rejects restoration-required simulations and malformed responses. The caller must deny on false or any exception. RPC responses are trusted observations, not independently verified ledger consensus. Reads and simulations occur separately and may race state changes; a downstream contract must require the actor's authorization and make the live policy check atomically with its own action.

`client.issue(expected, certificateId, expiresAt)` and `client.revoke(id, actor)` construct unsigned Soroban operations. They do not check current network state, sign, submit, or gather required authorizations. Check `assertBinding()`, simulate, independently review the complete envelope and acquire all applicable signatures before submitting. The existing single-signer helper is not a substitute for multi-party Soroban authorization. The contract is the authority on expiry and owner authorization.

Run `npm test` for XDR builders, record validation, simulated RPC pinning and denial cases. The TypeScript tests use mocked RPC state. The Rust tests above exercise real proofs and contract integration. Signed Testnet deployment evidence is recorded below. Storage recovery has [local evidence only](#storage-recovery-evidence).

## Passport CLI

After building the TypeScript tools, run `node dist/cli/main.js passport --help`. Create a trust JSON file from an independently reviewed Testnet deployment and application policy. The file has five public fields.

| Field | Value |
| --- | --- |
| `registry` | Passport registry contract address |
| `registryWasm` | Registry WASM SHA-256 in lowercase hex |
| `issuer` | Core V2 issuer contract address |
| `issuerWasm` | Issuer WASM SHA-256 in lowercase hex |
| `policy` | Immutable issuer policy ID in lowercase hex |

Set `ZYRONIX_SOURCE_ACCOUNT` to a public Stellar account for RPC commands. The source must exist on Testnet for transaction preparation. `ZYRONIX_RPC_URL` defaults to the public Stellar Testnet RPC. A custom endpoint must report the exact Testnet passphrase. Supply IDs and commitments as 64 lowercase hex digits and supply the expected subject, controller, model and benchmark from application policy.

```sh
node dist/cli/main.js passport id "$REGISTRY" "$SUBJECT" "$CERTIFICATE"
node dist/cli/main.js passport get "$TRUST_JSON" "$PASSPORT"
node dist/cli/main.js passport check "$TRUST_JSON" "$PASSPORT" \
  "$SUBJECT" "$CONTROLLER" "$MODEL" "$BENCHMARK"
```

`id` derives the passport ID offline. `get` returns the record or `null` under `record`. Use it for historical inspection. `check` prints an `authorized` boolean from a live pinned simulation. A positive simulation exits with code 0, a denial exits with code 2, and invalid input, pin mismatches, unavailable state or RPC errors exit with code 1. A downstream contract must authenticate the actor and check the live pinned policy atomically with the action.

```sh
node dist/cli/main.js passport issue "$TRUST_JSON" "$SUBJECT" "$CONTROLLER" \
  "$CERTIFICATE" "$MODEL" "$BENCHMARK" "$EXPIRES_LEDGER" "$MAX_FEE_STROOPS"
node dist/cli/main.js passport revoke "$TRUST_JSON" "$PASSPORT" "$ACTOR" "$MAX_FEE_STROOPS"
```

Both commands check the live binding and simulate with Soroban authorization recording. These are separate RPC observations, and ledger state can change between them. Successful output includes the base64 envelope in `transaction_xdr`, the estimated total fee in `fee_stroops` and the recorded addresses in `authorizers`. The CLI uses only the public source account and emits unsigned XDR.

Issuance requires the subject, controller and admitted model owner. The CLI gets any additional model-owner authorization entry from the trusted RPC simulation. Before signing, independently confirm the owner address against the admitted profile, inspect the complete envelope and obtain the required Soroban authorizations and transaction signatures through your signer workflow. Revocation requires the selected subject or controller. Rebuild an expired envelope or one with a stale sequence. The CLI refuses preparation when the simulation requires restoration or the estimated fee exceeds the requested cap. See [Stellar RPC simulation](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/simulateTransaction) and [Soroban authorization](https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization).

## Signed synthetic Testnet exercise

The experimental runner uses five newly generated, in-memory faucet-funded
accounts: administrator/fee payer, benchmark owner, subject, controller and model
owner. It never loads an operator wallet, submits to Mainnet, or exports signing
secrets. It checks the RPC network, validates the exact recorded invocation and
independently expected authorizers, signs the role entries, and requires an
enforce-mode simulation before every multi-party submission. It omits each of
the three passport roles separately in negative simulations (no failing
transactions are submitted). It also checks duplicate issuance, wrong model,
invalid expiry, unrelated revoker and direct authorization against the contract.

Build from a clean checkout at the exact source revision:

```sh
npm ci --ignore-scripts
npm run build
cd experiments/bls12-381
cargo build --locked --release --target wasm32v1-none --lib
cargo build --locked --release --target wasm32v1-none -p zyronix-agent-passport
cargo build --locked -p zyronix-bls-prover
ZYRONIX_PASSPORT_WASM="$PWD/target/wasm32v1-none/release/zyronix_agent_passport.wasm" \
  node testnet-demo.mjs target/wasm32v1-none/release/zyronix_bls_experiment.wasm \
  target/debug/zyronix-bls-prover /tmp/new-passport-exercise "$(git rev-parse HEAD)" --passport
```

The runner produces two fresh synthetic proof-backed certificates and passports.
The first is revoked by the controller; the second retains its local record but
loses live validity when its issuer certificate is revoked. Review the public
receipt and independently verify both public vectors with the BLS verifier:

```sh
python3 -m pip install -r requirements.txt
python3 verify.py /tmp/new-passport-exercise/vector-first.json atlas16-bls12-381-threshold-v1
python3 verify.py /tmp/new-passport-exercise/vector-second.json atlas16-bls12-381-threshold-v1
```

The working directory must not exist. Only publish reviewed public receipt and
vector files; keep synthetic witness and development setup secrets private and
delete them when no longer needed. The receipt becomes completed only if all
checks succeed. The existing maintenance CLI can inspect the first passport
using the completed registry receipt. The runner is a synthetic integration
exercise, not a general-purpose signing service. A live completed receipt and
separate byte-identical archival recovery are required before claiming those
milestones; automated transport/signature tests alone do not establish them.

## Observed Testnet run

On December 14, 2026, the runner completed at source [5db5467](https://github.com/Zyronix-protocol/Zyronix/commit/5db5467e7924ac52e472d31494bb2f90387fc250), Rust 1.94.0, Stellar protocol 30. Five distinct faucet-funded accounts were used; no operator credentials or real funds were used. The [public receipt](deployments/agent-passport-testnet.json) records 12 successful transactions and seven denied simulations. Both [first](../tools/verify/fixtures/bls-passport-testnet/first.json) and [second](../tools/verify/fixtures/bls-passport-testnet/second.json) proof vectors passed independent Python supplied-key verification. The fixture tests reconstruct the profile, policy, proof context, certificate and passport IDs from XDR and verify the role sets and recorded fee limits.

| Operation | Ledger | Transaction |
| --- | ---: | --- |
| First passport issuance | 6244866 | [ac5a2d7](https://stellar.expert/explorer/testnet/tx/ac5a2d7e7d4a7ea8413e44fca00a95b000adbae60a25d764f8daa4074366a47d) |
| Controller revocation | 6244868 | [28ec179](https://stellar.expert/explorer/testnet/tx/28ec179597b38f44c55aff54cd01ae4c568120dd64c709440a4cddb26f79b7e2) |
| Second passport issuance | 6244874 | [af30046](https://stellar.expert/explorer/testnet/tx/af300464c2b43f81ae52bea8019ad040ed380ce4572ba9376c6bc2e514fd77fa) |
| Issuer revocation | 6244876 | [526489f](https://stellar.expert/explorer/testnet/tx/526489fc17f505e7d9b2cede7322b3480b2ce97bd8828b055609762391b3813e) |

Both passports passed live checks before revocation and denied afterward. The second record's local revocation flag remained false; live issuer invalidation denied it nonetheless. Wrong model, invalid expiry, duplicate passport, unrelated revoker and each missing subject/controller/model-owner signature were rejected in simulation. This run does not establish current chain availability, independent setup provenance, atomic downstream authorization, storage recovery or production readiness.

# Core V2 (BLS12-381) integration guide

Core V2 is the isolated BLS12-381 implementation in [experiments/bls12-381](../experiments/bls12-381). It is separate from the original BN254 reference described in [usage.md](usage.md) and [protocol-reference.md](protocol-reference.md); the two do not share keys, certificates, context domains or contracts. Everything here is experimental, unaudited, Testnet-only and uses synthetic data and development setup keys.

## What each claim rests on

| Label | Meaning | Core V2 items |
|---|---|---|
| **Testnet evidence** | Executed against Stellar Testnet; receipt and transactions linked | [Live challenge lifecycle](challenges-v2.md#observed-testnet-run). The earlier issuer and capability gate were built from [c0f9b2c](https://github.com/Zyronix-protocol/Zyronix/commit/c0f9b2c248a5a867146b4d417e8ca4edbbd07f88): admit, certify, publish policy, gate submit, revoke ([bls-testnet.md](bls-testnet.md), [receipt](deployments/bls-testnet.json)). The certificate is **revoked**; it is historical. |
| **Local host tests** | Rust tests against the Soroban host, plus release-WASM tests; not network fees | Current issuer source, including commit-before-reveal challenges ([challenges-v2.md](challenges-v2.md)), the capability gate ([capability-gate.md](capability-gate.md)), and certification. |
| **Offline research** | Off-chain proofs and verifiers only; no contract admits them | Veil16 precision/recall/F1 thresholds ([veil-metrics.md](veil-metrics.md)). |
| **Developer tooling** | Versioned client APIs and workspace | [BLS TypeScript and Python SDKs](bls-sdk.md) for reads and unsigned operations, plus the [public verification workspace](workspace.md). |
| **Planned** | Work tracked separately | Remaining CLI and workspace flows (#18 and #22), reviewed setup ceremony, and further bounded inference work (#26). Horizon inference has separately versioned evidence. |

The Testnet challenge uses a separate issuer from the earlier capability-gate exercise. Use the matching receipt and check live state before making an authorization decision.

## 1. Generate and verify a proof locally

From `experiments/bls12-381`, with the repository Rust pin and Python 3.12:

    cargo build --locked -p zyronix-bls-prover
    python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt
    PATH="$PWD/.venv/bin:$PATH" bash atlas-smoke.sh target/debug/zyronix-bls-prover

`atlas-smoke.sh` writes a synthetic 16-row witness with fresh salts into a private temporary directory (mode 0700, deleted on exit). It then runs `setup` (development key), `prove KEY WITNESS CONTEXT_HEX 12` and checks the public envelope with the independent py_ecc verifier `verify.py`. Altered statements must be rejected. Only the verifying key and proof are public; never publish `key.secret` or the witness.

To verify the published historical proof package without building anything:

    python3 verify.py ../../tools/verify/fixtures/bls-atlas16/vector.json atlas16-bls12-381-threshold-v1

## 2. Public inputs and identifiers

The issuer verifies Groth16 with exactly five public inputs, in this order:

| # | Input | Source |
|---|---|---|
| 0 | `model_commitment` | Admitted profile |
| 1 | `benchmark_commitment` | Admitted profile |
| 2 | `context` | `context(profile, subject, nonce)` on the issuer |
| 3 | `metric` | Caller; must lie within the relation bounds (Atlas16: minimum correct rows out of 16) |
| 4 | `evidence` | Proof envelope |

`context` is SHA-256 of the XDR tuple (`ZYRONIX2`, network ID, issuer contract address, profile ID, subject, nonce), with the first byte cleared to fit the scalar field. A proof is therefore bound to one network, one issuer contract, one profile and one subject: call the issuer's `context` method for the exact issuer you will submit to, before proving. For a challenge round, fetch `challenge_nonce(round, subject)` first and pass that nonce (see [challenges-v2.md](challenges-v2.md)).

Derived identifiers (SHA-256 over XDR):

- certificate ID: (`ZCERTV2`, profile ID, subject, nonce)
- policy ID: (`ZPOLV2`, policy), where policy is { profile, minimum, max_age_ledgers }

`certify(profile, subject, metric, evidence, nonce, proof)` requires the subject's authorization and exact Testnet, and refuses a repeated certificate ID.

## CLI and SDK reproducibility

From the repository root, inspect the same real public package using the Rust
CLI (the expected relation is supplied independently):

    cargo run --locked -p zyronix-prover -- inspect-public atlas16-bls12-381-threshold-v1 tools/verify/fixtures/bls-atlas16/vector.json

The result is structural only. Compare its ordered public inputs to the
TypeScript quickstart in the next section. The pairing check in section 1
is separate and uses the supplied key, not trusted on-chain admission.

For public SDK and CLI entry points, use [BLS SDK](bls-sdk.md) rather than
the legacy BN254 command shapes. The independently pinned gate example in
section 4 is the runnable contract consumer integration.

## 3. Read the historical certificate

Testnet identifiers from the [receipt](deployments/bls-testnet.json):

| Item | Value |
|---|---|
| Issuer | `CBXKFN3HMAAD45KUT7TFG7WDSOFHSWK5REZMOLGDYW4VIH62JUI4OJ4Q` |
| Profile | `11347fcd1f0acbb2888073993309342f5177afec2c9c32f4753307758344f86f` |
| Certificate (revoked) | `de23edf546fb1c612d5c7cdb25a6c35b84c73056d45a9d248c01e95fd1ae3dc7` |
| Policy | `7c703d8285fa866df61a101bc3b7a028cb734a0524521b7b9b9067206335fc57` |
| Capability gate | `CCE5HIEUVJOTW2AEPMDROUU4LN45MPEWHDTNLGC3DCNWPGWCYRMFDEVZ` |

From the repository root, run the checked-in read-only tutorial:

    npm ci --ignore-scripts
    npm run build
    node examples/core-v2-quickstart.mjs

The default offline mode prints the exact ordered public inputs, checks metric and evidence against the historical receipt, and reports `encoding_only` and `authorized: false`. It does not establish a pairing result or live trust. To independently verify the pairing, run the command in section 1. Optional `node examples/core-v2-quickstart.mjs --live` checks Testnet and the receipt's pinned issuer WASM before reading the certificate. It never signs or submits a transaction; unavailable or archived issuer state fails closed.

The receipt records metric 12 and a subsequent revocation. An unavailable contract, archived entry, RPC failure or missing certificate leaves the live state unknown. Use the [pinned issuer and live policy checks](bls-sdk.md) for authorization.

## 4. Consume a policy from another contract

[gate/src/lib.rs](../experiments/bls12-381/gate/src/lib.rs) is the reference consumer. Its rules, which a downstream contract should copy:

1. Pin the issuer address and policy ID at construction; do not make them mutable.
2. Require exact Testnet (the gate compares the network ID) and the subject's `require_auth()`.
3. Call the issuer's live `satisfies(policy, certificate, subject)` with `try_` and treat anything other than `Ok(Ok(true))` as denial.
4. Make each recorded action idempotent (the gate stores one receipt per subject/action and emits `review_accepted`).

`satisfies` returns false for a revoked or wrong-subject certificate, a profile mismatch, a metric below the policy minimum, a disabled profile, a relation mismatch, or a certificate older than `max_age_ledgers`. A stored receipt is history, not a continuing grant. Users must independently authenticate the issuer WASM, network and policy; a malicious issuer can return true.

From `experiments/bls12-381`, run the consumer tests (Atlas proof issuance, wrong subject, threshold, missing authorization, expiry, duplicate action, revocation, wrong network):

    cargo test --locked --test policy_gate
    cargo test --locked --test certification
    cargo test --locked --test challenge

## Contributor entry points

- Contract: [src/registry.rs](../experiments/bls12-381/src/registry.rs) (profiles, certificates, policies) and [src/challenge.rs](../experiments/bls12-381/src/challenge.rs) (rounds).
- Prover CLI: [prover/src/main.rs](../experiments/bls12-381/prover/src/main.rs) (`setup`, `prove`, `commitments`, `describe`, `metrics-*`).
- Independent verifier: [verify.py](../experiments/bls12-381/verify.py).
- Live exercise script (spends faucet Testnet XLM and submits transactions): [testnet-demo.mjs](../experiments/bls12-381/testnet-demo.mjs), documented in [bls-testnet.md](bls-testnet.md).
- CI job `bls-experiment` in [.github/workflows/ci.yml](../.github/workflows/ci.yml) runs the local certification, challenge and gate suites and the release-WASM checks.

Changing the public ABI (function signatures, event shapes, context or ID derivation) needs coordination on an issue first; consumers and SDKs depend on it.

# Experimental Core V2 SDK authoring

The TypeScript `sdk/typescript/src/bls.ts` and Python `zyronix.bls` modules explicitly separate BLS12-381 from the reference BN254 interface. Both expose admission, immutable policy, certification and challenge operation builders. No builder signs or submits a transaction. Select the expected relation independently; Veil metric keys cannot be admitted under an Atlas profile. The encoder validates canonical coordinates but does not replace subgroup or pairing checks.

The challenge seal hashes the Soroban ScVal vector XDR with domain ZSEALV2, exact Testnet network hash, issuer, curator, round salt, deadlines, benchmark commitment and opening. Choose independent unpredictable nonzero salts/openings and retain the opening privately until reveal. Deadline checks in builders enforce ordering, not current ledger or TTL eligibility. Use the latest challenge-capable deployment; the historical BLS issuer in docs/deployments/bls-testnet.json does not have these methods.

```ts
import { BlsClient, challengeSeal } from "./dist/sdk/typescript/src/bls.js";
const client = new BlsClient(issuer, source);
await client.assertIssuer(independentlyExpectedWasmHash);
const seal = await challengeSeal(issuer, windows, benchmarkCommitment, opening);
const op = client.challengeCreate({ ...windows, seal });
// Simulate op, inspect the envelope, obtain all required Stellar authorizations, then submit.
```

Python `challenge_seal(issuer, windows, benchmark, opening)` produces the same encoding; `BlsClient.challenge_create(account, config)` returns an unsigned envelope. In Python, call `client.assert_issuer(expected_wasm_hash)` before trusting a read. It requires Testnet, a live contract instance and that exact executable. The SDK is experimental. It does not establish production key provenance, runtime inference, or a live challenge deployment. Consult [challenge protocol](challenges-v2.md), [Testnet evidence](bls-testnet.md) and [security policy](../SECURITY.md).

## Command line

Use [`zyronix core-v2`](core-v2-cli.md) to read a pinned issuer and prepare unsigned transactions.

## Rust contracts

A Soroban contract can call the issuer with the opt-in `v2` feature of `zyronix-sdk`:

```toml
zyronix-sdk = { path = "crates/sdk", features = ["v2"] }
```

```rust
// `issuer` and `policy` come from this contract's own configuration, never from the request.
subject.require_auth();
if !zyronix_sdk::v2::satisfies(&env, &issuer, &policy, &certificate, &subject) {
    return Err(Error::Denied);
}
```

`v2::CoreV2Client` covers the full registry and challenge interface with typed errors.
`v2::satisfies` treats a missing contract, trap or decoding failure as a denial. It does
not check the issuer's executable, so pin that separately. The feature is off by
default because the v1 contract links this crate and must build to unchanged bytes.

`experiments/bls12-381/tests/sdk_v2.rs` runs the client against the real contract
with a genuine proof and compares simple type encodings and all error codes. Host
authorization is mocked there. Run it with `cargo test --locked --test sdk_v2`
from `experiments/bls12-381`.

## Shared wire vectors

`sdk/typescript/test/fixtures/core-v2-wire.json` holds the exact arguments of all
nine registry and challenge writes. A Rust test produces them by running the
current contract with the published December 8 proof at the original issuer
address. It must reproduce the profile, context and certificate values recorded on
Testnet. The TypeScript and Python tests then require identical bytes. Regenerate only
after an intended encoding change: delete the file and run
`cargo test --locked --test wire_vectors -- --ignored` from `experiments/bls12-381`.

Run npm test and python -m unittest discover -s sdk/python/tests after installing the pinned dependencies.

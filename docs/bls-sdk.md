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

Python `challenge_seal(issuer, windows, benchmark, opening)` produces the same encoding; `BlsClient.challenge_create(account, config)` returns an unsigned envelope. Python reads use the Testnet passphrase but the caller must independently validate RPC network and issuer WASM before trusting any result. The SDK is experimental. It does not establish production key provenance, runtime inference, or a live challenge deployment. Consult [challenge protocol](challenges-v2.md), [Testnet evidence](bls-testnet.md) and [security policy](../SECURITY.md).

Run npm test and python -m unittest discover -s sdk/python/tests after installing the pinned dependencies.

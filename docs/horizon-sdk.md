# Horizon2 TypeScript client

The experimental [Horizon2 contract](horizon-inference.md) records either binary
decision. Only output 1 can be consumed. Both writes require the subject
account as transaction source in this client. Signing and submission stay with
the application. Neither write alone proves that an application accepted a review.

## Offline example

Run from the repository root with Node 22.12 or later. The example reads two
public native-contract vectors and checks the exact context, receipt ID and
unsigned record operation for each. The verifier address is synthetic and
the example's WASM pin is inert. Never deploy these development pins.

```sh
npm ci
npm run build
node sdk/typescript/examples/horizon.mjs
node --test sdk/typescript/test/horizon.test.mjs
python3 -m venv /tmp/horizon-check
/tmp/horizon-check/bin/python -m pip install -r experiments/bls12-381/requirements.txt
/tmp/horizon-check/bin/python sdk/typescript/test/check_horizon.py
cargo test --locked --manifest-path experiments/bls12-381/Cargo.toml --test horizon_sdk
```

The TypeScript RPC responses are synthetic. Python independently checks the
key, context and both proof equations. Rust admits the key and records both
proofs in the native contract at ledger 100 with mock authorization. It
checks the saved IDs, denies output 0, consumes output 1 once and rejects
replay. The ignored Rust regeneration test creates a missing JSON fixture using a
new randomized development setup. Its proving key stays in memory.

## Prepare a Testnet request

Use an independently reviewed configuration for each application. Supply the
Testnet contract address, deployed WASM SHA-256, profile ID, verification key
fingerprint and inference model commitment. Use lowercase 32-byte hex for
digests and commitments. Keep the review action, subject, input commitment
and ledger deadline under application control. Never copy pins from the prover.

```js
import { Networks } from "@stellar/stellar-sdk";
import {
  HorizonClient, horizonContext, horizonNonce, horizonReceiptId,
} from "./dist/sdk/typescript/src/index.js";

const trust = {network: Networks.TESTNET, verifier, verifierWasm, profile, keyDigest, model};
const client = new HorizonClient(trust, subject);
const request = {subject, action, input, expiresAt, nonce: horizonNonce(expiresAt)};
const context = await horizonContext(trust, request);
const receiptId = await horizonReceiptId(profile, request);
// Ask the private prover to run horizon-prove KEY WITNESS CONTEXT_HEX.
const unsigned = await client.record(request, vector, maxFeeStroops);
// Review, sign and submit outside this SDK. Wait for confirmed success.
const historical = await client.receipt(request);
if (historical?.output === 1 && !historical.consumed) {
  const unsignedUse = await client.consume(request, maxFeeStroops);
  // Review, sign, submit and wait for confirmed success before reading again.
}
```

The nonce encodes an exclusive big-endian ledger deadline and 28 fresh
random bytes. Keep its lifetime within the admitted maximum. Persist the full
request. The contract hashes an XDR tuple containing a domain, profile,
subject and nonce for its ID. The ID omits the action, input and verifier.
Always check the entire receipt against the expected request and verifier.

Offline parsing checks canonical field encodings, the key digest and request
binding. The contract verifies the proof. The client checks the network and
executable and compares the contract's request context against its own
calculation. It requires an exact source-only authorization tree, a matching
return value and a fee within the caller's cap. `HorizonError.code` separates
`PIN`, `REQUEST`, `DEADLINE`, `RESTORE`, `SIMULATION`, `AUTH`, `FEE`,
`INVALID`, `RECEIPT` and `DENIED`. A restore requirement needs separate
operator review. RPC transport failures may propagate directly.

A receipt lookup includes expired, consumed or disabled-profile history.
A missing receipt may reflect archival. Simulation is a point-in-time check.
A profile can be disabled or a receipt consumed before submission. Rely on a
trusted RPC and confirmed ledger results, and independently review executable
upgrade controls. This client supplies no Mainnet support or audited setup.

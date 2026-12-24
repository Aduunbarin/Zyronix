# Scoped review delegation V1 (experimental)

A passport establishes a particular evaluation capability, not unrestricted
authority to act. This separate downstream consumer implements one concrete
non-financial operation: a controller may authorize the passport subject to
record one review digest. No arbitrary target, function dispatch, fund transfer,
custom-account signing proxy, or runtime inference claim is supported.

## Binding and state

The constructor pins an independently selected Passport V1 registry, Core V2
issuer and immutable policy. It requires exact Testnet and checks the registry
binding. All three contracts must be distinct. The target is the review contract
itself and the only delegated function is `submit`. Pin all three reviewed
executables independently; a dishonest registry or issuer can lie. The consumer
has no mutable binding or upgrade entry point.

A scope contains passport ID, subject, controller, model and benchmark
commitments, a nonzero 32-byte action digest, a nonzero 32-byte nonce, and an
exclusive expiry ledger. The application defines the review digest's meaning
outside this contract; it must use a canonical, context-bound encoding and must
not publish sensitive review contents. A nonce distinguishes exact scopes; it is
not a globally consumed counter. The grant ID is SHA-256 of canonical Soroban
SCVal XDR for the tuple
`(ZDELV1, network_id, target_address, submit, Binding, Scope)`.
The two struct fields encode as sorted SCMaps. Binding includes registry, issuer
and policy. Scope binds the exact action argument, subject and controller.
The contract stores immutable scope and issuance ledger, plus consumed and
revoked flags. No credential or receipt can be deleted or transferred.

| Function | Authority and behavior |
| --- | --- |
| binding() | Historical immutable configuration |
| grant(scope) | Controller authorizes the exact scope; checks current passport and issuer policy, valid expiry bounded by passport expiry, nonzero nonce/action and no existing grant/review |
| get(id) | Historical grant inspection, not authorization |
| submit(id, subject, action) | Subject authorizes exact invocation; checks unconsumed/unrevoked grant, exclusive expiry, exact action and subject, pinned live passport/issuer validity; atomically marks consumed and writes receipt |
| revoke(id, actor) | Subject or controller authorizes withdrawal; idempotent and irreversible |
| receipt(subject, action) | Historical review receipt containing grant and accepted ledger |

A second grant for an already accepted subject/action is denied. Competing grants
with different nonces for an unsubmitted action are possible, but only one can
produce the receipt. Revocation of a grant or passport, disabling the profile,
or issuer certificate revocation prevents subsequent submission. A successful
past submission stays historical; it is not a continuing permission. Network
guard, host failures and failed cross-contract reads never permit a submission.
TTL is not expiry: a longer storage lifetime cannot extend authorization.
Persistent grant and receipt state must be preserved through archival. A
[local drill](#storage-recovery-evidence) has restored both; no Testnet restore
or grant-specific operator tooling is demonstrated yet.

Error codes: Network=1, Denied=2, Duplicate=3, InvalidScope=4, Missing=5.
Missing signer or invalid XDR can fail at the host boundary. Each consumer
must treat failures as denials.

## TypeScript integration

The experimental `sdk/typescript/src/delegation.ts` exports `DelegationClient`,
`grantId`, `scopeValue` and strict nested grant decoding. Use an independently
authenticated configuration with target/targetWasm, registry/registryWasm,
issuer/issuerWasm and policy. Read methods verify the exact Testnet network,
all three live executable pins and both registry and consumer bindings.
Reconstructed grant IDs must match the requested ID. Restoration-required
simulations, malformed responses and wrong pins are rejected.

```ts
import { DelegationClient, grantId } from "./dist/sdk/typescript/src/delegation.js";

const client = new DelegationClient(trust, simulationAccount);
await client.assertBinding();
const id = await grantId(trust, scope);
const grantOp = client.grant(scope); // unsigned; controller authorizes
const historical = await client.get(id); // historical inspection only
const submitOp = client.submit(id, scope.subject, scope.action); // unsigned
const revokeOp = client.revoke(id, scope.controller); // unsigned
```

The builders never sign, broadcast, or confer authority. Obtain appropriate
signatures, inspect the exact transaction, enforce fees, and simulate against
trusted RPC. RPC snapshots can race; only the contract's atomic submit is a
decision at execution. The fixture in
[delegation-v1.json](../tools/verify/fixtures/delegation-v1.json) is a public XDR
vector from a local release-WASM host invocation, not a public ledger receipt.

## Reproduce and measured resources

From the BLS workspace:

```sh
cargo test --locked --test agent_passport
cargo build --locked --release --target wasm32v1-none --lib
cargo build --locked --release --target wasm32v1-none -p zyronix-agent-passport
cargo build --locked --release --target wasm32v1-none -p zyronix-review-delegation
ZYRONIX_BLS_WASM="$PWD/target/wasm32v1-none/release/zyronix_bls_experiment.wasm" \
ZYRONIX_PASSPORT_WASM="$PWD/target/wasm32v1-none/release/zyronix_agent_passport.wasm" \
ZYRONIX_DELEGATION_WASM="$PWD/target/wasm32v1-none/release/zyronix_review_delegation.wasm" \
cargo test --locked --test agent_passport release_wasm_passport -- --ignored --nocapture
```

From root run `npm ci --ignore-scripts && npm test`. The Rust host uses fresh
genuine Atlas16 proofs and real issuer/passport contract execution with explicit
mocked authorization trees for the controller and agent, not live signatures.
Tests deny wrong signer, wrong function auth, wrong target, action, subject,
controller, model, benchmark and passport, invalid expiry, duplicate and competing
grants, replay, missing revocation authorization, direct grant/passport revocation,
upstream certificate revocation, disabled profile and wrong network. Failed
submissions do not consume the grant.

Local LAUGHTER, Rust 1.94.0, protocol-25 host, December 15, 2026, tested changes
based on main d83f82b. Release WASM: 21,040 bytes, SHA-256
`21c311fa62f915cdbd8434d50eb42fae15283718c2fbf38258bbea42665ff0bf`.
The initial 32 KiB size ceiling and 20M-instruction local grant/submit ceilings
are explicit experimental regression limits, not network maximums.

| Operation | Instructions | Memory bytes | Ledger writes / bytes |
| --- | ---: | ---: | ---: |
| grant | 3,119,112 | 6,305,026 | 2 / 732 |
| submit | 3,052,093 | 6,268,945 | 3 / 992 |

Both native and release-WASM integration tests passed. All 49 TypeScript
tests (four new) and six release-manifest tests passed. The local host's
resource estimate is not a signed Testnet fee or production throughput claim.
The release manifest now includes the fourth experimental contract.

## Signed Testnet review delegation

At [d3ddde7](https://github.com/Zyronix-protocol/Zyronix/commit/d3ddde7783ac43a50a5ae822207ddb5e249b992c)
five disposable accounts completed 26 transactions and 17 negative simulations
on protocol 30. The [review submission](https://stellar.expert/explorer/testnet/tx/28d001c5b3b65c072a02abf4044d4b3d162f227d663a061367bc79344fb8007e)
consumed one grant at ledger 6,335,915 and cost 194,683 stroops.
The delegation WASM measured 21,048 bytes. All three public Atlas16 proofs
passed independent Python verification against the supplied key.
The run ended with a disabled profile. Use the historical example in Studio
at `/#delegation` for inspection only. Use fresh active credentials for writes.
See the [public receipt](deployments/delegation-testnet.json) and
[reproduction instructions](delegation-v1.md#reproduce-the-signed-testnet-exercise).
The runner signed the live transactions. Browser checks used synthetic wallet
flows and live historical reads via a local RPC relay. Freighter signing with
a real extension, a Testnet archive/restore drill and independent review remain
open. The [unsigned CLI](delegation-cli.md) adds fee-capped simulation and
historical reads. The [Python SDK](delegation-python.md) provides unsigned
builders and pinned historical inspection with cross-language grant-ID tests.

## Storage recovery evidence

The [recorded local exercise](archival-recovery.md#recorded-local-exercise) of
December 22, 2026 ran on an isolated, disposable protocol 30 network with an
accelerated clock and an emulated Testnet passphrase. Sixteen persistent records,
including six grants and one review receipt, became unavailable past their TTL.
One signed `restoreFootprint` transaction restored them with identical key and
value digests. Afterwards the consumed, withdrawn and expired grants and those
behind a revoked passport or certificate still denied. The unused control grant
was accepted once, its replay failed and the original receipt was preserved.

This shows replay-state preservation on that local network only. It is not a
Testnet restore, does not show Testnet fees or retention settings, and does not
establish current permission. The offline checker verifies the consistency of
the reported fields, not ledger consensus or signatures.

## Remaining gates

Issue #25 remains open for a Testnet archive/restore drill, including replay-state
preservation there, and for independent security review. Freighter signing with
a real extension is also undemonstrated. The scope is not a general-purpose
delegation protocol, digital identity, proof of live inference or an independently
audited production authorization system. Mainnet guards are unchanged.

## Reproduce the signed Testnet exercise

Use Node 24, Python 3.12, the repository Rust pin and a clean checkout.
The runner uses five in-memory Testnet keypairs and Friendbot. It needs
outbound HTTPS to Friendbot and Stellar Testnet RPC. Run from the root.

```sh
set -eu
npm ci --ignore-scripts
npm run build
python3 -m venv .venv-verify
.venv-verify/bin/pip install -r experiments/bls12-381/requirements.txt
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
cd experiments/bls12-381
cargo build --locked --release --target wasm32v1-none --lib -p zyronix-bls-experiment -p zyronix-agent-passport -p zyronix-review-delegation
cargo build --locked -p zyronix-bls-prover
wasm="$PWD/target/wasm32v1-none/release"
export ZYRONIX_PASSPORT_WASM="$wasm/zyronix_agent_passport.wasm"
export ZYRONIX_DELEGATION_WASM="$wasm/zyronix_review_delegation.wasm"
out="$(mktemp -d)/exercise"
node testnet-demo.mjs "$wasm/zyronix_bls_experiment.wasm" target/debug/zyronix-bls-prover "$out" "$(git rev-parse HEAD)" --delegation
for role in first second third; do
  ../../.venv-verify/bin/python verify.py "$out/vector-$role.json" atlas16-bls12-381-threshold-v1
done
echo "$out/receipt.json"
```

Keep the directory private. Only the completed receipt and three public
vectors are candidates for publication after review. Discard setup and
witness files securely. A failed run requires a fresh directory and identities.

The controller grants one exact review digest. The subject submits it and
the runner reads the consumed grant and immutable review back. A second
deployment checks target isolation. Separate scopes cover withdrawal,
exclusive ledger expiry and invalidation through the passport, certificate
and profile. The runner waits for actual ledger advancement. Entries under
`denials` are rejected simulations. Only `transactions` records submitted
successes and charged fees. A historical review remains visible after
invalidation. New actions always require a fresh live contract check.

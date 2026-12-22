# Signed Horizon2 Testnet exercise

This opt-in runner uses the dedicated `horizon-wasm` build and the
[Horizon SDK](horizon-sdk.md). It creates disposable administrator and
subject accounts through Friendbot. It accepts no signing secrets, RPC
overrides, real funds or Mainnet configuration. The exercise is synthetic
and disables its development profile at the end.

## Reproduce

Use the repository Rust toolchain, Node 22.12 or later, and Python with
`experiments/bls12-381/requirements.txt` installed. Use a fresh checkout
of the desired revision with the default Cargo target directories. From
the repository root run the following single command, choosing an unused
absolute output path. The final argument caps each transaction's total
fee in Testnet stroops.

```sh
ZYRONIX_VERIFY_PYTHON="$(command -v python3)" bash scripts/horizon-testnet.sh /tmp/horizon-receipt.json 500000000
```

The build checks the WASM exports. The runner compares its SHA-256 against
the upload result and the live executable before admission. The SDK also
checks the network, executable, request context and source authorizations.
The local private data and temporary development proving key are removed
on exit. No setup secret, account key or witness belongs in a public
receipt. An interrupted run can leave an incomplete JSON file or a temp
directory. Start over with a new output path and fresh accounts.

The circuit digest is SHA-256 of `prover/src/horizon.rs`. The setup digest
is SHA-256 of the public key's compact JSON in the prover's field order.
These are development metadata only. A source revision describes the
contract, prover and SDK used, without attesting to a trusted setup.

## Check an exported public receipt offline

```sh
npm ci
npm run build
node experiments/bls12-381/validate-horizon.mjs /tmp/horizon-receipt.json
```

The validator checks the schema, identities, transaction ordering, charged
fees against limits, nonce deadlines, receipt IDs, contexts, observed state
transitions and expected denial codes. It cannot authenticate an RPC, fetch
transactions, prove finality or recompute a proof from its hash. Verify
transactions independently by hash while Testnet history remains available.
The [offline SDK vectors](horizon-sdk.md) separately demonstrate proof
verification with Rust and Python.

A completed run includes eleven signed transactions. Only the `transactions`
map represents ledger submissions. For every request the runner verifies
a fresh genuine proof in Python before attempting recording. The eight
`denials` are rejected simulations with separate request IDs. The positive
control is consumed once before replay. A fresh receipt is used for each
duplicate record, wrong action, wrong subject, zero output and disabled
profile test. The disabled case first passes consumption simulation.
The expired request and swapped input fail before creating a receipt.
Each denial is followed by a state check. `instructions` and `writeBytes`
come from simulated resource budgets. `fee` is the charged ledger fee.

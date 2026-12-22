# Signed Horizon2 Testnet exercise

## Confirmed exercise on December 22, 2026

[Receipt](deployments/horizon-testnet.json) · [RPC event capture](../services/indexer/fixtures/horizon-testnet-events.json) · [Source](https://github.com/Zyronix-protocol/Zyronix/tree/371acbcc5bc02e4444c365e1303fc05c552d33ef)

Protocol 30 verifier `CCUKFGFJG374X2RNWGZE5ARDHUME5JXLUUXIDFGLP7DBPM3P2CGMKOHD`
ran the 28,506-byte Horizon executable. The profile was disabled at ledger
6382385. Do not use the historical development profile for new requests.

| Signed transaction | Ledger | Charged stroops | Simulated instruction budget | Signed bytes |
| --- | ---: | ---: | ---: | ---: |
| [upload](https://stellar.expert/explorer/testnet/tx/87cc9659c0e39d5a8e92dfcc99553fabf2d49a22413a47158106f915fc40c50e) | 6382356 | 71,298 | 26,083,856 | 28,756 |
| [deploy](https://stellar.expert/explorer/testnet/tx/947620aa05d05aa0a447798f001c9b3c00662fbc46296efa1b43884e921b221e) | 6382357 | 7,710,789 | 1,110,004 | 736 |
| [admit](https://stellar.expert/explorer/testnet/tx/de1f1892059cf5e899b089dd295b59f33b4427236f7115c7f34fc9d11701eafb) | 6382358 | 81,351,246 | 10,024,121 | 3,848 |
| [record_accepted](https://stellar.expert/explorer/testnet/tx/ac1601ea4985e0660874fff2c727c476a7d39e5a6dea96961ca9566d26e41139) | 6382361 | 25,200,149 | 67,897,872 | 2,032 |
| [consume](https://stellar.expert/explorer/testnet/tx/febdd751f42e03ec40ec54e083b1877d46da3106a94d4f19dd6332afe4ea6ab7) | 6382363 | 4,745 | 1,021,887 | 880 |
| [record_duplicate](https://stellar.expert/explorer/testnet/tx/38d0f28ea57c9cad2410246cc5cac1f8ac6360edc1657f334a55cb87744ed8f4) | 6382366 | 25,200,149 | 67,897,872 | 2,032 |
| [record_wrong_action](https://stellar.expert/explorer/testnet/tx/d4815dc34bdbfd40ee092ca41379b7cb6e9458e0bf99a31ba19e03915443636d) | 6382369 | 25,200,149 | 67,897,976 | 2,032 |
| [record_wrong_subject](https://stellar.expert/explorer/testnet/tx/ef9932a600afa32c381ae5836693ee95066942ba2e48ab27f86d840f37ad1e52) | 6382372 | 25,200,149 | 67,897,872 | 2,032 |
| [record_zero](https://stellar.expert/explorer/testnet/tx/c3ee9308d71073b087b9ebf159541bccd5b1cd14cefabd191ea8517c32a23dde) | 6382376 | 25,200,149 | 67,897,872 | 2,032 |
| [record_disabled](https://stellar.expert/explorer/testnet/tx/f4c6268c5bb436a0d550bccc86f781242758594c194831d85bcfa91c7003decb) | 6382383 | 25,200,149 | 67,897,976 | 2,032 |
| [disable](https://stellar.expert/explorer/testnet/tx/68501872b71bfdceab3d2632f61c77fcaab36ab99fa458398eeae2744fb7f335) | 6382385 | 4,353 | 928,074 | 600 |

Total charge across the 11 confirmed calls was 240,343,325 Testnet stroops.
The executable already existed from the earlier upload described below.
Eight independent synthetic requests took 1.466–4.189 seconds each to prove
including process startup on an i5-8365U with one Rayon thread. Python
verified each supplied-key proof before recording. The eight rejected
simulations covered replay, duplicate recording, wrong action, wrong subject,
zero output, expired deadline, changed input and disabled profile. No denial
was submitted. The signed consumption is separate from any application review.

After `npm ci && npm run build`, run
`node experiments/bls12-381/validate-horizon.mjs docs/deployments/horizon-testnet.json`.
The [timeline](review-history.md) uses an independent RPC event backfill.

This opt-in runner uses the dedicated `horizon-wasm` build and the
[Horizon SDK](horizon-sdk.md). It creates disposable administrator and
subject accounts through Friendbot. It accepts no signing secrets, RPC
overrides, real funds or Mainnet configuration. The exercise is synthetic
and disables its development profile at the end.

## Verify the historical proofs

The [public bundle](deployments/horizon-public-proofs.json) contains the
verification key from admission and all six proofs recovered from signed
record calls. The two requests rejected before recording have no on-chain
proof. There are no witnesses, proving keys or signing keys in the bundle.

From the repository root, use Node 22.12 or newer and a Python environment
with the experiment requirements installed. The first two checks after
setup work offline.

```sh
npm ci && npm run build
python3 -m venv /tmp/zyronix-history
/tmp/zyronix-history/bin/python -m pip install -r experiments/bls12-381/requirements.txt
node experiments/bls12-381/check-horizon-history.mjs
/tmp/zyronix-history/bin/python sdk/typescript/test/check_horizon.py
```

The Node checker reconstructs six proof hashes and the contract arguments.
Python independently derives each request context from the public Testnet
identifiers and checks the six proof equations, including the zero output.
It also checks the two native SDK fixtures. A valid proof of output zero
does not authorize consumption. Review the supplied key and model pins
independently before relying on any result.

To compare against retained Testnet RPC history, run

```sh
node experiments/bls12-381/check-horizon-history.mjs --rpc
```

This read-only check matched all 11 signed transactions on December 22.
It recomputes transaction hashes, verifies source signatures and compares
the uploaded WASM, deployment, invocation arguments, results, ledger,
resource budgets and fees. It uses the configured public Testnet RPC for
ledger outcomes and does not verify consensus. Missing history, a network
mismatch or conflicting evidence fails the command. A null transaction
count in offline mode means no RPC check ran. Neither mode establishes
present permission, setup integrity or a combined application acceptance.

## Reproduce

Use the repository Rust toolchain, Node 22.12 or later, and Python with
`experiments/bls12-381/requirements.txt` installed. Use a fresh checkout
of the desired revision with the default Cargo target directories. From
the repository root run the following single command, choosing an unused
absolute output path. The final argument caps each transaction's total
fee in Testnet stroops.

```sh
ZYRONIX_VERIFY_PYTHON="$(command -v python3)" bash scripts/horizon-testnet.sh /tmp/horizon-receipt.json 15000000000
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

## Fee handling and recovery

A fresh WASM upload can cost more than an ordinary envelope can encode.
The runner uses the [CAP-0066 fee bump](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0066.md)
only for uploads above that range. It checks the total bid before signing
either envelope. Use a maximum of 15,000,000,000 **Testnet** stroops for
the upload. All other operations have a separate hard ceiling of
1,000,000,000 stroops or the configured cap, whichever is lower. A smaller
upload bid can work when the executable is already present.

After Friendbot funding the runner waits for visibility in RPC. It retries
transient reads and simulations with bounded backoff. It never retries a
submission automatically. If submission is interrupted, inspect the public
transaction history before restarting. A failed run may have already
uploaded code or deployed an instance. Development profiles have no
production authority.

## Earlier attempts on December 22

The following transactions belong to separate disposable exercises. They
are excluded from the completed run. The initial attempts stopped before
upload during RPC propagation, transport failure or fee preflight.

A [fee-bumped upload](https://stellar.expert/explorer/testnet/tx/d86633c73812d01f835ccfaa37d593bc808ca2f669afb516f3a6e25288ec4b1b)
at ledger 6382309 charged 8,840,120,103 Testnet stroops. Deployment then
stopped because the simulated authorization included the constructor.
The runner now validates its exact address, function, administrator and
position beneath the contract creation authorization. Later uploads reused
the same executable and cost far less.

An earlier instance at
`CD5VZYTYPRCLMI7M73PZE67AW3TB62T2ORYABQPD7VI4VNXMQFODYN74`
stopped when RPC preflight was overloaded. It confirmed eight transactions.
Replay, duplicate recording, wrong action and wrong subject were rejected
in simulation. The run did not reach disablement and its disposable admin
key was not retained. **Do not trust this development profile.** Its signing
identities and proving material were disposable. The runner now retries the
specific preflight queue error with bounded backoff.

| Prior transaction | Ledger | Charged Testnet stroops |
| --- | ---: | ---: |
| [Upload](https://stellar.expert/explorer/testnet/tx/2c2d49f7eb0aec82a5cad6f7868a5ce2bdd1b524a11be7fcf0dbbfbb78ddc334) | 6382327 | 71,298 |
| [Deploy](https://stellar.expert/explorer/testnet/tx/a38e507a24c74e993811e45ab4745ea550cf462d5cc4f135e70cb91dd248a118) | 6382328 | 6,813,599 |
| [Admit](https://stellar.expert/explorer/testnet/tx/dfe1b4e67f459bc6cac1b1f293b7fa44656528926090502def46e5bd63ebe392) | 6382329 | 71,880,907 |
| [Record](https://stellar.expert/explorer/testnet/tx/6fd2872b2a79672cb797210b142c89a7f8471918b4483a3b0a7ff73a4a254133) | 6382332 | 22,269,328 |
| [Consume](https://stellar.expert/explorer/testnet/tx/9cf48de2c6108e565509d63922b845a75f4e175abb07548c5665821f57e9c4a7) | 6382333 | 4,745 |
| [Duplicate control](https://stellar.expert/explorer/testnet/tx/68b5fe04308873be6de1fbd556bf03c24630311418a4255e9587ad34bfd45cbf) | 6382336 | 22,269,328 |
| [Action control](https://stellar.expert/explorer/testnet/tx/4d5d7bf5156f70b800f03b1eb2af963d35d42f7ed54914321692e176711a0276) | 6382340 | 25,200,149 |
| [Subject control](https://stellar.expert/explorer/testnet/tx/e7b65e7e8e5e77bd63a3ad9e29bde900040066ccc584d8c73ed669b7e0a57029) | 6382344 | 25,200,149 |

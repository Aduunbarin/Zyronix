# Horizon2 v1 · one bounded inference

[Source](../experiments/bls12-381/prover/src/horizon.rs) · [Wire schema](../experiments/bls12-381/horizon-v1.schema.json) · [Local decision example](../experiments/bls12-381/horizon.py) · [Public vectors](../experiments/bls12-381/fixtures/horizon-v1)

`horizon2-bls12-381-inference-v1` proves a binary prediction for a specific
committed model and input, under an externally constructed request. It uses
BLS12-381 Groth16 with its own development setup. It provides no evidence of
benchmark quality, subject consent, execution time, live agent identity or
ongoing deployment. The experimental Soroban receipt contract has a [signed Testnet exercise](horizon-testnet.md)
and a [TypeScript client and CLI](horizon-sdk.md). Independent security review remains open.

## Experimental Soroban receipt architecture

`experiments/bls12-381/src/horizon_contract.rs` defines a dedicated
`HorizonVerifier` contract interface alongside Core V2. Build it with
`--features horizon-wasm`; the default WASM remains the Core V2 executable.
It retains the
`horizon2-bls12-381-inference-v1` relation and its five public inputs below.
This separates runtime inference receipts from evaluation certificates and
agent passports. An administrator admits a six-point-input verification key,
the pinned model commitment, circuit and setup digests, and a maximum receipt
age. The contract validates canonical subgroup points and computes the
relation-specific key fingerprint from the uncompressed points.

`record` requires the subject's Soroban authorization. It constructs C from
the live network ID, this contract's address, profile ID, subject account key,
nonce, action digest, admitted key fingerprint and trusted model/input
commitments. The caller supplies the input commitment, output bit, evidence
scalar and proof separately; the contract verifies the full Groth16 equation
and stores a receipt keyed by profile, subject and nonce. A repeated receipt
key is rejected. For this contract, the nonce's first four bytes encode an
exclusive expiry ledger in big-endian order; its remaining 28 bytes must
contain fresh entropy. `record` rejects expired or too-distant requests and
extends receipt storage through expiry. This preserves the existing Horizon2
context byte order while making a proof unusable after its ledger deadline,
even if the receipt record later expires. `consume` requires the subject again, the exact action,
output 1, an active profile, an unconsumed receipt and the admitted age bound.
Disabling the profile denies later consumption.

The administrator is a trusted admission authority. Circuit and setup digests
are recorded provenance claims; the contract cannot derive them from a trusted
setup ceremony. The caller must independently pin the expected contract,
profile, model, input, subject, network and action. This implementation is
experimental. It does not establish general model correctness, arbitrary model
support, or production approval.

## Reproduce from the repository root

```sh
python3 -m venv .venv-verify
.venv-verify/bin/python -m pip install -r experiments/bls12-381/requirements.txt
CARGO_BUILD_JOBS=1 cargo test --locked --manifest-path experiments/bls12-381/Cargo.toml -p zyronix-bls-prover
CARGO_BUILD_JOBS=1 cargo build --locked --manifest-path experiments/bls12-381/Cargo.toml -p zyronix-bls-prover
ZYRONIX_VERIFY_PYTHON=.venv-verify/bin/python bash scripts/horizon-proof-smoke.sh experiments/bls12-381/target/debug/zyronix-bls-prover
PYTHONPATH=experiments/bls12-381 .venv-verify/bin/python -m unittest -v test_horizon
```

The smoke creates a temporary key, uses independent random salts, proves a tie
and a negative prediction, verifies both in Arkworks and py_ecc, and exercises
mutation and replay checks. The unit test command runs on checked-in public
artifacts. Try the positive public example with a fresh local database.

```sh
umask 077
app=experiments/bls12-381/horizon.py
v=experiments/bls12-381/fixtures/horizon-v1
.venv-verify/bin/python "$app" verify "$v/vector1.json"
.venv-verify/bin/python "$app" decide "$v/vector1.json" "$v/request1.json" decisions.db
```

A second decision with the same database and nonce fails. Swapping the files
for `vector0.json` and `request0.json` records a valid negative prediction and
exits 1. Errors and replays exit 2. The synthetic IDs and local key in these
examples confer no authority.

## Relation and bounds

Private witness JSON must be an object with unique named fields. Positional arrays are rejected. The object has exactly `weights` and `features` (two-element arrays),
`bias`, `threshold`, `model_salt`, and `input_salt`. All six classifier numbers
are unsigned integers 0–255 with scale one and zero point zero. For signed values see
[Horizon4 signed](horizon-signed.md). Floats, rounding, saturation and preprocessing are unsupported. The two salts
are distinct nonzero canonical Fr scalars. Generate them independently and
uniformly with a cryptographic RNG. Store private inputs locally with restrictive
permissions. Keep the model salt stable only for the intended model identity.

For weights w0,w1, features x0,x1, bias b and threshold t, the public output
is 1 exactly when `A = w0*x0 + w1*x1 + b >= t`. Products are at most 65,025.
A is in [0,130305] using native u32 arithmetic. All bytes are constrained via
eight Boolean bits. The circuit equates `A + 256 - t` to the little-endian sum
of 17 Boolean bits. This value is in [1,130561], below 2^17 and the scalar
modulus. The OR of bits 8 through 16 is exactly the disclosed output,
including equality. Neither modular reduction nor truncation can yield another
valid comparison.

Public Fr inputs, in order, use the following definitions. H is the existing
Arkworks 0.5 Poseidon sponge over BLS12-381 Fr (rate 2, capacity 1, exponent 5,
8 full and 57 partial rounds, parameter generation skip 0). Absorb the first
argument as a domain scalar, then the listed scalars, and squeeze one Fr.
LE packs exactly the indicated bytes without padding.

1. M = H(4011, LE(w0,w1,b,t), model_salt)
2. X = H(4012, LE(x0,x1), input_salt)
3. C = expected request context
4. Y = disclosed output bit
5. E = H(4013, M, X, C, Y)

M and X use independent domains from Atlas and Veil. Even identical model
parameters cannot be linked to a certificate by equality of commitments.
Such linkage would require an explicit additional proof. Never register a
Horizon key under an evaluation profile or use an evaluation key here.

## Request binding and admission

Identifiers are nonzero 32-byte values encoded as 64 lowercase hex digits.
Commitments and scalar salts additionally require canonical Fr encoding,
big-endian. The trusted request file has a fixed `relation` string and these
fields in hash order (JSON object order is irrelevant).

| Field | Meaning |
| --- | --- |
| network | Network ID, e.g. SHA-256 of the network passphrase |
| verifier | Expected verifier ID |
| profile | Expected inference policy/version ID |
| subject | Expected Ed25519 public key bytes |
| nonce | Fresh unpredictable request ID |
| action | Digest of the application's canonically encoded operation |
| key_digest | Pinned inference verifying-key fingerprint |
| model_commitment | M selected by the relying application |
| input_commitment | X expected for this request |

C is SHA-256 of ASCII `ZYRONIX/HORIZON2/V1/REQUEST` followed by one zero
byte and those nine **decoded** fields in order, with the first digest byte
replaced by zero (248 retained bits). The application computes this outside
the circuit, independently of the proof envelope. The circuit binds C as a
public Fr scalar through E. The 248-bit restriction is an application and
prover input rule enforced outside R1CS. The fingerprint is SHA-256 of ASCII
`ZYRONIX/HORIZON2/V1/VK`, one zero byte and the decoded uncompressed points
alpha, beta, gamma, delta, IC[0] through IC[5]. G1 uses x,y and G2 uses
x.c1,x.c0,y.c1,y.c0 as 48-byte big-endian limbs. Structural schema validation
alone cannot check subgroup membership, the pairing equation or key provenance.

The Rust CLI offers `horizon-describe`, `horizon-setup KEY` (prints public key),
`horizon-commitments WITNESS`, and `horizon-prove KEY WITNESS CONTEXT_HEX`.
The Python CLI offers `key-digest PUBLIC_KEY`, `context REQUEST`,
`verify VECTOR` and `decide VECTOR REQUEST DATABASE`. Use a trusted,
relation-specific local setup and independently approved request file.
Copying pins from an untrusted vector defeats admission. Key shape alone
cannot identify a circuit. The supplied-key verifier only checks the stated
math. The local application additionally checks the trusted request, then
atomically inserts a decision unique on (network, verifier, subject, nonce).
It consumes both outcomes, dispatches no external operation, and depends on a
single protected persistent SQLite database. The consumer rejects SQLite's
temporary and in-memory database aliases. Replacing or rolling back that
database loses replay protection. Proofs alone are reusable.

The prover sees both private inputs. Output queries may reveal a decision
boundary. Commitments, repeated IDs and public request files may be linkable.
No two-party privacy, arbitrary ONNX compatibility or general neural-network
support is provided. Larger models need new reviewed commitments, ranges,
intermediate rounding rules, verification keys and feasibility measurements.

## Local observations, 16 December 2026

Measured with the changes in this milestone on the BLS source at
`c146f64d69f6b9b6217cbe7d7aa770f8d9ede227`, Intel i5-8365U, Linux
7.2.13-200.fc44.x86_64, Rust 1.94.0 dev profile, Python 3.14.8, py_ecc
8.0.0, one Rayon worker. The smoke ran alongside compilation and other
workloads. These are individual observations.

| Quantity | Observed |
| --- | --- |
| Constraints / witnesses / instance variables including one | 1,760 / 1,757 / 6 |
| Compressed proving key / uncompressed verifying key points / proof points | 521,856 / 1,248 / 384 bytes |
| Setup CLI, including serialization | 11.483 s |
| Prove output 1 / 0 | 13.367 s / 13.485 s |
| Native verification including key preparation, output 1 / 0 | 277.883 ms / 265.316 ms |
| Independent verification of positive vector, excluding file I/O | 1.739 s |
| Maximum child RSS through setup and proving | 24,120 KiB |

The smoke measures Rust proof creation and verification separately from
deserialization and witness preparation. RSS uses Linux `RUSAGE_CHILDREN`
before launching Python tests and can include process startup overhead.
These measurements provide no WASM, host instruction, fee or throughput
evidence. The checked-in vectors came from a separate randomized setup run.

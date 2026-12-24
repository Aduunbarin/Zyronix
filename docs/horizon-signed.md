# Horizon4 signed · bounded inference with negative values

[Circuit](../experiments/bls12-381/prover/src/horizon_signed.rs) · [Wire schema](../experiments/bls12-381/horizon4-signed-v1.schema.json) · [Verifier and decision example](../experiments/bls12-381/horizon.py) · [Public vectors](../experiments/bls12-381/fixtures/horizon4-signed-v1)

`horizon4-signed-bls12-381-inference-v1` proves one binary decision of a
committed four-feature linear classifier for a specific request. It extends
[Horizon2](horizon-inference.md) from two unsigned features to four signed ones.
Everything runs off-chain with a development setup. No Soroban contract
accepts this relation, and it has had no independent security review.

## Model and ranges

The output is 1 exactly when `w0*x0 + w1*x1 + w2*x2 + w3*x3 + b >= 0`.

| Value | Type | Range |
| --- | --- | --- |
| Weights `w` and features `x` | i8 | -128 to 127 |
| Bias `b` | i16 | -32,768 to 32,767 |
| Accumulator | derived | -97,792 to 98,303 |

Quantization is symmetric: zero point 0, no rounding and no saturation. With
real scales `sw` and `sx`, use `b = round(bias / (sw * sx))`. A real threshold
moves into the bias. The proof covers the integers only, so quantization error and
scales remain the application's responsibility.

## How signs stay sound

Each i8 is stored as `value + 128` and the bias as `b + 32768` in two bytes.
Eight Boolean bits constrain every byte, so no value outside the table can
be committed. The circuit subtracts the offsets, computes the sum and adds
2^17. The result lies in [33280, 229375]. It fits in 18 bits, far below the
field modulus, so its bit decomposition is unique. Bit 17 is set
exactly when the sum is nonnegative, and it must equal the public output.

## Statement

Public inputs keep the Horizon2 order. H is the same Poseidon hash and LE packs
bytes in little-endian order.

1. M = H(4021, LE(w0..w3 + 128, b + 32768), model_salt)
2. X = H(4022, LE(x0..x3 + 128), input_salt)
3. C = request context
4. Y = output bit
5. E = H(4023, M, X, C, Y)

The model, input and salts stay private. M, X, C, Y and E are public. Repeated
outputs for chosen inputs can reveal the decision boundary.

C uses the same nine request fields as Horizon2 but its own hash prefix,
`ZYRONIX/HORIZON4-SIGNED/V1/REQUEST`. The key fingerprint uses
`ZYRONIX/HORIZON4-SIGNED/V1/VK`. This matters because keys of both relations have
the same shape: a key alone does not reveal its circuit. Always choose the expected
relation yourself, and never admit this key to a Horizon2 profile.

## Run

```sh
cd experiments/bls12-381
cargo test --locked -p zyronix-bls-prover horizon_signed
cargo build --locked -p zyronix-bls-prover
python3 -m pip install -r requirements.txt
bash ../../scripts/horizon-proof-smoke.sh target/debug/zyronix-bls-prover
python3 horizon.py verify fixtures/horizon4-signed-v1/vector1.json \
  --relation horizon4-signed-bls12-381-inference-v1
python3 horizon.py decide fixtures/horizon4-signed-v1/vector1.json \
  fixtures/horizon4-signed-v1/request1.json decisions.db
```

The decision command accepts each request once. Running it again must fail.
Prover commands use the prefix `horizon4-signed-` with `describe`, `setup`,
`commitments` and `prove`.

The smoke creates new keys and proofs for both Horizon relations. A separate
Python implementation then recomputes both commitments and the evidence from
the private witness, and py_ecc checks the pairing equation. Tests
cover the extreme ranges, altered sums, wrong outputs with recomputed
evidence, every witness byte, the other relation's label, and replay.

## Local measurements, December 24, 2026

Intel i5-8365U, Linux 7.2.13, dev profile with one Rayon worker. Other work ran on
the machine, so treat the times as single observations.

| Quantity | Horizon2 | Horizon4 signed |
| --- | ---: | ---: |
| Constraints | 1,760 | 1,793 |
| Compressed proving key, bytes | 521,856 | 529,776 |
| Proof points, bytes | 384 | 384 |
| Setup, seconds | 11.2 | 18.6 |
| Prove output 1 / 0, seconds | 10.9 / 9.5 | 13.3 / 19.8 |
| Native verification output 1 / 0, ms | 316 / 198 | 239 / 339 |
| Peak prover memory so far in the run, KiB | 24,492 | 27,672 |

## Compatibility limits

This is one linear layer with a sign decision. It does not import ONNX and does not
support hidden layers, activations, per-channel scales, requantization or
floating point. A one-output ONNX linear classifier can be converted by
hand if its integers fit the table. Each extra layer would need a new
relation with proven intermediate ranges and rounding rules, plus its own key.

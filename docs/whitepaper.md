# Zyronix Protocol technical whitepaper

This document specifies the original BN254 synthetic reference relation. For the
separately versioned BLS12-381 Core V2 path, use [Core V2 integration](core-v2-integration.md),
[Atlas16](atlas.md), [Veil metrics](veil-metrics.md) and [agent passports](agent-passports-v1.md).
Their keys, relation domains and contract interfaces are not interchangeable.

## Abstract

Zyronix binds a private model evaluation to public, versioned commitments and verifies the result in a Soroban contract using Groth16 over BN254. It records the number of correct predictions as an address-bound certificate. Application contracts can enforce profile, score, revocation and freshness rules directly against ledger state. The reference circuit evaluates four private binary classification examples with a small integer model.

## Reference relation

The private witness consists of two unsigned 8-bit weights, a bias and a threshold of the same width, four rows with two unsigned 8-bit features and a Boolean label, and two independent BN254 scalar field salts. For row `i`, inference computes

```text
linearᵢ     = w₀ xᵢ₀ + w₁ xᵢ₁ + bias
predictionᵢ = [linearᵢ ≥ threshold]
score        = sum([predictionᵢ = labelᵢ] for i in 0…3)
```

Each model value and feature is constrained to eight bits. For each row the circuit decomposes `linear + 256 - threshold` into 17 Boolean bits and equates the reconstruction to the field expression. The expression is in the integer interval `[1, 130561]`. Any high bit at positions 8 through 16 is set exactly when the prediction is positive. The circuit constrains all four comparisons against the committed labels and exposes their sum.

## Commitments and public inputs

Poseidon runs in the BN254 scalar field through the Arkworks native and R1CS sponge implementations. Parameters use rate 2, capacity 1, S-box exponent 5, 8 full rounds and 57 partial rounds. Arkworks generates round constants and the MDS matrix with its Grain LFSR procedure at field size 254, rate 2 and MDS skip count 0. The implementation absorbs the domain scalar, then the listed values, and squeezes one field element.

| Domain | Absorbed values after the tag |
| --- | --- |
| 1 | Packed little-endian bytes `[w0, w1, bias, threshold]`, model salt |
| 2 | Packed little-endian bytes `[x0, x1, label]` for each row in order, benchmark salt |
| 3 | Context, model salt, benchmark salt |

Fixed-width byte packing is injective in the field for this circuit. The public inputs, in order, are model commitment, benchmark commitment, context, score and evidence. The contract computes context from SHA-256 of the Soroban XDR tuple `(Symbol("ZYRONIX1"), network_id, contract_address, profile_id, subject, nonce)`, zeroes the first digest byte and interprets the remaining 248 bits as a field element. The evidence output obliges the circuit to use that specific context. The registry supplies both commitments and the caller supplies score and evidence. The proof reveals no other witness inputs under the proof system's zero-knowledge assumptions.

## Verification

For key `(α, β, γ, δ, IC)` and proof `(A, B, C)`, the verifier computes `VKx = IC[0] + Σ(public[i] · IC[i + 1])`. It checks

```text
e(-A, B) × e(α, β) × e(VKx, γ) × e(C, δ) = 1
```

G1 points use 64-byte big-endian `x || y` encodings. G2 points use 128-byte big-endian `x.c1 || x.c0 || y.c1 || y.c0`. Public scalars use canonical 32-byte big-endian representations in the JSON prover format and `U256` on Soroban. CAP-0074 supplies the G1 arithmetic and multi-pairing host calls. Arkworks creates the proof and independently checks it before export. The Rust tests cross-check an Arkworks proof in the Soroban host. The deployment receipt records the equivalent workflow on Stellar Testnet.

## Assumptions and limits

This is a reference implementation for a four-row classifier. General models, larger datasets, comparative benchmarks, agent code identity and continuous execution need additional circuits or attestation mechanisms. The reference circuit and parameter choices need independent review before production adoption.

Groth16 requires a circuit-specific trusted setup. The demo generates its parameters locally from OS randomness. A production profile needs a recorded ceremony and independent verification of the verification key and circuit provenance. A compromised setup can invalidate the certification guarantee. The implementation has undergone local and Testnet functional tests. An independent audit, production governance and operational monitoring remain separate deliverables. A checkpointed history indexer and read-only API now exist; neither is an authorization source.

## References

- Jens Groth, [On the Size of Pairing-based Non-interactive Arguments](https://eprint.iacr.org/2016/260).
- Lorenzo Grassi et al., [POSEIDON](https://eprint.iacr.org/2019/458).
- [Stellar CAP-0074, BN254 host functions](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0074.md).
- [Arkworks Groth16 verifier](https://github.com/arkworks-rs/groth16/blob/v0.5.0/src/verifier.rs).
- [Arkworks Poseidon parameter generation](https://github.com/arkworks-rs/crypto-primitives/blob/v0.5.0/crypto-primitives/src/sponge/poseidon/traits.rs).


## Independent verification and circuit integrity

The public development vector is independently checked through [py_ecc verification](../tools/verify/README.md), including altered score/context, malformed points and G2 subgroup rejection. The prover's setup-mode R1CS descriptor exports the actual matrices without witness assignments. The measured reference shape is 1,636 constraints, 1,630 witness variables and six instance variables including the constant-one slot. The [local manifest](../tools/provenance/README.md) binds source, lockfile, executable, matrix digest and key artifacts, but does not establish a verifiable ceremony or prove the key was generated for the descriptor.

## Curve security status

BN254 verification is retained for synthetic demonstrations following the [6 December 2026 warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning). The [signed development provenance workflow](trusted-setup.md) verifies artifact and reviewer identity, with production setup assurance requiring a separately reviewed protocol on a suitable curve.

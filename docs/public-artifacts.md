# Public proof package preflight

The TypeScript and Python SDKs now expose equivalent structural inspection APIs. These check explicit curve/relation identifiers, metric semantics, canonical fixed-width scalars and coordinates, key shape and the ordered public-input vector. They do **not** perform curve/subgroup validation, pairing verification, key-provenance validation, network context verification or policy authorization. A result is always labelled encoding_only; never interpret it as a trust verdict.

## Envelope

The caller independently chooses the expected relation from its configuration. Do not derive the expected relation from untrusted input. A public package contains exactly four top-level fields: curve, relation, key and evaluation. Key contains alpha, beta, gamma, delta, ic (six points). Evaluation contains model_commitment, benchmark_commitment, context, evidence, proof (a,b,c), and exactly one metric field.

| Relation | Curve | Rows | Metric |
| --- | --- | --- | --- |
| bn254-reference-exact-v1 | bn254 | 4 | score (0–4) |
| atlas16-threshold-v1 | bn254 | 16 | minimum_correct (1–16) |
| bls-reference-exact-v1 | bls12-381 | 4 | score (0–4) |
| atlas16-bls12-381-threshold-v1 | bls12-381 | 16 | minimum_correct (1–16) |

The BLS entries describe the experimental format. The Atlas16 BLS relation has historical Testnet evidence; encoding acceptance does not establish that any particular issuer or relation is currently approved. The BN254 entries remain synthetic demonstration formats only. Legacy BN254 key and evaluation JSON can be wrapped in the envelope when the source relation is independently known. Do not infer relation from length or numeric value.

All hex is lowercase, without a prefix. Scalars are canonical 32-byte big-endian field elements. BN254 finite G1/G2 point encodings are 64/128 bytes; BLS12-381 are 96/192 bytes, with limbs in x||y or x.c1||x.c0||y.c1||y.c0 order. The preflight rejects coordinates outside the base field, zero encodings and flagged infinity. It does not prove that coordinates lie on the curve or in a subgroup.

## Usage

TypeScript (after npm run build):

    import { inspectPublicProof } from "./dist/sdk/typescript/src/index.js";
    const summary = inspectPublicProof(packageObject, "atlas16-threshold-v1");

Python (after installing sdk/python):

    from zyronix.artifacts import inspect_public_proof
    summary = inspect_public_proof(package_object, "atlas16-threshold-v1")

Both return scope, curve, relation, benchmarkRows, metric and publicInputs. The five canonical scalar strings are ordered model, benchmark, context, score-or-threshold, evidence. Errors reject rather than coerce. Inputs should be bounded, duplicate-key-rejecting JSON-decoded objects from the caller; these APIs are not raw JSON parsers. Use integer JSON tokens for metric values (JavaScript cannot distinguish integral floating syntax after decoding).

Actual proof verification must follow with the appropriate cryptographic implementation, using an independently authenticated verification key. Actual authorization additionally requires the trusted contract, network, subject, profile and policy. See [protocol reference](protocol-reference.md) and [threat model](security/threat-model.md).

## Rust CLI

    cargo run --locked -p zyronix-prover -- inspect-public atlas16-threshold-v1 package.json

The public artifact module exposes the same structural preflight in Rust. The CLI accepts a bounded JSON envelope (128 KiB); like the JavaScript object API, JSON parsing does not separately reject duplicate fields. It reports encoding_only, not proof validity, and requires the expected relation from external configuration. Existing real BN254 reference and Atlas16 vectors are included in the Rust tests. The genuine BLS Atlas16 fixture is also tested.

A genuine BLS Atlas16 public envelope from the live Testnet exercise is retained at [bls-atlas16/vector.json](../tools/verify/fixtures/bls-atlas16/vector.json). It is a development-key fixture, not a production trust root. Rust, Python and TypeScript test its encoding and input order. The independent experimental verifier checks the actual pairing separately.

The Rust, Python and TypeScript test suites also apply the same [negative mutation corpus](../circuits/fixtures/public-artifact-rejections.json) to the genuine historical Atlas16 BLS public vector. The expected relation is pinned independently; each malformed package must be refused. This corpus tests structural preflight only, not pairings, subgroup membership or authorization.

Reproduce the shared negative corpus from the repository root:

    cargo test --locked -p zyronix-prover public_artifacts
    npm ci --ignore-scripts && npm test
    python -m pip install ./sdk/python
    python -m unittest discover -s sdk/python/tests -p test_artifacts.py

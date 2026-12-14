# Isolated ML-DSA provenance experiment

Research only; no imports from SDKs, contract authorization or release acceptance.
Requires Node 24.8+ with an OpenSSL provider supporting ML-DSA-65. The protocol's
Node minimum is unchanged; older runtimes cannot run this optional experiment.

```sh
node --test experiments/pqc/provenance.test.mjs
node experiments/pqc/benchmark.mjs
```

Uses Node's built-in OpenSSL implementation of FIPS 204 ML-DSA-65. It signs the
exact manifest bytes with a fixed signature context. The caller supplies a trusted
public key separately; an artifact cannot select its own trust anchor or negotiate
an algorithm. Only the exact versioned envelope is accepted. SHA-256 fingerprints
identify SPKI keys and exact manifest bytes; they do not establish key provenance.
No JSON canonicalization is implied: even whitespace changes invalidate a signature.
Manifest inputs are bounded at 1 MiB. This library expects an already parsed envelope;
it is not a hardened untrusted-file parser or a duplicate-JSON-key detector.

Tests cover genuine signing, every single-byte manifest mutation, wrong keys,
signature corruption, wrong signature context, algorithm/version substitution,
additional fields and bounds. Benchmark keys are generated in memory, never exported,
and discarded at process exit; JavaScript/OpenSSL memory erasure is not guaranteed.
The 20-iteration benchmark reports wrapper latency, SPKI/signature/envelope size and
whole-process peak RSS. No cross-provider interoperability, side-channel audit,
Soroban verification cost, FIPS module certification or production key custody is
claimed. Do not sign private witnesses; the intended payload is public release metadata.

Adding this signature does **not** make Groth16, BLS12-381 or Stellar account
authorization quantum-resistant. Release signing policy remains unchanged.

References: [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[Node crypto API](https://nodejs.org/api/crypto.html),
[migration roadmap](../../docs/security/post-quantum-roadmap.md).

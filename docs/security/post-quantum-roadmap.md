# Post-quantum migration research

Zyronix is **not post-quantum secure**. BLS12-381 Groth16 and conventional Stellar
account signatures remain classical trust dependencies. A PQ signature on release
metadata does not change proof soundness or account authorization.

NIST finalized [ML-KEM / FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[ML-DSA / FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and
[SLH-DSA / FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). These cover key
establishment and signatures, not a drop-in replacement for Groth16.

| Stage | Status / next acceptance evidence | Dependencies |
| --- | --- | --- |
| Inventory and explicit suite policy | Inventory and ADR recorded; deployment-specific assets still need review | Operators and independent cryptographers |
| Public provenance signing | Isolated ML-DSA-65 experiment with tamper tests and bounded benchmark | Cross-provider vectors, reviewed envelope parser, trust-anchor distribution, key custody and revocation before use |
| SLH-DSA comparison | Not implemented; measure parameter-specific size, keygen, sign/verify latency | Reviewed implementation and deterministic interoperability fixtures |
| Private artifact exchange | Not implemented; first establish actual multi-party requirements and confidentiality lifetime | Established reviewed hybrid ML-KEM protocol, AEAD/key lifecycle and audited integration; no custom combiner |
| Hash-based proof feasibility | Research only; select a small bounded statement and prove all rows exactly once | ZK masking, commitments, FRI parameters, Fiat-Shamir/QROM review, independent verifier and resource measurements |
| Soroban feasibility | No PQ/STARK verification measurement yet | Actual current host primitives and CPU/memory/storage/transaction limits; local validator trials |
| Protocol migration | Proposed suite architecture only | New reviewed domains/contracts, reissuance, consumer pin rotation, downgrade cutoff and governance |

For a STARK prototype record proof size, proving time, peak memory and native
verification, then measure a realistic WASM verifier locally. A STARK wrapped in
an elliptic-curve SNARK retains the wrapper's quantum vulnerability. An off-chain
attester changes the trust model. Neither is a quantum-safe on-chain verifier.
If measured costs exceed network limits, explicitly identify the needed alternative
architecture or protocol extension; do not extrapolate feasibility from native timings.

Use [the experimental reproduction](../../experiments/pqc/README.md) and
[cryptographic inventory](cryptographic-inventory.md) as bounded starting points.
No production migration, encrypted export, hash-based proof implementation, independent
audit, or Stellar account-layer quantum-safety claim is made.

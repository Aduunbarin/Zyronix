# Architecture — entry point

Zyronix is a modular monorepo. Expensive ML execution and proof generation occur off-chain. A Soroban contract verifies a fixed public statement using native BN254 operations, stores certificates and exposes policy checks. The shared ledger is the authoritative trust layer for a pinned verifier, not the indexer or website.

This describes the original BN254 reference. The separate Core V2 BLS12-381 issuer, challenge rounds and capability gate live in `experiments/bls12-381`; see the [Core V2 integration guide](docs/core-v2-integration.md) for what is Testnet evidence, local-only or planned.

Two separate off-chain components extend that architecture: [Horizon2](docs/horizon-inference.md)
proves a bounded integer prediction with a separately pinned inference key and
request context; [Nexus](docs/nexus.md) authenticates application key possession
and isolates organizations and projects. Neither component changes Core V2's
admitted evaluation relations or grants Stellar execution authority.

- [Detailed system architecture](docs/architecture.md): components, storage, authorization, proof lifecycle and deployment boundaries.
- [Reference cryptographic specification](docs/whitepaper.md): exact circuit relation, Poseidon domains, context and pairing equation.
- [Protocol and API reference](docs/protocol-reference.md): public types, contract functions, errors and event schemas.
- [Stellar integration](docs/stellar.md): native cryptography, authorization, RPC, cross-contract composition and storage lifecycle.
- [Privacy and threat model](docs/privacy.md): leakage, trust assumptions, adversarial cases and mitigations.
- [Scaling research](docs/scaling.md): proposed larger circuits, private thresholds, versions, multi-party privacy and agent capability semantics.

## Design principles

1. Explicit public statement and subject context.
2. Native on-chain verification, not trusted backend attestations.
3. Versioned profiles and reviewed key provenance.
4. Independent verification and reproducible tests.
5. Fail-closed policy enforcement and operational recovery.
6. Privacy-aware local computation; only appropriate public data enters the ledger.
7. Modular infrastructure, with honest current limitations and measured scaling gates.

See [product](PRODUCT.md), [roadmap](ROADMAP.md) and [development status](docs/DEVELOPMENT_STATUS.md).

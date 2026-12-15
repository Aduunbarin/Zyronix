# Changelog

## Unreleased — experimental development

- Added pinned Agent Passport TypeScript/Python SDKs and unsigned, fee-capped CLI commands with strict XDR and ledger identity checks.
- Added public Protocol and Solutions pages and a responsive historical challenge timeline while preserving the browser proof workspace.
- Added reproducible synthetic SQLite ingestion/recovery/read benchmarks.
- Added an isolated ML-DSA provenance experiment, cryptographic inventory, agility ADR and evidence-based Mainnet gates. These do not establish post-quantum or production security.


- Added versioned indexer event profiles (`v1`, `core-v2`, `gate-v1`) with exact topic validation, decoded subject addresses, schema-1 to schema-2 migration, subject/key/kind API filters, `/v1/health` and `/v1/openapi.json`. Indexed data remains non-authoritative.

- Add cross-language public proof package preflight with explicit curve/relation, metric bounds and canonical wire encodings. Structural inspection only; no new certification capability.

- Replaced the documentation-first homepage with a verification workspace that generates Groth16 evaluation proofs locally, prepares Testnet certification with Freighter, checks subject-bound certificates and navigates the registry.

- Added a Core V2 integration guide covering genuine local proof generation, the public statement, historical Testnet evidence and live policy consumption.
- Added Core V2 challenge storage planning and a protocol 30 recovery drill. The SDKs reject reads that depend on simulated archival restoration.
- Recorded the sealed Core V2 challenge lifecycle on Stellar Testnet, including Atlas16 certification, negative simulations and finalization.
- Added two-step administrator handover, immutable policy versions, and related SDK and CLI methods while preserving the existing mutable policy interface.
- Added independent gnark fixtures and native WASM resource checks, signed development setup provenance and bounded proving-key parsing.
- Added receipt-driven maintenance simulation and fee-capped Testnet/Standalone submission, plus event cursor validation and explicit mid-request retention gaps.
- Added registry lookups to the explorer and disabled BN254 profile admission, certification and policy acceptance on Stellar Mainnet after the curve advisory.

- Added an unsigned Core V2 release manifest, a CycloneDX lockfile inventory, and CI byte ceilings for the issuer and gate WASM.

- Added experimental Atlas16 threshold proof, 16-row witness preparation, independent verifier relation mode and cross-relation key rejection; no Atlas on-chain certificate deployment.

- Added experimental Core V2 capability passports with distinct subject, controller and model-owner authorization requirements and live certificate policy checks.
- Added strict CSV-based integer ML training and private witness preparation with local metrics.
- Added independent Python Groth16 verification using py_ecc, with real public proof vector and negative encoding/subgroup tests.
- Added real fresh ML-to-proof smoke test.
- Added setup-mode R1CS descriptor and public verification key export from proving key.
- Added local setup integrity manifests and tampering tests; no independently verified ceremony yet.
- Expanded developer documentation, protocol reference, privacy model, Stellar integration, contribution guidance and scaling agenda.

## Reference foundation — 0.1.0 workspace

- Arkworks Groth16 proof of four-row private binary classification.
- Native Stellar Soroban verification, registered model/benchmark profiles, subject-bound certificates and policies.
- Rust, Python and TypeScript SDKs, CLI and reference Testnet deployment receipts.
- SQLite event ingestion, read-only history API, checkpoint continuity and reset detection.
- Receipt-derived storage lifetime inspection and unsigned maintenance planning.
- Branded static website and verification explorer with explicit subject and reference contract scope.
- Recorded live Testnet certification event and storage observations.

This changelog describes repository development, not a published production release. See [development status](docs/DEVELOPMENT_STATUS.md) and GitHub commits for evidence.

- Expand the browser workspace with live dashboard, wallet access, artifact inspection, index history and local privacy controls; optional loopback same-origin backend.

- Add Rust public artifact inspection and a bounded CLI; fix a clock-dependent wallet signature regression fixture.

- Record genuine BLS Atlas16 Testnet certification, pinned consumer action and revocation receipts; add reproducible synthetic demo and genuine public proof fixture across languages.

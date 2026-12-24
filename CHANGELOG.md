# Changelog

## Agent passport wrong-issuer coverage

- Added native and release-WASM contract tests showing that a registry pinned to
  a second issuer with the same profile and policy denies a certificate from the
  first, and that review consumers cannot be deployed with mixed pins. No
  contract behaviour or ABI changed.
- Corrected the passport and delegation documents to record the local archival
  drill and its limits. A Testnet restore and independent review remain open.

## Signed bounded inference and independent commitment checks

- Added [`horizon4-signed-bls12-381-inference-v1`](docs/horizon-signed.md): a
  four-feature classifier with signed 8-bit weights and features. Proofs,
  verification and one-use decisions run off-chain. Horizon2 is unchanged.
- Added a separate Poseidon implementation in Python. It reproduces the
  Poseidon authors' published vector and recomputes the commitments and
  evidence of fresh Atlas16, Veil16 and Horizon proofs in CI.
- Added tests that Atlas16 and Veil16 reject forged private counts and public
  minimums that wrap in the field.

## Transaction results in the history index

- When `getEvents` omits the call success flag, index sync now looks up the
  exact transaction, within a per-sync bound, and stores the result. Traces
  state whether success came from an event flag or a transaction lookup.
  Missing, failed, mismatched or conflicting results withhold acceptance.
  See [review history](docs/review-history.md#where-call-success-comes-from).
- The composite review example now shows its historical acceptance from
  captured Testnet transaction statuses. Current authorization stays unknown.

## Core V2 command line

- Added [`zyronix core-v2`](docs/core-v2-cli.md) for pinned registry and
  challenge reads and unsigned transaction preparation. Proofs are compared
  with the admitted profile, and record IDs are derived locally.
- Added [shared wire vectors](docs/bls-sdk.md#shared-wire-vectors) for the Rust,
  TypeScript and Python clients, and `assert_issuer` in Python.

## Core V2 Rust client

- Added an opt-in `v2` feature to `zyronix-sdk` with a typed registry and
  challenge client and a [fail-closed policy check](docs/bls-sdk.md#rust-contracts).
  The v1 interface and its WASM hash are unchanged.

## Core V2 and Horizon administrator authorization tests

- Added exact-authorization tests for registry and Horizon admission,
  disablement, constructors, certificate revocation and policy publication,
  plus denial after disablement. No contract behaviour or ABI changed.
- The tests record that disabling a profile does not ban its key.

## Signed composite review on Testnet

- Published a [signed verified review](docs/verified-review-testnet.md): one
  atomic acceptance, one failed transaction with full rollback, 13 simulated
  denials, nine public proofs and the event capture.
- Added a pinned TypeScript review client, the opt-in Testnet runner, offline
  and read-only RPC evidence checks, and an independent Python proof check.
- Added the composite capture to the review explorer. Acceptance is shown as
  unconfirmed because RPC omitted the call success flag.

## Studio browser workflow and accessibility checks

- Added Chromium checks for real WASM proving from witness files, rejected
  proofs, synthetic wallet rejection, changed envelopes, network switches, RPC
  failures, privacy clearing, keyboard use, focus, labels, contrast and reflow.
  See [coverage and limits](docs/studio-browser-coverage.md). The real
  Freighter extension is not exercised.
- Fixed keyboard focus falling back to the page body when Proof Studio,
  Account, Dashboard or History disabled the active button.

## Core V2 provenance manifest and reviewer attestations

- Added `tools/provenance/corev2.py`: a versioned BLS12-381 manifest and setup
  transcript format with strict canonical encoding, recomputation from real
  artifacts, and a caller-supplied threshold policy for Ed25519 attestations.
- [Documented](docs/core-v2-provenance.md) off-chain versus on-chain checks, the
  design for multisignature administration and disablement, and the blocked
  production gate. No ceremony or independent review has taken place, and no
  contract changed.

## Signed Horizon lifecycle and operational storage recovery

- Added [public proof replay](docs/horizon-testnet.md#verify-the-historical-proofs)
  for six signed records and an optional read-only RPC check for all 11
  transactions. Python verifies the proofs independently in CI.
- Published the [Testnet inference receipt](docs/horizon-testnet.md), CLI,
  offline verification and indexed event replay. Bounded retry handling
  covers temporary read failures and preflight congestion.
- Added a [local network archival drill](docs/archival-recovery.md), signed
  restoration evidence, state continuity checks and a post-restore control.
- Added independent historical inference and delegation examples, plus a
  reproducible [multi-contract index benchmark](docs/review-history.md).

## Atomic review and Horizon developer tools

- Added a separate Testnet consumer that spends a positive Horizon receipt
  and a live delegation in one invocation. The regression checks that a
  failed second call rolls back the first and permits a valid retry.
- Added a pinned TypeScript client, two cross-language proof vectors,
  an opt-in signed Testnet exercise and an offline receipt checker.

## Passport signing and review history

- Added a versioned, three-role Testnet issuance handoff. Studio checks each
  authorization, simulates the assembled request and asks for explicit
  source approval. See [how to review signatures](docs/passport-handoff.md).
- Added a bounded, cross-contract [review timeline](docs/review-history.md)
  with explicit links, missing-evidence reporting and a signed historical example.

## Experimental inference receipts and passport workspace

- Added a separately built Horizon2 Soroban verifier interface with pinned
  relation admission, request-bound proof verification, one-use receipts and
  profile-age checks. Native, release WASM and independent Python verification
  passed locally; signed Testnet verification remains open.
- Added a multi-contract index coordinator over isolated existing databases,
  with trusted configuration, independent checkpoints, lag and gap status,
  merged bounded event queries and a read-only loopback API.
- Added local snapshot coverage for passport and review-delegation denial state
  after archival, without claiming a network restoration transaction.
- Added pinned Testnet passport inspection, unsigned three-authorizer issuance
  preparation and reviewed single-signer revocation in Studio. Browser checks
  use synthetic RPC responses; no new wallet extension signature is claimed.

## Delegation event discovery

- Added strict parsing for grant issuance, grant withdrawal and review
  submission events, with schema 3 migration, bounded history filters and
  read-only grant timelines. Replayed eight retained Testnet events and
  preserved the historical versus current authorization boundary.

## Signed Testnet review delegation

At [d3ddde7](https://github.com/Zyronix-protocol/Zyronix/commit/d3ddde7783ac43a50a5ae822207ddb5e249b992c)
five disposable accounts completed 26 transactions and 17 negative simulations
on protocol 30. The [review submission](https://stellar.expert/explorer/testnet/tx/28d001c5b3b65c072a02abf4044d4b3d162f227d663a061367bc79344fb8007e)
consumed one grant at ledger 6,335,915 and cost 194,683 stroops.
The delegation WASM measured 21,048 bytes. All three public Atlas16 proofs
passed independent Python verification against the supplied key.
The run ended with a disabled profile. Use the historical example in Studio
at `/#delegation` for inspection only. Use fresh active credentials for writes.
See the [public receipt](docs/deployments/delegation-testnet.json) and
[reproduction instructions](docs/delegation-v1.md#reproduce-the-signed-testnet-exercise).
The runner signed the live transactions. Browser checks used synthetic wallet
flows and live historical reads via a local RPC relay. Freighter signing with
a real extension, archival recovery and independent review remain open.


## Unreleased — experimental development

- Added account-wide Nexus application session revocation with CSRF and
  tenant-isolation HTTP tests. Improved Agent Studio keyboard focus and browser
  regression coverage for dynamic updates and error handling.
- Reconciled the capability matrix, roadmap and engineering checkpoint with
  integrated Horizon2/Nexus/Studio source and the exact upstream CI result.

- Added version-checked Studio edits, declared runtime key rotation, record
  ownership transfer, local sign-in throttling and strict witness object parsing.

- Added local Nexus Agent Studio, unsigned fee-capped delegation preparation,
  and concurrent replay checks for bounded off-chain Horizon inference.

- Added Horizon2 separately versioned bounded inference: two-feature unsigned integer relation, genuine BLS12-381 Groth16 proving/native verification, independent Python verification, request/key pinning, public schema/vectors and one-use local decisions. No on-chain inference admission or production setup claim.
- Added Nexus local application API: SEP-53 key-possession challenges, atomic replay prevention, revocable/rotating sessions, CSRF, organizations, live memberships, tenant-scoped projects/audit, OpenAPI and real HTTP authorization tests. SEP-10/45 account authorization is not implemented.
- Added Python delegation support with canonical grant IDs, three-contract executable pinning, strict historical grant/receipt reads and unsigned builders. Signed Testnet delegation and fee-capped CLI preparation remain open.

- Added a single-use review delegation contract bound to a live Agent Passport, issuer, policy, target/function, exact review digest, nonce and expiry. Controller grants; subject atomically consumes; either can revoke. Genuine Atlas16 native/WASM integration, cross-language grant-ID vector, pinned TypeScript unsigned builders and strict reads, and a fourth release artifact budget. No live delegation deployment claimed.

- Added offline two-passport storage inventory, independent passport-ID reconstruction, ten deduplicated registry/issuer keys and four maintenance selectors. No live recovery claim.

- Reject noncanonical Python RPC XDR and ambiguous multi-result simulations before authorization reads.
- Add reproducible Chromium/axe checks for public navigation, responsive layout and real browser proof export/re-import, wired into CI.


- Recorded the completed distinct-role Agent Passport V1 Testnet lifecycle: 12 successful transactions, two fresh proof-backed passports, seven simulated denials, direct and issuer revocation. Independent Python proof checks and cross-language ID/context regression fixtures run in CI. Archival recovery and independent review remain outstanding.

- Integrated three-page public website and preserved the browser prover, with desktop/mobile runtime checks (#40).
- Hardened passport TypeScript and Python SDKs, added unsigned fee-capped passport CLI (#41–42), indexed passport issuance/revocation history (#43), and receipt-selected TTL renewal and restoration planning (#44).
- Added isolated ML-DSA provenance research, crypto-agility documentation and an eighteen-gate readiness matrix (#45). No quantum-safe protocol claim.
- Added indexed keyset history queries, restart/rollback checks and measured 10,000/100,000-event synthetic workloads (#46).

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

- Added experimental Atlas16 threshold proof, 16-row witness preparation, independent verifier relation mode and cross-relation key rejection; original reference relation not deployed; separate BLS Core V2 Testnet certification recorded later.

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

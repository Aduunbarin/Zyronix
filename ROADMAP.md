# Zyronix roadmap

December 24 — A [signed composite review](docs/verified-review-testnet.md) is
recorded on Testnet with fresh credentials, an atomic acceptance, a failed
transaction that rolled back, and indexed events. Real wallet extension
consent, independently approved model mapping and independent security review
remain open.

December 22 — [Signed inference](docs/horizon-testnet.md) and the
[isolated archival drill](docs/archival-recovery.md) now have recorded
evidence. The [historical proofs](docs/horizon-testnet.md#verify-the-historical-proofs)
can be checked offline. Browser extension
consent and independent security review remain open.

[Atomic reviews](docs/verified-review.md) now pass native and release-WASM
host checks. The [Horizon SDK](docs/horizon-sdk.md) builds unsigned transactions.
The next integration gate is independently approved model mapping.

December 22 — [Passport signing](docs/passport-handoff.md) now supports
role-specific authorization exchange. The [review explorer](docs/review-history.md)
traces public references across pinned indexes. Actual extension
consent has not been exercised.

Status reflects observable repository evidence, not promises. See [development status](docs/DEVELOPMENT_STATUS.md).

December 20 local milestone: experimental Horizon2 inference receipts passed
native and release-WASM host tests with independent supplied-key Python proof
verification. Multi-contract event discovery now coordinates isolated pinned
databases; passport Studio prepares issuance and reviews revocation. Signed
Testnet inference, real wallet extension approval, complete restoration and
independent security review remain next gates.

December 18 local milestones: [Horizon2](docs/horizon-inference.md) proves one
bounded unsigned inference with native and independent verification, while
[Nexus](docs/nexus.md) implements key-possession authentication and tenant-scoped
application resources. Agent Studio supports local versioned metadata edits, declared
key rotation, ownership transfer and revocation. Inference admission on-chain,
ledger-account authentication, passport issuance in Studio,
independent review and production approval remain open.

| Milestone | Scope | Exit criteria |
|---|---|---|
| Genesis — reference | Four-row classifier, Groth16, Soroban registry/certificates/policies, SDKs and explorer | Baseline merged; CI passes; reproduce valid proof, tampered proof denial and downstream policy gate. |
| Genesis — hardening | Issues #1–#5: event continuity, storage lifecycle, interoperability, ceremony, governance | Restart/gap tests; restore and renewal demo; independent verifier vectors and budgets; verifiable transcript; versioned governance tests. |
| Atlas | Versioned benchmark profiles, larger evaluation relations, challenge windows and metrics | Exact specification; bounded arithmetic; negative tests; measured proof and ledger costs; preserve v1 compatibility or document migration. |
| Nexus | Developer workflow, durable indexer/API, website, evaluation studio and integrations | Reproducible quickstart; real RPC flows; clear error states; accessible UI; integration examples. |
| Veil | Hidden score thresholds and selected privacy-preserving metrics | Auditable relation and leakage analysis; soundness and interoperability tests. |
| Autonomous | Agent identity integration and capability passports | Explicit subject/model bindings; cross-contract policy checks; no unsupported runtime claims. |
| Horizon | Model expansion, proof aggregation research and production readiness | Independent security review, governance, ceremony and operational readiness. |

The Genesis hardening work is tracked in issues [#1](https://github.com/Zyronix-protocol/Zyronix/issues/1), [#2](https://github.com/Zyronix-protocol/Zyronix/issues/2), [#3](https://github.com/Zyronix-protocol/Zyronix/issues/3), [#4](https://github.com/Zyronix-protocol/Zyronix/issues/4), and [#5](https://github.com/Zyronix-protocol/Zyronix/issues/5). Keep each contribution independently testable. No Mainnet deployment is planned until readiness gates are met.


## Evidence-based milestone breakdown

- Genesis reference: implemented and demonstrated on Testnet. Preserve the five-input relation and current wire encodings.
- Genesis hardening: demonstrated live event ingestion and restart, protocol 30 archival recovery, independent gnark proof verification with measured WASM budgets, signed development setup provenance, and Testnet administrator handover and immutable policy versions. A production setup ceremony remains a separate milestone for the replacement proof curve.
- Atlas: restricted private ML preparation and real proof smoke implemented. Larger circuits and metric relations require explicit new version semantics, collision-safe dataset commitments and measured budgets.
- Nexus: SDKs, CLI and local history API are implemented. The published verification workspace includes the reference proof studio, Testnet certification, certificate checks and registry navigation. Three public pages and the browser proof workspace passed desktop/mobile checks. Indexed query optimization is measured in the [local synthetic benchmark](docs/benchmarks/indexer.md). The local Nexus backend now has signed key-possession authentication, tenant isolation and versioned agent metadata. Agent Studio exercises those local metadata workflows. Production indexing, reviewed backend deployment, browser passport issuance and broader evaluation relations remain open.
- Veil: private metric relation experiments for precision, recall and F1 remain off-chain research.
- Autonomous: passport contract, SDKs, unsigned CLI, event discovery and receipt-driven maintenance are merged; signed Testnet lifecycle recorded; archival recovery and independent review remain acceptance gates. The separate [scoped review delegation](docs/delegation-v1.md) consumer and TypeScript client pass native and release-WASM integration tests; [signed Testnet evidence](docs/deployments/delegation-testnet.json) is recorded and recovery remains open.
- Horizon: isolated ML-DSA-65 provenance research and a [Mainnet readiness matrix](docs/security/mainnet-readiness.md) are merged. Neither is a production trust path. See [scaling and research](docs/scaling.md).

For each release, record exact test results and observed deployment state in [development status](docs/DEVELOPMENT_STATUS.md).

Atlas progress: [Atlas16](docs/atlas.md) now proves a private correct count meeting a public bound over sixteen rows. The Rust and independent Python proof checks passed; a separate native BLS Core V2 threshold relation has historical Testnet certification and challenge evidence. Larger reviewed profiles remain outstanding.

## Production proof curve

The 6 December 2026 BN254 advisory makes a reviewed alternative curve and new proof artifacts prerequisites for production trust. Evaluate Stellar CAP-0059 BLS12-381 with a separately versioned ABI, independent fixtures, resource measurements and reviewed setup procedures. See [ADR 0001](docs/adr/0001-bn254-demo-scope.md).

## Core V2 progress

Shared BLS12-381 verification, admitted-key certification, the pinned capability gate, and benchmark challenges are merged. The [earlier BLS exercise](docs/bls-testnet.md) confirms Testnet certification, a consumer write and revocation denial. A separate [Testnet challenge exercise](docs/challenges-v2.md#observed-testnet-run) issued a certificate and finalized two rounds using the pinned build.

The [Agent Capability Passport V1](docs/agent-passports-v1.md) contract passes native and release-WASM proof integration tests. Issue #24 tracks storage recovery, independent review and developer tooling; the signed Testnet validation is recorded in [the passport exercise](docs/agent-passports-v1.md#observed-testnet-run). Scoped review delegation has signed Testnet evidence and Studio controls. Storage recovery remains open. Core V2 challenge recovery was demonstrated on a disposable protocol 30 ledger. Passport TypeScript/Python clients and unsigned CLI are merged. Independent setup and circuit review, recovery and stable public interfaces remain open.

## Contributor execution backlog

The active issues are grouped by implementation dependency rather than issue count: SDK and live challenge (#18–#19), provenance and event discovery (#20–#21), workspace/authentication (#22–#23), agent passports and delegation (#24–#25), bounded inference (#26), browser tests/release/docs (#27–#29). Existing #7, #8 and #10 retain outstanding security, relation and interoperability acceptance criteria. #9 is closed for the merged challenge lifecycle; #19 records the Testnet challenge and the separate local archival recovery drill. See [README contribution tracks](README.md#find-your-contribution-track) for links. Verify issue and PR state on GitHub before starting.

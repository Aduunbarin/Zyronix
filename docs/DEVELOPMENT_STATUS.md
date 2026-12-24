# Development status — December 24, 2026

## December 24 — Clients, history lookups and signed inference

[Horizon4 signed](horizon-signed.md) proves a four-feature decision with signed
8-bit weights and features. It runs off-chain only. A separate
[Poseidon implementation](../experiments/bls12-381/poseidon.py) reproduces the
Poseidon authors' published vector and recomputes the commitments and evidence of
fresh Atlas16, Veil16 and Horizon proofs.

The [Rust client](bls-sdk.md#rust-contracts) and [command line](core-v2-cli.md)
complete Core V2 access in three languages, checked against
[shared wire vectors](bls-sdk.md#shared-wire-vectors). The history index
[looks up transaction results](review-history.md#where-call-success-comes-from)
when RPC omits the call success flag.

## December 24 — Signed composite review

The [composite exercise](verified-review-testnet.md) included 40 transactions
on Testnet. One execution consumed an inference and a grant together and
recorded an acceptance. An earlier signed execution failed after its grant
was revoked and left the inference unspent. Thirteen further denials are
simulations. Both development profiles are disabled. The public files support
offline checks, independent verification of nine proofs, and a read-only
comparison with retained Testnet transactions.

A pinned [TypeScript client](../sdk/typescript/src/review.ts) builds the action
digest and consent tree. The explorer has a recorded composite example.
[Core V2 provenance](core-v2-provenance.md) and
[Studio browser coverage](studio-browser-coverage.md) landed the same day.
No wallet extension signed a transaction, and no independent review has taken place.

## December 22 — Testnet and recovery evidence

The [signed Horizon run](horizon-testnet.md) confirmed eleven transactions,
including consumption and profile disablement. Eight rejected simulations
left state unchanged. The [operational archival drill](archival-recovery.md)
restored sixteen persistent entries on a separate local validator. The
[CLI](horizon-sdk.md#command-line) now prepares requests and unsigned writes.
The public timeline has independent delegation and inference examples.
The [public proof bundle](horizon-testnet.md#verify-the-historical-proofs)
supports offline verification of all six recorded proofs and a separate
read-only comparison with retained Testnet transactions.

The [Horizon client](horizon-sdk.md) and [verified review consumer](verified-review.md)
passed the local proof and rollback checks. Run [the signed exercise](horizon-testnet.md)
only on Testnet with fresh disposable identities. The existing signed delegation
capture remains separate from the combined application.

## December 22 — Passport approvals and historical review lookup

Studio supports three-party [issuance review](passport-handoff.md) and
explicit submission. [Review history](review-history.md) exposes an indexed,
read-only timeline and JSON export. The existing signed delegation predates
the application consumer. Browser coverage uses disposable keys and synthetic
RPC responses. Actual extension consent is still unverified.

## December 20 baseline

An experimental local Horizon receipt contract, multi-contract history
coordinator and pinned passport Studio view have now passed their targeted
native, release WASM, Python, indexer, TypeScript and synthetic browser checks.
See the [engineering checkpoint](development/EXECUTION_STATUS.md) for exact
measurements and limitations. No new signed Testnet write, actual Freighter
extension signature, independent audit or Mainnet approval is claimed.

The starting upstream checkpoint for this milestone is `687d0a2` with all four jobs passing in
[CI run 50642171220](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50642171220).
The signed delegation receipt and Studio integration described below are
merged. Later sections are dated historical observations.

## Signed Testnet review delegation

At [d3ddde7](https://github.com/Zyronix-protocol/Zyronix/commit/d3ddde7783ac43a50a5ae822207ddb5e249b992c)
five disposable accounts completed 26 transactions and 17 negative simulations
on protocol 30. The [review submission](https://stellar.expert/explorer/testnet/tx/28d001c5b3b65c072a02abf4044d4b3d162f227d663a061367bc79344fb8007e)
consumed one grant at ledger 6,335,915 and cost 194,683 stroops.
The delegation WASM measured 21,048 bytes. All three public Atlas16 proofs
passed independent Python verification against the supplied key.
The run ended with a disabled profile. Use the historical example in Studio
at `/#delegation` for inspection only. Use fresh active credentials for writes.
See the [public receipt](deployments/delegation-testnet.json) and
[reproduction instructions](delegation-v1.md#reproduce-the-signed-testnet-exercise).
The runner signed the live transactions. Browser checks used synthetic wallet
flows and live historical reads via a local RPC relay. Freighter signing with
a real extension, archival recovery and independent review remain open.


## Historical local follow-up to 61924e5

An unreleased Nexus change adds account-wide application logout, including
CSRF, Origin and cross-account HTTP tests. Agent Studio now moves keyboard focus
to its status message after errors or dynamic updates remove the active control.
The local browser smoke passed at 390 and 1280 pixels. See the
[execution checkpoint](development/EXECUTION_STATUS.md) for exact tests and
limitations. No Stellar authorization, signed Testnet delegation, archival
recovery, audit or production approval is claimed for this follow-up.

## December 18 follow-up

[CI for 5e61e84](https://github.com/Zyronix-protocol/Zyronix/actions/runs/50370158634)
passed all four jobs. [Agent Studio](nexus.md#agent-studio) now includes
metadata edits, declared key rotation, ownership transfer and conflict handling.
Nexus throttles challenge and exchange attempts in each process. Horizon CLI
accepts only named private witness objects. These changes remain experimental.

## December 18 integration

[Agent Studio](nexus.md#agent-studio) adds signed application login, organization
selection, agent registration, history and version-checked revocation. The
[delegation CLI](delegation-cli.md) prepares fee-capped unsigned Testnet XDR.
Horizon now checks concurrent consumption against a shared replay database.
See the [checkpoint](development/EXECUTION_STATUS.md) for validation scope.

## Current engineering milestone — December 16

The current implementation includes [Horizon2 bounded inference](horizon-inference.md),
[Nexus authentication and tenant-owned agent metadata](nexus.md), and the
[Python delegation client](delegation-python.md). Genuine Horizon native proofs,
independent pairing checks, replay/substitution tests, 11 real Nexus HTTP/migration
tests and 30 Python SDK tests passed. The serial TypeScript suite passed 49/49.
These local capabilities do not imply on-chain inference admission, signed
Testnet delegation, archival recovery, an independent audit or production approval.

Python delegation is integrated at upstream `cedab1c` with all four CI jobs green.
Nexus/agent registry is integrated at `2faf567`; all four CI jobs passed. The full
[execution checkpoint](development/EXECUTION_STATUS.md) records exact revisions,
commands, results and integration state. The [capability matrix](development/CAPABILITY_MATRIX.md)
separates implementation, local/WASM testing, independent mathematics, Testnet,
audit and approval. Older descriptions below are historical checkpoints.


## Local contributor follow-up — 2026-12-15

[PR #49](https://github.com/Zyronix-protocol/Zyronix/pull/49) was reconciled with
upstream `d8c99dc` after #40–#48 and the signed passport lifecycle merged. It adds
canonical Python RPC decoding, tracked browser/accessibility/proof regression checks
and project engineering configuration. Its current validation and permission limits
are recorded in the [execution checkpoint](development/EXECUTION_STATUS.md). This
follow-up does not repeat the upstream signed Testnet deployment or claim an audit.

## Current implementation and evidence

December 15: the [scoped review delegation V1](delegation-v1.md) vertical slice was built and tested on LAUGHTER against genuine Atlas16 certificates and native/release-WASM issuer and passport contracts. Release delegation WASM is 21,040 bytes (SHA-256 `21c311fa62f915cdbd8434d50eb42fae15283718c2fbf38258bbea42665ff0bf`). Protocol-25 host estimates: grant 3,119,112 instructions, submit 3,052,093. Native and compiled WASM integration tests passed with explicit mocked authorization trees; TypeScript 49/49 and release-manifest 6/6 passed, including an actual WASM grant-ID XDR fixture. All four prior main CI jobs passed at `d83f82b`. New CI and live signed delegation, storage recovery, independent security review and application integration remain outstanding. Issue #25 remains open.

On December 15, the upstream #49 follow-up merged at `41326f0` after all four PR CI jobs passed, adding canonical Python RPC XDR validation and automated real-browser accessibility/proof checks. The new offline passport storage inventory reconstructs the two historical passport IDs, separates issuer and registry keys, and prepares four maintenance selectors without RPC or secrets. Five focused tests passed in the local sandbox using the receipt fields and existing XDR helpers reproduced from source; full repository CI is required. LAUGHTER's terminal timed out after the initial inspection; no archival drill was executed. The complete storage restoration milestone remains open.

The [signed Agent Passport Testnet exercise](agent-passports-v1.md#observed-testnet-run) completed on December 14 using source `5db5467e7924ac52e472d31494bb2f90387fc250` and protocol 30. Five distinct ephemeral accounts performed 12 successful transactions, including two genuine Atlas16 certifications and passport issues at ledgers 6,244,866 and 6,244,874. The first passport was revoked by its controller at 6,244,868; the second was denied following issuer revocation at 6,244,876. All seven negative simulations denied, including each omitted role. Both public proofs independently passed py_ecc supplied-key verification. [Receipt and fixtures commit](https://github.com/Zyronix-protocol/Zyronix/commit/1b4c650f78206dcbb2131b7418e4fe342fc25d1a); two new TypeScript receipt checks passed locally. This is historical Testnet evidence, not current authorization, an independent audit or a storage recovery drill.

PRs #47 and #48 passed all four CI jobs and merged at `edef162` and `5647deb`. Subsequent maintainer-directed work uses scoped direct main commits per `AGENTS.md`.

The Agent Passport history profile was merged in [PR #43](https://github.com/Zyronix-protocol/Zyronix/pull/43) (`a4a8a450`). All four CI jobs passed at its reviewed head, and 50 local indexer tests passed. It indexes synthetic issuance and revocation fixtures for discovery only. Merged [PR #44](https://github.com/Zyronix-protocol/Zyronix/pull/44) (`71e853f`) adds a registry-only maintenance selector and tests for exact persistent passport keys, fee caps and executable pinning. Signed passport Testnet evidence is now recorded below; real archival recovery remains outstanding.

The Core V2 [challenge exercise](challenges-v2.md#observed-testnet-run) deployed the pinned BLS issuer on Stellar Testnet. A real Atlas16 proof produced a certificate at ledger 6,230,788, and both rounds finalized. The replay round produced no certificate. The [receipt](deployments/bls-challenge-testnet.json) records the live transactions, prepared and charged fees, and the seven simulated denials. The public proof independently verified with py_ecc. The [separate local protocol 30 receipt](deployments/local-bls-challenge-archival-p30.json) records recovery of both rounds, both model commitments, the successful submission and its certificate. The restored rows preserved their original XDR, revocation and replay protection. Renewal succeeded after restoration. The SDKs reject authorization previews that depend on simulated archival restoration.

The [verification workspace](../apps/website/README.md) combines in-browser reference proof generation, Testnet certification, certificate policy checks and live registry navigation. Run a synthetic proof or import the files for an existing registered profile. The build includes a WebAssembly worker that holds witness and proving-key data in browser memory. Registry and administration writes still use the CLI or SDKs.

A cloud integration test used the browser WASM and Studio transaction code to certify a fresh synthetic 4/4 proof on Testnet at ledger 6,131,254. It verified the exact signed envelope and read the certificate back from Soroban. Pinned policy version 1 accepted the generated subject and denied a different account. The test used an ephemeral Testnet signer in place of the browser extension. [Testnet transaction](https://stellar.expert/explorer/testnet/tx/bdb082ff3d8f5dd5642bf8b1964aceeacf3427c3579c10f6dc916cd28a222d57)

The integration preserves the existing Atlas16 experiment and approved logo, the Python indexer and read-only API, and the existing CLI paths. It adds explicit event identity validation and mid-request retention detection, a receipt-driven maintenance CLI, independent gnark vectors and metered release WASM, signed development setup provenance, administrator handover and immutable policy versions. The [current threat model](security/threat-model.md) documents the BN254 curve warning and the Mainnet guard.

The hardened verifier ran on Testnet. The [certification receipt](deployments/testnet.json) records ledger **6,126,228** and the genuine synthetic 4/4 proof. The [policy gate](deployments/policy-gate.json) authorized the recorded subject and rejected another address. The [governance exercise](deployments/governance-testnet.json) round-tripped administrator authority, rejected nomination replay, and confirmed an immutable version remained usable while a later mutable head denied the same certificate. The indexer retrieved the event and restarted at ledger 6,126,229 with one record and no gap. The maintenance CLI inspected the same deployment's seven baseline entries at ledger 6,130,800.

The production priorities are a suitable reviewed replacement curve and verifier, verified setup procedures on that curve, and independent security review. The original reference Atlas16 circuit remains local. Core V2 uses a separate Atlas16 relation with native Testnet verification. Use the policy interface for the intended issuer with authoritative live certificate and profile reads.

The [local protocol 30 archival drill](deployments/local-archival-p30.json) executed renewal and restoration. The restored certificate kept identical key and value XDR and remained revoked. The restore charged 3,824 stroops in that local configuration. The published [explorer](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/explorer/) displayed live certificate, policy, profile and model reads.

Experimental [Agent Capability Passport V1](agent-passports-v1.md) binds a subject and controller to a pinned issuer, policy and evaluation certificate. Native and release-WASM tests use a genuine Atlas16 proof, require separate authorization entries, and track live credential invalidation. Independent authorization review and archival recovery remain in [issue #24](https://github.com/Zyronix-protocol/Zyronix/issues/24).

## December 14 integrated engineering sprint

Merged revisions: #40 `a7360c8` (public pages and browser timeline), #41 `424c0de` (TypeScript passport SDK and CLI), #42 `9cc87c8` (Python SDK), #43 `a4a8a45` (passport event history), #44 `71e853f` (passport maintenance), #45 `82de2e4` (PQC research and readiness), #46 `2bb4ca8` (indexed history performance). All four CI jobs passed at each reviewed PR head. See GitHub PRs and [Actions](https://github.com/Zyronix-protocol/Zyronix/actions).

On LAUGHTER, the combined worktree passed 40 TypeScript, 19 website/explorer, 22 Python SDK and 50 indexer tests. Playwright/Chrome desktop (1280px) and mobile (390px) checks exercised the home, protocol, solutions and challenge timeline, and a fresh browser sample proof verified locally. No new public frontend deployment was performed. The optimized indexer subsequently passed 53 tests; see [measured local synthetic workloads](benchmarks/indexer.md). The isolated ML-DSA experiment passed six tests; its [raw benchmark](benchmarks/pqc-local-2026-12-14.json) records exact environment and revision. The [readiness matrix](security/mainnet-readiness.md) remains blocked. No independent audit, production setup ceremony or Mainnet support is claimed.

## Historical handover notes

These entries record observations and work outstanding at the time of each earlier handover. The current implementation and evidence appear above.

### Baseline history
PR [#6](https://github.com/Zyronix-protocol/Zyronix/pull/6) merged into main at d20ba0c0fc7c4c5b13f4d24e2ba12a45bbc56312. [CI run 47843229577](https://github.com/Zyronix-protocol/Zyronix/actions/runs/47843229577) completed successfully for Rust, TypeScript and Python. These are existing GitHub results, not tests rerun in the handover session.

Implemented in the baseline: four-row private binary classifier; Arkworks Groth16 prover; native Soroban BN254 verifier; model/benchmark/profile registries; subject-bound certificates and policy checks; Rust/TypeScript/Python clients; CLI; read-only explorer.

[Verifier receipt](deployments/testnet.json) and [downstream gate receipt](deployments/policy-gate.json) report a successful proof, altered score rejection in simulation and wrong-subject denial. Current chain availability has not been independently checked in this handover. Testnet can reset.

### Limitations at the baseline

Reference circuit only; developer-generated setup; no independent audit; limited governance, storage lifecycle and history indexing. Public score and metadata remain visible. The explorer is not an authority for arbitrary contracts.

### Priorities at the baseline

Implement event ingestion with explicit continuity gaps (#1); storage maintenance (#2); independent proof and resource regressions (#3); ceremony transcript (#4); recoverable administration and immutable policy versioning (#5). Expand evaluation support only with exact relations and measured resource bounds.

The project owner requires all Git operations through the connected GitHub app rather than the remote machine account.

### Event indexing

Implemented a dependency-free SQLite event consumer under services/indexer, with durable checkpoints, ledger hash continuity, event deduplication, bounded pagination, sticky gaps and read-only history export. 13 fixture tests passed on LAUGHTER; live RPC previously returned HTTP 403, so live ingestion is not yet validated. CI includes the fixture suite. Issue #1 remains open until live verification and review.

### Read-only history API

Implemented loopback-only HTTP status and paginated/filterable event history endpoints over read-only SQLite snapshots. Five HTTP and database tests plus the 13 ingestion tests passed on LAUGHTER. No public deployment or live RPC ingestion is claimed.

### Public protocol website

Added a responsive static protocol website using the official palette, real documentation links, honest reference implementation scope, deployment evidence and developer quickstart. Four source tests passed and the dependency-free site built on LAUGHTER. The combined site/explorer build is wired into CI; browser visual review and public deployment remain outstanding. The approved logo asset is not yet in the repository.

### Storage lifecycle tooling

Added receipt-driven, read-only TTL inspection and unsigned restore/extend planning for WASM, instance and five persistent keys. Nine tests passed on LAUGHTER, including independent Stellar CLI XDR round-trips for all seven ledger keys. The live P25+ restoration exercise and actual resource estimates are outstanding; issue #2 remains open.

### Explorer trust boundaries and approved brand asset

The explorer requires an independently supplied expected subject for policy verdicts, distinguishes arbitrary contract responses from the reference address, exposes evidence and nonce, and hides stale results on errors. Four new verdict tests passed on LAUGHTER; the existing three SDK tests and four website checks passed again. TypeScript compilation and the combined website/explorer build succeeded. The approved 320px folded-Z derivative was verified by SHA-256 and is copied into both static outputs. This is not a production trust oracle or a newly deployed website.

### Live Testnet operational validation

On 2026-12-07, LAUGHTER successfully queried the official Stellar Testnet RPC. A real `Certified` event at ledger 6113850 was indexed from transaction `74b449435aec836879e3f506ab524a548946fa27ceea97a24420cd6b80230c2f`; restart resumed through ledger 6113852 with one event and no continuity gap. At observed ledger 6126689, all seven receipt-derived entries were live (108114–108120 remaining ledgers). The existing CLI also returned `satisfied: true` for the recorded subject and policy, without signing or submitting a transaction. Public RPC evidence is retained in `services/indexer/fixtures/testnet-observation.json` and covered by a new regression test. The 19 indexer/API tests passed locally after this addition. No live revocation or archive/restore transaction was executed; issue #2 remains open.

### ML preparation and independent verification

Added strict CSV ingestion, deterministic restricted classifier training, private witness preparation with independent CSPRNG salts and local diagnostic metrics. Ten ML tests passed. Added an independent py_ecc Groth16 verifier with canonical coordinates and scalars, CAP-0074 limb ordering, curve and G2 subgroup checks. Ten verifier tests passed, including actual Arkworks proof, malformed points, non-subgroup G2, altered score/context and swapped commitments. On LAUGHTER the locked prover compiled using installed Rust 1.97.1 (repository pin is 1.94.0); a freshly trained model produced a genuine 4/4 proof which both Arkworks and py_ecc accepted. The smoke script was also executed successfully with fresh randomness. Public fixture only; no production ceremony or live submission claimed. CI now runs these suites. Issue #3 remains open for independent proof generation and WASM budgets.

### Circuit fingerprint and setup integrity

Added `describe` to export the actual setup-mode R1CS matrices and `key-info` to export the public key embedded in the proving key (rejecting trailing bytes). The measured reference shape is 1,636 constraints, 1,630 witness variables and six instance variables including the constant-one slot. The manifest checks source and lockfile hashes, exact prover binary, canonical matrix digest, public key, optional private key hash and embedded public-key correspondence. Ten tamper and schema tests passed; the fresh integrated smoke script including the separate py_ecc verifier, repeated descriptor comparison, and real key/manifest validation passed on LAUGHTER with Rust 1.97.1. The tool explicitly reports local_unreviewed and never claims an MPC ceremony was verified. No setup secrets were committed. Issue #4 remains open for independently verified ceremony contributions.


### Developer documentation expansion

Added a detailed root overview and quickstart, product requirements and acceptance gates, contributor guide, documentation navigation, protocol interface/error reference, privacy threat model, Stellar integration guide, scaling research agenda, repository governance, code of conduct, support guidance, changelog and PR/issue templates. Existing architecture, security, roadmap and agent instructions were extended rather than replacing the reference protocol semantics. Future circuit sizes, privacy metrics and agent passports remain explicitly proposed.

### Atlas16 hidden-score experiment

Implemented separate sixteen-row Groth16 threshold relation, domain-separated two-chunk dataset commitment and bounded comparison with private exact score. Actual measured shape: 2,127 constraints, 2,107 witness variables and six instance variables. Rust prover suite 8/8, ML suite 11/11, independent verifier suite 13/13, provenance 10/10 passed on LAUGHTER. Both fresh proof smoke scripts passed, including independent verification, wrong-key rejection across the two relations, unsatisfied threshold rejection and v1 setup integrity. Added native Soroban host interoperability test to the Rust CI suite; its CI result is pending at commit time. No Atlas deployment, certification or production readiness claimed. The v1 contract implementation is unchanged.

## Cross-language proof artifact preflight

Added TypeScript and Python structural validators with four explicitly selected relation schemas, canonical field/coordinate bounds, strict metric semantics and shared test cases. Standalone TypeScript compilation and five Node tests and five Python tests passed in the chat execution container. Additional tests against existing public BN254 vectors are included for integrated CI. These functions report encoding_only and do not verify pairing, subgroup, provenance or authorization. BLS entries describe experimental formats only. See [public artifacts](public-artifacts.md).

## Developer workspace expansion

PR #11 merged the CI-validated experimental BLS12-381 supplied-key reference verifier. Added dashboard, local wallet account, public artifact inspector, read-only history and privacy routes to the existing browser workspace. The optional loopback same-origin index API serves generated site assets without exposing the database. Automated source and API tests are included; integrated build and browser behavior require verification. No server login, new on-chain certification, public redeployment or production claims.

## Rust public artifact preflight

Added Rust parity with the TypeScript and Python structural inspectors and the bounded inspect-public CLI. Four isolated Rust tests passed on LAUGHTER; integration includes real BN254 vectors and CI. The wallet test fixture now uses a fixed time bound so it tests exact transaction identity independently of the system clock. These are structural checks, never authorization.

## Core V2 live BLS certification and capability consumer

PR #13 merged shared native BLS verification and admitted-key certification after both CI runs passed. PR #14 merged the Rust artifact inspector; PR #16 merged the downstream capability gate, and PR #15 merged benchmark challenges with exact-Testnet registry mutations. On December 8, a faucet-funded ephemeral Testnet account deployed the earlier merged Core V2 issuer and gate (source c0f9b2c, Rust 1.97.1). Nine successful transactions included issuance at ledger 6139769, downstream submission at 6139773 and revocation at 6139774. Altered threshold, wrong subject, certificate replay, action replay and post-revocation access were denied. The public proof independently passed py_ecc. [Receipt](deployments/bls-testnet.json), [vector](../tools/verify/fixtures/bls-atlas16/vector.json), [reproduction](bls-testnet.md). The receipt is historical; its certificate is deliberately revoked. No production setup, independent security audit, Mainnet deployment or live challenge deployment. The new challenge source tightens the registry to exact Testnet, but the recorded earlier issuer build only denies Mainnet. Current live deployment is not the latest challenge contract.

## Public frontend and Core V2 workspace

The original static workspace was deployed from a6439d1 to Vercel production at https://zyronix-chi.vercel.app (deployment dpl_F9rcwNV5GRj4FxtMGG7zA2c9ABoW, READY; release WASM built). Veil16 is merged and remains off-chain research. This change adds a dedicated BLS Core V2 page and explicit TypeScript BLS client, public artifact downloads, structural inspection, supplied-key native verification simulation, and separate live policy evaluation against the pinned historical issuer. No additional live write or production trust claim; browser BLS proving, agent passports and full write workflows are still outstanding. See apps/website/README.md and issue #18/#22.

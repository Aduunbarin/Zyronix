<p align="center"><img src="assets/brand/zyronix.webp" width="144" height="144" alt="Zyronix folded-Z logo"></p>

<h1 align="center">Zyronix Protocol</h1>
<p align="center"><strong>Private Intelligence. Public Proof.</strong></p>
<p align="center">Open-source, Stellar-native infrastructure for verifiable machine intelligence.</p>

[![CI](https://github.com/Zyronix-protocol/Zyronix/actions/workflows/ci.yml/badge.svg)](https://github.com/Zyronix-protocol/Zyronix/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-FCA311.svg)](LICENSE)

[Documentation](docs/README.md) · [Product](PRODUCT.md) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md) · [Mainnet readiness](docs/security/mainnet-readiness.md)

> The BN254 verifier is for synthetic demonstrations on Testnet or a local network. See the [security advisory and scope](SECURITY.md#bn254-demonstrations).

## What is Zyronix?

Zyronix enables a developer to prove a precisely defined machine-learning evaluation without publicly revealing the model parameters or benchmark rows. Native Soroban verifiers check Groth16 proofs and issue address-bound certificates. The original BN254 reference is restricted to demonstrations; the isolated Core V2 BLS12-381 implementation has completed a real synthetic Testnet certification and downstream policy exercise. Other Stellar smart contracts can enforce a policy against that certificate at the point of authorization. Experimental Agent Capability Passport V1 contracts, TypeScript/Python SDKs, an unsigned CLI, event discovery and storage maintenance are implemented and locally tested. The distinct-role signed Testnet lifecycle is recorded in the [passport receipt](docs/deployments/agent-passport-testnet.json). [Local network recovery](docs/archival-recovery.md) restored sixteen records. A [single-use review delegation consumer](docs/delegation-v1.md) now passes local native and release-WASM tests with a TypeScript SDK; [signed Testnet delegation](docs/deployments/delegation-testnet.json) and [Studio controls](apps/website/README.md) are available. The separate [Horizon2 inference](docs/horizon-inference.md) relation now has genuine local proofs and independent mathematical verification.

This is infrastructure, not a token, wallet, payment application, AI chatbot, or general-purpose model host. The software includes a local ML toolkit, an actual proving engine, an independently implemented verifier, on-chain registries and certification, cross-contract policy interfaces, developer SDKs, operational tooling, a history API and a browser verification workspace.

**Maturity:** experimental reference implementation, tested locally and demonstrated on Stellar Testnet. No independent audit or production readiness claim. The reference circuit evaluates four rows of a two-feature unsigned integer binary classifier. Broader AI workloads require additional circuits and reviewed profiles.

## Reproduce a verified review

1. Use the [Horizon SDK and CLI](docs/horizon-sdk.md) to check request bytes and proof vectors.
2. Run the [five-contract review](docs/verified-review.md) to verify atomic consumption, rollback and replay denial using genuine synthetic proofs.
3. Inspect the [signed inference exercise](docs/horizon-testnet.md), [passport signing handoff](docs/passport-handoff.md) and [review history](docs/review-history.md).

The [signed composite run](docs/verified-review-testnet.md) records one atomic acceptance and one complete rollback on Testnet, using synthetic data and development setups. Its profiles are disabled. Independent review is still open.

## Why this problem matters

A model provider can claim 99% accuracy, but a consumer may have no access to the private model or evaluation set. Publishing either can expose intellectual property or confidential data. A database containing an asserted score does not demonstrate that the score was calculated correctly. Zyronix instead commits the artifacts, proves an exact evaluation relation, verifies the proof and records a policy-consumable certificate. Benchmark relevance, model provenance and the trusted setup still require governance; a mathematical proof cannot make unreliable source data truthful.

## System at a glance

The diagram below describes the original BN254 reference, not the separate BLS ABI. For current experimental BLS integration, evidence levels, CLI and consumer examples, see the [Core V2 guide](docs/core-v2-integration.md).

```mermaid
flowchart LR
  A[Private ML artifacts] --> B[ML preparation]
  B --> C[Arkworks prover]
  C --> D[Independent verifier]
  C --> E[Stellar BN254 verifier]
  F[Authorized profile] --> E
  E --> G[Subject-bound certificate]
  G --> H[On-chain policy gate]
  G --> I[Event indexer and API]
  I --> J[Explorer and integrations]
```

The model and benchmark owners register salted commitments. The administrator and both owners approve a profile and verification key. The subject authorizes certification and supplies proof data bound to the network, verifier, profile, subject and nonce. The verifier checks the five public inputs, enforces the pairing equation, and records a certificate. A consuming contract calls the trusted verifier with its own expected subject, certificate and policy.

## Capabilities and maturity

| Component | Implementation | Scope |
| --- | --- | --- |
| ML preparation | Python | Restricted deterministic integer classifier, strict CSV, private witness export |
| Prover | Rust / Arkworks | Groth16 setup, commitments, proof, local verification, R1CS export |
| Independent verifier | Python / py_ecc | CAP-0074 point encoding, canonical scalars, G2 subgroup, pairing |
| Provenance | Python + prover | Local artifact integrity and signed reviewer provenance for development |
| Verifier and registries | Soroban | Native verification, model/benchmark/profile registration |
| Certification and policies | Soroban | Subject-bound certificate, revocation, versioned rules and administrator rotation |
| Developer SDKs | Rust, TypeScript, Python | Typed contract interfaces, reads and unsigned writes |
| CLI | TypeScript | Deploy, certify, manage registries and policies, inspect passports, construct unsigned passport and inference transactions, and simulate storage maintenance |
| History indexer/API | Python + SQLite | Versioned certificate/challenge/passport event discovery, checkpointed ingestion and indexed read-only history |
| Storage maintenance | Python and TypeScript | TTL inspection, unsigned planning and fee-capped renewal/restore |
| Website and explorer | HTML/CSS/TypeScript | Three public pages, developer workspace, local WASM proof generation and reference Testnet inspection |
| Atlas16 threshold circuit | Rust / Python / Soroban | BLS12-381 threshold proof and admitted-key certification demonstrated on Testnet; sealed challenge lifecycle also demonstrated on Testnet |
| Core V2 capability consumer | Soroban | Pinned issuer/policy, authorized state-changing action and revocation demonstrated on Testnet |
| Agent Capability Passport V1 | Soroban / TypeScript / Python | Native and release-WASM tests, SDK/CLI, event discovery and storage planning; signed Testnet issuance and revocation; local restoration demonstrated |
| Post-quantum provenance | Node/OpenSSL ML-DSA-65 | Isolated research experiment; not a protocol trust path |
| Scoped review delegation V1 | Soroban / TypeScript | Local genuine-proof integration and release-WASM resource tests; signed Testnet demonstrated, local restoration demonstrated |
| Horizon2 bounded inference | Rust / Python / experimental Soroban | Separate two-feature unsigned inference, genuine proofs, local replay-protected decisions and a locally tested request-bound receipt contract; [signed Testnet lifecycle](docs/horizon-testnet.md) |
| Nexus application backend | Python / SQLite | Signed key-possession sessions, organizations/projects and versioned agent metadata; local deployment only |
| Larger neural models | Planned | Require new reviewed relations and integration evidence |

The independent verifier checks a supplied key and evaluation; it cannot decide whether the key is trustworthy. Local diagnostic metrics are not proof claims. The indexer is not a source of authorization.

## Quickstart: real private ML proof locally

New experimental vertical slices: [Horizon bounded inference](docs/horizon-inference.md)
proves one two-feature integer prediction with separate model/input commitments
and request binding. [Nexus](docs/nexus.md) provides local signed key-possession
login, sessions and tenant-isolated organizations/projects. The
[Python delegation client](docs/delegation-python.md) reconstructs grant IDs,
pins three executables and builds unsigned operations. These capabilities do
not establish production approval; see the [evidence matrix](docs/development/CAPABILITY_MATRIX.md).

Prerequisites: Rust via rustup (repository pin in [rust-toolchain.toml](rust-toolchain.toml)), Node.js 22.12+ (CI uses Node 24), Python 3.10+ and a POSIX shell. Stellar CLI is useful for Testnet and storage operations. No wallet, account or network access is required to generate a proof after dependencies are installed.

```sh
cargo build --locked -p zyronix-prover
python3 -m venv .venv-verify
.venv-verify/bin/python -m pip install -r tools/verify/requirements.txt
ZYRONIX_VERIFY_PYTHON="$PWD/.venv-verify/bin/python" \
  bash scripts/ml-proof-smoke.sh target/debug/zyronix-prover
```

The smoke test trains the synthetic reference model, creates a fresh private witness and local development setup, proves a 4/4 score, checks commitments and wire format, independently verifies the proof, compares R1CS exports and validates the setup manifest. Temporary private files are removed by the script. The scalar context in this demo is not an on-chain context.

To inspect the circuit without generating any witness or proof:

```sh
target/debug/zyronix-prover describe > /tmp/zyronix-constraints.json
python3 -c 'import json; d=json.load(open("/tmp/zyronix-constraints.json")); print(d["constraints"], d["instance_variables"], d["witness_variables"])'
```

The measured reference descriptor contains 1,636 constraints, six instance variables (including the constant-one slot) and 1,630 witness variables. Counts and matrix hashes are specific to the pinned implementation.

[Full local workflow, private artifacts and CLI usage](docs/usage.md).

Try the separate experimental [Atlas16 hidden-score relation](docs/atlas.md): `bash scripts/atlas-proof-smoke.sh target/debug/zyronix-prover`. It proves a public threshold over sixteen private benchmark rows without exporting the exact score. It is not compatible with v1 certificate semantics.

## Stellar Testnet

The existing reference deployment has recorded successful native proof verification, certificate issuance, changed-score rejection in simulation and a separate policy gate contract. Testnet can reset or archive data; always inspect current chain state.

- Contract: `CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE`
- [Deployment receipt](docs/deployments/testnet.json)
- [Certification transaction](https://stellar.expert/explorer/testnet/tx/29a07e4391285db902c877d9351f3b775e1b3c4c61b8714e30ba111ef10f2c3b)
- [Cross-contract policy gate receipt](docs/deployments/policy-gate.json)
- [Recorded live indexer/storage observation](services/indexer/fixtures/testnet-observation.json)
- [Reproduce the Testnet workflow](docs/testnet.md)

Read a certificate without signing:

```sh
npm ci --ignore-scripts
npm run build
export ZYRONIX_SOURCE_ACCOUNT=GBZDITC2XBS3TYV5JSBPEH6BGU5FQLXGD6FB3XBSGCODSDMKAH3CN3RS
CONTRACT=CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE
CERT=98531eee77bfe23463c02674ad9e62712086fd18b0a4e7b53f421ce9c09260af
POLICY=3318e52c6d937d7a3ad4e8126607fdb3574e69110038d8ae18178c0a58be1404
npm run cli -- certificate "$CONTRACT" "$CERT"
npm run cli -- check "$CONTRACT" "$POLICY" "$CERT" "$ZYRONIX_SOURCE_ACCOUNT"
```

A true verdict is limited to the selected verifier, policy, certificate and expected subject. The example address is used for simulation only. No signing secret is required.

## Run the verification workspace

```sh
npm ci --ignore-scripts
rustup target add wasm32-unknown-unknown
npm run site:build
npm run site
```

Open http://127.0.0.1:3001 to generate a proof locally, prepare Testnet certification for a registered evaluation, check a certificate, or browse its registry records. Policy verification uses the pinned reference contract and requires an independently expected subject. The hosted [verification workspace](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/) and [classic explorer](https://zyronix-verification-explorer.ovallinen3.chatgpt.site/explorer/) also serve the demonstration. See the [workspace guide](apps/website/README.md) for file formats and signing requirements.

## Test the software

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo build --locked --release --target wasm32v1-none -p zyronix-contract
cargo build --locked -p zyronix-prover
bash scripts/ml-proof-smoke.sh target/debug/zyronix-prover

npm ci --ignore-scripts
npm test
node --test explorer/logic.test.mjs apps/website/site.test.mjs
rustup target add wasm32-unknown-unknown
npm run site:build
node --test apps/website/studio.test.mjs

python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python -r tools/verify/requirements.txt
.venv/bin/python -m unittest discover -s sdk/python/tests
.venv/bin/python -m unittest discover -s services/indexer -v
.venv/bin/python -m unittest discover -s scripts -p 'test_storage_maintenance.py' -v
.venv/bin/python -m unittest discover -s tools/ml -v
.venv/bin/python -m unittest discover -s tools/verify -v
.venv/bin/python -m unittest discover -s tools/provenance -v
```

Use the repository's pinned toolchain and lockfiles; the independent verifier's top-level dependency is pinned separately. CI builds actual WASM and executes Rust, TypeScript, Python and fresh proof tests. Some local storage tests require the optional Stellar CLI and are skipped if unavailable.

## Repository map

| Directory | Purpose |
| --- | --- |
| [contracts/zyronix](contracts/zyronix) | Native Soroban protocol and verifier |
| [crates/prover](crates/prover) | R1CS circuit, proof generation, setup and descriptor |
| [experiments/bls12-381](experiments/bls12-381) | Isolated Core V2 native BLS verification, Atlas16, challenges, prover and downstream gate |
| [crates/sdk](crates/sdk) | Typed Soroban client and example policy gate |
| [tools/ml](tools/ml) | Private ML training/preparation and diagnostic metrics |
| [tools/verify](tools/verify) | Separate pairing verifier and public proof vector |
| [tools/provenance](tools/provenance) | Circuit and setup integrity manifest |
| [examples/ml](examples/ml) | Synthetic public training/model/benchmark examples |
| [sdk/typescript](sdk/typescript) | RPC reads and transaction builders |
| [sdk/python](sdk/python) | Python SDK and tests |
| [cli](cli) | Developer command line |
| [services/indexer](services/indexer) | Durable event history and read-only API |
| [scripts](scripts) | Reproducible demos, storage operations and smoke tests |
| [apps/website](apps/website) | Browser proof, certificate and registry workspace |
| [explorer](explorer) | Testnet verification interface |
| [docs](docs) | Specifications, guidance, receipts and handover |

## Privacy and trust

Private witnesses, model weights, benchmark rows and salts stay with the prover. The public score, subject, nonce, profile, commitments and ledger activity are visible. A prover who possesses both artifacts is not the same as a two-party private evaluation protocol. A local development setup has not established ceremony integrity. Profile governance determines which circuit, benchmark and key are accepted. Never infer live model execution, universal accuracy, fairness or real-world data authenticity from this reference proof.

Read [privacy boundaries](docs/privacy.md), [protocol reference](docs/protocol-reference.md) and [security policy](SECURITY.md) before integrating.

## Contributing to Zyronix

Zyronix is an Apache-2.0 open-source project building **the trust infrastructure for autonomous intelligence** on Stellar. We welcome substantive contributions from cryptographers, Soroban engineers, AI/ML researchers, frontend/backend developers, SDK maintainers, security researchers, QA engineers, operators and technical writers. You do not need an existing wallet or XLM to run the local proof quickstart.

Start with the [full contribution guidelines](CONTRIBUTING.md), [product specification](PRODUCT.md), [architecture](ARCHITECTURE.md), [roadmap](ROADMAP.md), [security policy](SECURITY.md) and [development status](docs/DEVELOPMENT_STATUS.md). The [open issue backlog](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen) contains scoped work with implementation context and acceptance criteria.

### Find your contribution track

| Track | Active work |
| --- | --- |
| Stellar / Soroban | [Core V2 certification #7](https://github.com/Zyronix-protocol/Zyronix/issues/7), [live challenge and archival #19](https://github.com/Zyronix-protocol/Zyronix/issues/19) |
| Cryptography / zkML | [Private metrics #8](https://github.com/Zyronix-protocol/Zyronix/issues/8), [key provenance #20](https://github.com/Zyronix-protocol/Zyronix/issues/20) |
| SDK / CLI | [Public wire vectors #10](https://github.com/Zyronix-protocol/Zyronix/issues/10), [BLS SDK #18](https://github.com/Zyronix-protocol/Zyronix/issues/18) |
| Backend / security | [Event indexer and API #21](https://github.com/Zyronix-protocol/Zyronix/issues/21), [wallet authentication #23](https://github.com/Zyronix-protocol/Zyronix/issues/23) |
| Frontend / UX | [BLS workspace #22](https://github.com/Zyronix-protocol/Zyronix/issues/22), [browser and accessibility tests #27](https://github.com/Zyronix-protocol/Zyronix/issues/27) |
| Autonomous agents | [Capability passports #24](https://github.com/Zyronix-protocol/Zyronix/issues/24), [scoped delegation #25](https://github.com/Zyronix-protocol/Zyronix/issues/25) |
| AI / inference | [Bounded inference #26](https://github.com/Zyronix-protocol/Zyronix/issues/26) |
| Release / documentation | [Reproducibility #28](https://github.com/Zyronix-protocol/Zyronix/issues/28), [integration tutorials #29](https://github.com/Zyronix-protocol/Zyronix/issues/29) |

### How to contribute

1. Read the issue, inspect related PRs and comment with your proposed approach, dependencies and expected tests. Coordinate overlapping or protocol-breaking work before coding.
2. Fork the repository, synchronize with `main`, and create a focused feature branch in your fork. Use the pinned toolchain and local synthetic fixtures.
3. Implement a working, reviewable change with positive, negative and boundary tests. Update affected documentation and SDK interfaces.
4. Run the relevant test matrix in this README and the [contribution guidelines](CONTRIBUTING.md). Include actual command results and known limitations.
5. Open a PR targeting `main`, link the issue, explain the design and security implications, and respond to review. Use `Refs #N` for partial progress; use `Closes #N` only when every acceptance criterion is met.

Labels help contributors find work: [enhancement](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen%20label%3Aenhancement), [help wanted](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22help%20wanted%22), [documentation](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen%20label%3Adocumentation), [accessibility](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen%20label%3Aaccessibility), and [bug](https://github.com/Zyronix-protocol/Zyronix/issues?q=is%3Aissue%20is%3Aopen%20label%3Abug). A `help wanted` label does not imply beginner difficulty. No issue is automatically assigned by commenting; coordinate with maintainers.

**Security:** never commit private witnesses, setup secrets or wallet keys. Report suspected vulnerabilities privately using [SECURITY.md](SECURITY.md). Passing CI is not an independent audit; cryptographic and authorization changes require specialist review. Follow [GOVERNANCE.md](GOVERNANCE.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Distributed under the [Apache 2.0 licence](LICENSE). No native token or payment mechanism is required.

### Expanded developer workspace

The nine-view workspace adds a live reference dashboard, local wallet-account selection, cross-curve artifact inspection, local indexed history, and privacy controls. See [workspace guide](docs/workspace.md) for the optional same-origin server and precise limitations.

## Core V2: verified BLS Testnet workflow

A genuine Atlas16 threshold proof was certified on Stellar Testnet, then accepted by a separate pinned-policy consumer contract. Replay and wrong-subject attempts were rejected; revocation subsequently denied the consumer. See the [live exercise](docs/bls-testnet.md), [receipts](docs/deployments/bls-testnet.json), and [public proof](tools/verify/fixtures/bls-atlas16/vector.json). Development setup, synthetic data, historical revoked certificate. No production trust or Mainnet support.

### Public developer workspace

[Live Zyronix application](https://zyronix-chi.vercel.app/) · [Classic explorer](https://zyronix-chi.vercel.app/explorer/). The static Vercel site serves the browser reference prover; the optional history API requires a separate running backend. Core V2 public evidence and live checks are experimental, and the historical BLS certificate was deliberately revoked.

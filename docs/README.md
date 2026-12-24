# Zyronix documentation

A guide for model developers, protocol engineers, Stellar integrators, contributors and operators. The reference protocol is experimental. Read the relevant trust assumptions before interpreting a certificate.

## Start here

| Document | Audience | Purpose |
| --- | --- | --- |
| [Project overview](../README.md) | Everyone | Current software, quickstart and project map |
| [Product specification](../PRODUCT.md) | Product and integration teams | Requirements, roles, journeys and release gates |
| [Usage guide](usage.md) | Developers | Local training, proof, independent verification, provenance and Testnet reads |
| [Architecture](architecture.md) | Engineers | Components, storage and trust boundaries |
| [Protocol reference](protocol-reference.md) | Contract/SDK integrators | Types, methods, public inputs and policy behavior |
| [Technical whitepaper](whitepaper.md) | Cryptographers | Exact reference relation, commitments and Groth16 equation |
| [Privacy and threat model](privacy.md) | Security and ML teams | Data exposure, assumptions, attacks and mitigations |
| [Stellar integration](stellar.md) | Stellar developers | Host cryptography, cross-contract calls, ledger state and operations |
| [Testnet deployment](testnet.md) | Operators | Reproduce demo, read certificate, SDKs |
| [Storage maintenance](storage-maintenance.md) | Operators | TTL inspection and restoration planning |
| [Core V2 integration](core-v2-integration.md) | Stellar and SDK integrators | BLS12-381 proofs, public inputs, historical Testnet certificate, pinned policy gate, evidence labels |
| [Atlas16 threshold circuit](atlas.md) | Cryptography and ML developers | Experimental sixteen-row private-score proof |
| [Scaling and research](scaling.md) | Researchers | Proposed next circuits, metrics and agent capabilities |
| [Roadmap](../ROADMAP.md) | Contributors | Milestones and acceptance gates |
| [Development status](DEVELOPMENT_STATUS.md) | Maintainers | Evidence and outstanding limitations |
| [Brand](brand.md) | Designers | Approved colours and artwork |

## Component manuals

- [ML toolkit](../tools/ml/README.md)
- [Independent verification](../tools/verify/README.md)
- [Local setup integrity](../tools/provenance/README.md) and [signed development provenance](trusted-setup.md)
- [Core V2 key provenance, reviewer attestations and admission governance](core-v2-provenance.md)
- [Independent gnark vectors and WASM budgets](interop.md)
- [Administrator rotation and policy versions](governance.md)
- [Current threat model](security/threat-model.md) and [competitive landscape](research/COMPETITIVE_LANDSCAPE.md)
- [History indexer and API](../services/indexer/README.md)
- [Website](../apps/website/README.md)

## Evidence versus research

Implementation claims must link to source and executed tests. Deployment claims must link to receipts and actual transactions. Research proposals are not implemented features. The chain is authoritative only for the pinned verifier and current state; the history index is an auxiliary read model.

- [Public proof package preflight](public-artifacts.md): versioned cross-language encoding and metric inspection, not a cryptographic trust check.

- [Developer workspace](workspace.md): nine routes, wallet access, live dashboard, local proof inspection and same-origin history.

- [Studio browser coverage](studio-browser-coverage.md): automated proving, wallet, RPC, privacy and accessibility cases, with synthetic parts and gaps stated.

- [BLS Testnet exercise](bls-testnet.md): live proof issuance, downstream write, deliberate revocation and reproducibility.
- [Benchmark challenges](challenges-v2.md): commit-before-reveal lifecycle and scope.
- [Capability gate](capability-gate.md): pinned-policy consumer and resource tests.
- [Agent capability passports](agent-passports-v1.md) cover subject-bound Core V2 credentials and live policy checks.

- [Python passport SDK](passport-python.md) and [passport CLI / lifecycle](agent-passports-v1.md).
- [Local indexer benchmarks](benchmarks/indexer.md) and [ML-DSA measurement](benchmarks/pqc-local-2026-12-14.json).
- [Mainnet readiness matrix](security/mainnet-readiness.md), [cryptographic inventory](security/cryptographic-inventory.md), [crypto-agility ADR](adr/0002-cryptographic-agility.md) and [isolated PQC research](../experiments/pqc/README.md).

## Contributor execution evidence

- [Local engineering checkpoint](development/EXECUTION_STATUS.md).
- [Reviewed project skills and agent configuration](development/skills.md).

- [Scoped review delegation V1](delegation-v1.md) — locally tested single-use review consumer and TypeScript integration.
- [Python delegation SDK](delegation-python.md) — pinned historical inspection and unsigned transactions.
- [Capability evidence matrix](development/CAPABILITY_MATRIX.md) — implementation, testing, mathematical verification and deployment are distinct.
- [Core V2 command line](core-v2-cli.md) — pinned reads and unsigned registry and challenge transactions.
- [Verified review V1](verified-review.md) and its [signed Testnet run](verified-review-testnet.md) — one invocation consumes an inference and a grant.
- [Signed bounded inference](horizon-signed.md) — four signed features with an i16 bias, proved and checked off-chain.
- [Horizon bounded inference](horizon-inference.md) — separate two-feature integer inference relation and local decision consumer.
- [Nexus application API](nexus.md) — signed key-possession login, sessions and tenant-isolated organizations/projects.

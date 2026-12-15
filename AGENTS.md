# Zyronix engineering guide

Zyronix is Stellar-native zero-knowledge ML verification infrastructure, not a payment or token project. Private intelligence. Public proof.

- Maintainer-directed ChatGPT development uses direct, scoped commits to `main` (2026-12-14). Do not create a new branch or pull request for this workflow unless the maintainer explicitly requests one. Fetch the current head, preserve concurrent work, validate changes locally, then fast-forward through the connected GitHub integration using the expected head. Honor all repository protections; never force-push or bypass checks. Verify CI after each commit and stop on a regression. Contributor PRs remain supported.
- Read PRODUCT.md, ROADMAP.md, docs/architecture.md, docs/whitepaper.md and SECURITY.md before changing protocol semantics.
- Preserve native Soroban BN254 verification and exact public input ordering. New circuits require an explicit relation, range constraints, independent test vectors and adversarial tests. Never substitute mocks for cryptographic verification.
- Bind proof statements to the network, verifier, profile, subject and nonce. Fail closed on authorization and policy errors.
- Treat Testnet, developer-generated setup and the four-row classifier as experimental. No Mainnet or production trust claims without independently reviewed circuits, setup and governance.
- Never commit private witnesses, setup secrets or signing keys.
- Keep the monorepo modular. Prefer working vertical slices to empty scaffolding. Update SDKs and docs alongside public interface changes.
- Run cargo fmt --all --check; cargo test --workspace --locked; cargo build --locked --release --target wasm32v1-none -p zyronix-contract; npm ci; npm test; npm run explorer:build; python -m unittest discover -s sdk/python/tests (after installing sdk/python). Report actual results and blockers.
- Follow docs/brand.md for the website and explorer. Preserve the selected logo when supplied.
- Keep docs/DEVELOPMENT_STATUS.md current. Cite actual commits, CI and deployment receipts; never fabricate test or ledger evidence.
- GitHub changes in ChatGPT must use the connected GitHub integration, not the owner's remote desktop Git credentials.

- Read docs/README.md, docs/usage.md, docs/protocol-reference.md, docs/privacy.md, docs/stellar.md and docs/scaling.md when implementing a related component.
- Run the fresh ML proof smoke script, ML, independent verifier and provenance suites for related changes. The descriptor and manifest establish local artifact integrity only; never label them ceremony verification.
- Maintain CHANGELOG.md, contribution instructions and reproducible documentation. Keep evidence distinct from research and planned capabilities.

- Atlas16 is a distinct experimental threshold relation. Never admit an Atlas key into the v1 exact-score certificate profile. Run both smoke scripts and the independent verifier suite for circuit changes. Preserve domain-separated commitments and explicit relation semantics.

- BN254 is for synthetic demonstrations after the December 2026 curve advisory. Keep its Stellar Mainnet guard and require an independently reviewed alternative for production. Read docs/security/threat-model.md.

- Maintain the three-stage trust distinction: encoding inspection, supplied-key mathematical verification, and live pinned on-chain policy authorization. Never derive an expected relation from the untrusted artifact itself. Keep the BLS workspace isolated until its integrated CI and security gates pass.

- Core V2 has an experimental admitted-key registry and pinned capability consumer. Read docs/bls-testnet.md, docs/challenges-v2.md and docs/capability-gate.md. The historic deployed issuer predates the exact-Testnet challenge guard. Never treat development setup digests as reviewed ceremony attestations. Keep the v1 and v2 ABI/relations distinct.

- Use the labeled contributor backlog in README.md and CONTRIBUTING.md. Reconcile existing issues and PRs before beginning work, keep acceptance criteria measurable and link partial work with Refs rather than automatic closure. Do not inflate contributor statistics.

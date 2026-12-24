# Mainnet readiness matrix

Snapshot 2026-12-14. **Release decision: blocked.** No gate is completed merely by
an agent review or passing automated tests. Owners are proposed accountable roles;
maintainers must appoint independent reviewers and release approvers. Evidence is
repository evidence, not certification of the current live network.

| Gate / requirement | Owner | Status | Dependencies | Acceptance criteria | Evidence | Blocker / residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| A. Reviewed relations | Cryptography lead + independent reviewer | Blocked | Formal statements and circuit freeze | Independent review of ranges, commitments, public inputs and adversarial proofs | `docs/atlas.md`, `docs/veil-metrics.md`, prover tests | No independent report; constraints may be incomplete |
| B. Proof implementation review | Independent cryptographers | Blocked | A, dependency inventory | Reviewed implementation/version and independent vectors | `tools/verify`, BLS `verify.py` | Independent verification is not implementation audit |
| C. Trusted setup / key provenance | Setup coordinator | Blocked | A/B, reviewed ceremony | Verified contributions, participant separation and admitted key digest | `tools/provenance`, `docs/trusted-setup.md` | Development setup only; compromised setup permits forgery |
| D. Contract security audit | Independent contract auditors | Blocked | Frozen ABI and release WASM | Public resolved audit with authorization, replay and archival coverage | Native/WASM tests and threat model | AI/code tests do not satisfy audit |
| E. Administrator custody | Maintainers / operators | Blocked | D, governance plan | Reviewed custody, rotation, recovery and incident exercise | `docs/governance.md` | No production custody evidence; administrator compromise |
| F. Signed Testnet lifecycle | Contract integration lead | Partial | D, SDKs, ephemeral signers | Full distinct-role passport and delegation lifecycle including denial/revocation | `docs/deployments/agent-passport-testnet.json`, `docs/deployments/delegation-testnet.json` | Signed synthetic passport and delegation lifecycles recorded; passport and delegation restoration has local protocol 30 evidence (`docs/deployments/local-delegation-archival-p30.json`); a Testnet restore and independent review remain outstanding |
| G. Current Mainnet resources | Performance lead | Blocked | A-D, target network config | Exact release measured against current network limits with margin | Existing Testnet and WASM resource tests | No current Mainnet compatibility evidence; guards remain |
| H. Storage renewal/recovery | Operations lead | Partial | Receipt-based maintenance and archival tests | Every release contract and revocation/replay record preserved through restore | `docs/deployments/local-bls-challenge-archival-p30.json`, passport maintenance #44 | Passport and delegation restoration has local protocol 30 evidence (`docs/deployments/local-delegation-archival-p30.json`); a Testnet restore and independent review remain outstanding; local drills are not Mainnet evidence |
| I. Stable interfaces | SDK lead | Partial | D/F, interoperability fixtures | Versioned SDK/CLI errors, malformed transport tests and migration guide | Merged #41/#42, SDK and CLI suites | Compatibility contract not stable |
| J. Backend authentication | Nexus lead | Blocked | Threat model and account standards | Domain/network/nonce-bound authentication, replay/session revocation, tenant tests | Issue #23; `docs/nexus.md`, real HTTP tests | Local key-possession authentication and tenant isolation implemented; ledger signer/contract account authentication and reviewed deployment remain open |
| K. Accessible frontend | Frontend / accessibility lead | Partial | I/J and real adapters | Keyboard, mobile, error states and WCAG 2.2 AA evidence | Website tests and desktop/mobile runtime checks #40 | No full accessibility audit or complete Studio flows |
| L. Scalability evidence | Performance / SRE | Partial | Reproducible workloads | Crypto/indexer/API resource baselines and recovery under bounded load | `docs/scaling.md`, 10k/100k indexer benchmark #46, ML-DSA measurements #45 | Local synthetic measurements do not establish production throughput |
| M. Signed releases | DevSecOps / release signers | Blocked | E, reproducibility | Independently verified signatures, pinned provenance and SBOM | BLS release manifest and budgets; isolated PQC experiment | Manifest unsigned; research signature is not release trust |
| N. Operations / incident response | SRE / security lead | Blocked | E/H/J | Monitors, alerts, backups and documented recovery drill | Storage runbook, indexer continuity tracking | No deployed SLO/alert/incident evidence |
| O. Independent integration | Developer relations | Blocked | Stable SDK and reviewed contracts | External developer reproduces a meaningful integration | Internal gate demo | Internal demonstration is not independent adoption |
| P. Crypto migration | Cryptography / governance | Partial | A-E, algorithm assessment | Reviewed downgrade-resistant suite/migration policy with exercises | ADR 0002 and crypto inventory | Proposed protocol migration; no quantum-safe proof/account path |
| Q. Privacy residuals | Privacy / independent reviewer | Partial | A/J and deployment data flow | Reviewed leakage/retention/worker cleanup and artifact management | `docs/privacy.md`, inventory | Prover sees both artifacts; host compromise and repeated-query leakage |
| R. Maintainer approval | Repository maintainers | Blocked | A-Q | Explicit recorded approval for exact release/network | None | This engineering mission does not authorize Mainnet deployment |

Evidence updates must identify a revision, exact test/run and reviewer. Do not promote
historical Testnet receipts to current authorization or close issues with unmet criteria.

# Engineering checkpoint — 2026-12-15

## Repository and authorization

- Initial upstream main: `5b26087adaa60737d3151dfa83bfdd8a0c262af1`.
- Local clone: `/home/laughter/projects/Zyronix`; upstream remote `origin`.
- Verified GitHub login `Oluwa-Laughter`, profile name Isaac Makinde; existing Git
  identity matches. Upstream permission READ, authorized fork permission ADMIN.
- Fork remote: `https://github.com/Oluwa-Laughter/Zyronix.git`. Upstream merges
  require a maintainer; no branch protection or reviews were bypassed.
- Integration branch `integration/readiness-milestone`; never force-pushed.

## Initial audit and dependencies

At initial inspection main matched the supplied handover. PR #40 `3f4bd57`, #41 `7f82b3c`, #42 `8612eca`
were open with passing Rust, TypeScript, Python and BLS jobs at those heads;
all were mergeable at the initial check. New local changes require new CI evidence.
This local session closed no backlog issue: partial SDK/UI work does not satisfy full issue
#24, authentication #23, delegation #25, inference #26 or independent review gates.

The native BN254 workspace and isolated BLS workspace use soroban-sdk 25.3.2 and
Rust 1.94.0. Website is static HTML/esbuild with a WASM worker; replacing its runtime
is unnecessary to add public pages. Python indexer uses SQLite with non-authoritative
history. Passport contract is merged and native/WASM tested in recorded CI, but
signed distinct-role Testnet authorization was absent at the baseline; current upstream now records it, while passport recovery evidence remains absent.
Several overview docs still describe those merged components as future work.

## Worktrees and ownership (agents now stopped)

| Branch / worktree | Agent | Scope |
| --- | --- | --- |
| `integration/readiness-milestone`, `Zyronix` | coordinator (inherited) | Integration, baseline tests, skill/config inventory, readiness/PQC and checkpoint |
| `review/passport-cli`, `Zyronix-passport` | `gpt-6.2-sol`, high | PR41 review, strict RPC validation, unsigned passport CLI and tests |
| `review/studio-pages`, `Zyronix-studio` | `gpt-6.2-sol`, high | PR40 review, `/protocol`, `/solutions`, responsive/browser validation |
| `review/python-indexer`, `Zyronix-python` | `gpt-6.2-sol`, high | PR42 review/strict RPC validation, bounded indexer benchmark and query profiling |

Four total agent slots, three child agents; one Rust compiler job to respect memory.
Agents committed locally; only coordinator integrates/pushes. On resumption all remaining child agents reached their account usage limit. Their committed changes were recovered; the coordinator is continuing directly without paid-provider changes. These worktrees belong to
this session and this repository, not unrelated projects or prior session context.

## Completed local evidence so far

- Pinned browser prover WASM release built in 3m03s using Rust 1.94.0.
- Baseline `npm ci --ignore-scripts`: 51 packages, zero reported vulnerabilities.
- Baseline `npm test`: 27 passed. Explorer build passed; combined baseline explorer/
  website/workspace source tests: 13 passed. `cargo fmt --all --check` passed.
- Python ML: 11 passed; provenance: 10 passed; storage maintenance: 9 passed;
  independent py_ecc verifier: 13 passed. Python 3.14.8 in agent-local venv.
- Isolated ML-DSA provenance experiment: 5 tests passed. Commit `b3c020e` contains
  implementation, inventory, roadmap, agility ADR, readiness matrix and CI step.
- `docs/benchmarks/pqc-local-2026-12-14.json` records 20 iterations, 3,309-byte
  signatures and measured latency. Same-provider checks only; no audit or production
  signing integration. Dirty flag includes the output report created by redirection.

## Environment

Linux LAUGHTER 7.2.13-200.fc44.x86_64; Intel i5-8365U, 8 logical CPUs, ~15 GiB RAM,
~217 GiB free disk initially. Available memory ~4.6 GiB, swap already heavily used.
Git 2.56.0, gh 2.103.3, Node 26.8.1/npm 11.19.0, Python 3.14.8, rustup 1.29.3,
default Cargo 1.98.1; repository Rust 1.94.0 installed and used. Stellar CLI 30.0.1;
`docker --version` reports 5.8.9 (runtime availability not demonstrated).
Codex CLI 0.175.0. See [skills](skills.md) for pinned guidance and agent definitions.

## Concurrent upstream reconciliation

Fetch on 2026-12-15 found upstream main `d8c99dc`, including merged #40–#48,
passport event discovery/storage selectors, the reviewed SDK/CLI/public-page/PQC/
indexer work, and a genuine signed passport receipt plus two public proof vectors.
Merge `f58c65f` preserves these changes; it does not replay their implementation.
The signed receipt source is `5db5467`; see
`docs/deployments/agent-passport-testnet.json`. This local execution did not submit
those transactions and does not claim them as a new run.

Current follow-up is [PR #49](https://github.com/Zyronix-protocol/Zyronix/pull/49),
from the authorized fork. Once reconciled, its remaining scope is canonical Python
RPC XDR validation, reproducible browser/accessibility/proof CI, protocol explanations,
reviewed skill/custom-agent configuration and this checkpoint. No direct upstream
write permission exists for the verified local account; updated repository guidance
still permits contributor PRs and the user explicitly requested scoped branches.

## New local verification after resumption

- Native Rust workspace passed: 23 passed, 1 ignored resource test pending explicit run.
- v1 contract release WASM built; fresh ML and Atlas smoke pipelines passed genuine
  Arkworks and independent py_ecc verification, including cross-relation rejection.
- Python canonical-XDR fix rejects normalized invalid booleans, extra bytes and
  multiple simulation results. Before upstream reconciliation: SDK 23 passed,
  indexer 48 passed. Full reconciled suites are being rerun.
- Browser proof and nine-width/keyboard/error/reduced-motion checks passed on the
  tracked harness. A pinned Playwright/axe CI run is being added and rechecked.
- The 100k optimized query rerun recorded tail-page p95 3.91 ms and key p95 2.58 ms;
  ingestion 18.49 s during other local build activity. See the dated benchmark section;
  preserve upstream's separate December 14 measurements as separate observations.

## Pending verification and next executable work

1. Finish isolated BLS workspace tests, release artifacts and explicit WASM resource
   suites, with one compiler job. Source contract/prover code is unchanged by PR49.
2. Finish reconciled TypeScript/Python/indexer/browser suites and inspect screenshots.
3. Push final fork commits, update PR49 scope/title, verify CI at exact head and mark
   ready if checks pass. Only a maintainer can merge upstream with this local identity.
4. Next missing passport milestone is archival restoration preserving authorization,
   revocation and duplicate prevention; do not repeat the already recorded signed
   Testnet lifecycle merely because the initial handover lacked it.
5. Scoped delegation, bounded inference, authenticated Nexus, documentation portal
   and full Studio passport flows remain separate implementation milestones.

No Mainnet deployment, real funds, paid infrastructure, secret export, production
crypto claim or independent audit completion is authorized or recorded.

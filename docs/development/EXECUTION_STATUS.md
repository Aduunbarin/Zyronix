# Engineering checkpoint — 2026-12-14

## Repository and authorization

- Initial upstream main: `5b26087adaa60737d3151dfa83bfdd8a0c262af1`.
- Local clone: `/home/laughter/projects/Zyronix`; upstream remote `origin`.
- Verified GitHub login `Oluwa-Laughter`, profile name Isaac Makinde; existing Git
  identity matches. Upstream permission READ, authorized fork permission ADMIN.
- Fork remote: `https://github.com/Oluwa-Laughter/Zyronix.git`. Upstream merges
  require a maintainer; no branch protection or reviews were bypassed.
- Integration branch `integration/readiness-milestone`; never force-pushed.

## Initial audit and dependencies

Main matches the supplied handover. PR #40 `3f4bd57`, #41 `7f82b3c`, #42 `8612eca`
remain open with passing Rust, TypeScript, Python and BLS jobs at those heads;
all were mergeable at the initial check. New local changes require new CI evidence.
No backlog issue has been closed: partial SDK/UI work does not satisfy full issue
#24, authentication #23, delegation #25, inference #26 or independent review gates.

The native BN254 workspace and isolated BLS workspace use soroban-sdk 25.3.2 and
Rust 1.94.0. Website is static HTML/esbuild with a WASM worker; replacing its runtime
is unnecessary to add public pages. Python indexer uses SQLite with non-authoritative
history. Passport contract is merged and native/WASM tested in recorded CI, but
signed distinct-role Testnet authorization and passport recovery evidence are absent.
Several overview docs still describe those merged components as future work.

## Active worktrees and ownership

| Branch / worktree | Agent | Scope |
| --- | --- | --- |
| `integration/readiness-milestone`, `Zyronix` | coordinator (inherited) | Integration, baseline tests, skill/config inventory, readiness/PQC and checkpoint |
| `review/passport-cli`, `Zyronix-passport` | `gpt-6.2-sol`, high | PR41 review, strict RPC validation, unsigned passport CLI and tests |
| `review/studio-pages`, `Zyronix-studio` | `gpt-6.2-sol`, high | PR40 review, `/protocol`, `/solutions`, responsive/browser validation |
| `review/python-indexer`, `Zyronix-python` | `gpt-6.2-sol`, high | PR42 review/strict RPC validation, bounded indexer benchmark and query profiling |

Four total agent slots, three child agents; one Rust compiler job to respect memory.
Agents commit locally; only coordinator integrates/pushes. These worktrees belong to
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

## Pending verification and next executable work

1. Collect agent commits, inspect diffs and integrate reviewed PR branches locally.
2. Finish native workspace tests; build v1 contract WASM, then isolated BLS tests and
   release-WASM tests with one build job. Run proof smoke suites when binaries exist.
3. Re-run integrated TypeScript/Python/web tests; inspect actual browser screenshots.
4. Push fork branch and open upstream PR, record CI at exact final head. Maintainer
   action is required for upstream merge; existing PRs must not be misreported merged.
5. Next contract milestone: a new signed passport Testnet runner with independent
   ephemeral subject/controller/model-owner signatures, enforce-mode negatives,
   issuance/check/revocation and separate archive recovery evidence. No new Testnet
   transaction has been submitted in this session.
6. Only then advance scoped delegation and bounded inference. Authenticated Nexus,
   documentation portal and full Studio passport flows remain separate milestones.

No Mainnet deployment, real funds, paid infrastructure, secret export, production
crypto claim or independent audit completion is authorized or recorded.

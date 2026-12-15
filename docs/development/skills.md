# Engineering skills and agent inventory

Reviewed 2026-12-14. Skills are guidance, not permission to change security boundaries.
Project instructions and repository toolchain pins take precedence over skill examples.

## Installed and applied

| Skill | Source revision / license | Purpose and review |
| --- | --- | --- |
| `skill-installer` | Existing Codex system skill; not reinstalled | Applied installation/revision workflow; read helper instructions, used a local copy of reviewed Markdown instead of remote execution |
| `smart-contracts` | `stellar/stellar-dev-skill` `5a40eb3a335400f576f764c0b8b2b93045e158e4`, Apache-2.0 | Contract authorization, TTL and review boundaries; installed under `.agents/skills`, including companion guides |
| `zk-proofs` | Same Stellar revision/license | Proof/statement distinction, context and curve isolation; installed under `.agents/skills` |
| `property-based-testing` | `trailofbits/skills` `c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5` | Read skill and generation guide for adversarial invariant design; not installed or executed; exhaustive byte mutations used for bounded experiment |
| `playwright` | `openai/skills` `49f948faa9258a0c61caceaf225e179651397431`, Apache-2.0 | Reviewed browser workflow and wrapper; wrapper uses an unpinned npm tool so it was not executed; browser validation uses explicitly installed tooling |

Stellar skill files and their Apache license are copied unchanged at the pinned
revision. They contain examples for newer SDK versions; Zyronix remains pinned to
`soroban-sdk=25.3.2` and Rust 1.94.0. No skill example changes the BN254 restriction.
Optional sibling skills referenced in those files are not installed automatically.
New skills will be discoverable on the next turn; reviewed content was read directly
for this session. No remote skill script was executed.

## Discovery and deferred installation

Inspected user-level SKILL.md inventory and official repository trees. The seven
requested design skills were not present in the inspected user skill directories;
do not treat the mission's selection list as an installed version inventory.
The frontend currently follows repository brand guidance; broader design-skill review
remains pending. Exact Stellar names discovered: `smart-contracts`, `zk-proofs`,
`dapp`, `data`, `standards` (also `assets`, `agentic-payments`, `cross-chain`).

Trail of Bits publishes `entry-point-analyzer`, `constant-time-analysis`,
`zeroize-audit`, `spec-to-code-compliance`, `mutation-testing`, `variant-analysis`,
`rust-review`, `sharp-edges`, CodeQL/Semgrep and fuzzing skills. Discovery does not
constitute a source/security review or installation of all those tools.

OpenAI publishes `security-threat-model` and `playwright`. wshobson's tree includes
`architecture-patterns`, `api-design-principles`, `python-testing-patterns`,
`python-observability`, and `rust-async-patterns`. Supabase source revision observed:
`c9be0e931b7930f7d02126d04774d904c381e7d7`; PostgreSQL migration is deferred while
the SQLite benchmark establishes a baseline. Actionbook publishes ownership,
resource, type-driven, errors, concurrency, performance and unsafe-code guidance;
joshuadavidthomas publishes `rust`. These are discovery candidates, not installed
or trusted runtime dependencies. No custom crypto skill was needed for the isolated
standard-library signing experiment; no custom algorithm was introduced.

## Agent configuration and official docs

Codex CLI 0.175.0; runtime exposes four total concurrent slots. Three implementation
agents use `gpt-6.2-sol` with high reasoning; coordinator remains inherited.
Available registry includes `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6-luna`.
The fifteen `.codex/agents/*.toml` role definitions use these verified identifiers;
they do not override the running principal model. TOML parses successfully.
Actual tool-spawned agents receive explicit ownership instructions; custom-file
auto-discovery was not proven by this session.

Project `.codex/config.toml` declares the official documentation endpoint. The CLI's
`mcp get` did not discover that project entry in this invocation, so a separate
`zyronix-stellar-docs` entry was added through supported `codex mcp add` without
overwriting other entries. This does not prove a successful MCP request in this
session. Official HTTP docs were consulted directly. Raven requires OAuth and was
investigated but not authenticated or installed.

References: [Stellar AI tooling](https://developers.stellar.org/docs/build/building-with-ai),
[Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents).

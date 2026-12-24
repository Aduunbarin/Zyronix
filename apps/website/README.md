# Zyronix verification workspace

The public workspace connects local proof generation, Testnet certification, policy checking and registry records. The classic explorer stays available at `/explorer/`.

## Public pages

- `/protocol/` explains the evaluation lifecycle, public data and three verification stages. It links to the architecture, whitepaper and threat model.
- `/solutions/` describes the Atlas challenge, Veil metric experiments and Sentinel capability consumer. It links to the recorded challenge timeline and the source documentation for each experiment.

Both routes are static directory indexes included in the website build and readable without JavaScript. The homepage and its workspace tools use the existing hash routes, including `/#studio`, `/#core-v2` and the direct link `/#challenge-title` to the recorded timeline. The Markdown documents remain the technical references.

## Build and run

Use the repo’s pinned Rust toolchain and Node 22.12 or newer.

```sh
rustup target add wasm32-unknown-unknown
npm ci --ignore-scripts
npm run site:build
node --test apps/website/site.test.mjs apps/website/studio.test.mjs
npm run site
```

Serve `dist/site` over HTTPS or at localhost. The static build bundles the pinned Stellar SDK and Freighter API, and compiles the shared Arkworks prover to `prover.wasm`. Proofs run in a dedicated browser worker and use fresh Web Crypto entropy. The witness and proving key are processed in memory. The worker ends after each request. Downloaded packages contain public evaluation data and either a development verification key or a Testnet binding.

## Workspace flows

- **Sample.** Generate a fresh proof for four synthetic rows. Download it and reopen it with **Import proof**. Its local parameters are independent from the published Testnet example.
- **Generate.** Load a four-row reference witness and matching Arkworks proving key exported by the [local tooling](../../docs/usage.md). Supply an active profile and the subject account. The browser checks the deployed WASM, verifier-generated context, registered commitments and verification key. **Import proof** also accepts a Testnet proof package exported by the Studio.
- **Certify.** Use a funded Freighter Testnet account that matches the proof subject. Review the simulated fee and explicitly sign before submission. The browser checks that the signed transaction matches the simulated transaction and that the wallet signed with the expected account. Supported deployments use the WASM hash pinned by the [public Testnet receipt](../../docs/deployments/testnet.json). Profile registration and administrative writes use the CLI or SDKs.
- **Verify.** Enter a certificate for the reference deployment, an expected subject obtained independently, and a policy ID. Supply a policy version to pin the rules. Custom contracts can be inspected as untrusted responses.
- **Registry.** Read on-chain models, benchmarks, profiles and current policies. Follow profile links to its model and benchmark.

Use synthetic data on Testnet. The curve advisory and production assumptions are documented in [ADR 0001](../../docs/adr/0001-bn254-demo-scope.md).

## Expanded workspace

See [workspace guide](../../docs/workspace.md) for dashboard, account, local artifacts, privacy and indexed history. The local combined server enables history; the static site alone does not include an index API.

## Core V2 public verification

The Core V2 view publishes the historical BLS Testnet receipt and genuine Atlas16 public proof, with local encoding inspection, native supplied-key mathematical verification via unsigned Testnet simulation and a separate pinned issuer/policy simulation for an independently entered subject. No private files or wallet signatures are required. The historical certificate was deliberately revoked; its receipt is not an authorization. Live checks fail closed if Testnet state is archived or unavailable. The browser prover remains the BN254 reference; BLS local proving and general V2 authoring are not implemented by this view. The static deployment does not run the history API.


## Atlas challenge evidence timeline

The Core V2 view also displays five ordered transactions from the committed synthetic challenge receipt, with source revision, issuer, round, certificate, and minimum metric. The UI checks receipt shape, identity field agreement, ledger windows and transaction identifier format before displaying links. Independent proof verification and live authorization are separate checks. Invalid or missing artifacts produce an unavailable state. The responsive timeline animates briefly when the browser allows motion. Run `node --test apps/website/site.test.mjs` for the fixture and negative tests. Issue #27 tracks automated browser and accessibility coverage.
# Reproduce browser checks

From the repository root, install optional browser tools into the ignored build
directory. Playwright 1.61.1 and axe-core 4.11.1 are pinned development dependencies; no global
installation or system package changes are required.

```sh
npm ci --ignore-scripts
npm run build
PLAYWRIGHT_BROWSERS_PATH=dist/browser-tools/browsers npx playwright install chromium --only-shell
npm run site:build
python3 -m http.server 3014 --bind 127.0.0.1 --directory dist/site
```

With that server running, in a second terminal:

```sh
PLAYWRIGHT_BROWSERS_PATH=dist/browser-tools/browsers npm run test:browser
```

The first script checks keyboard navigation, native disclosure, receipt links,
nine viewport widths, reduced motion, unavailable receipts and JavaScript-disabled
public pages, plus automated axe WCAG A/AA checks at desktop/mobile widths. It writes screenshots to `dist/browser-review`. The second generates
a genuine synthetic browser proof, verifies locally, exports only the public
package, re-imports it and checks that page requests stay local. Both require a
loopback server; neither connects a wallet, signs or submits transactions.
Two further suites cover wallet, network, RPC, privacy and accessibility states
with synthetic wallet and RPC doubles; see
[browser coverage and limits](../../docs/studio-browser-coverage.md). These
checks do not establish complete WCAG conformance or an independent privacy audit.

## Single-use review delegation

Open [Delegation](http://127.0.0.1:3001/#delegation) after starting the site.
The example button, available in builds with a completed synthetic deployment
receipt, reads the accepted grant and receipt from Testnet. It cannot populate
signing pins. A reset or archived record may make that read unavailable.

1. Enter the three independently trusted contract addresses and their lowercase
   SHA-256 WASM hashes, plus the immutable policy ID. Use a public G account as
   the source. Inspect a passport by its ID and verify its subject, controller,
   commitments and expiry against the intended review.
2. Choose **Grant one review** as its controller. Enter the exact nonzero public
   32-byte review digest as lowercase hex, exclusive expiry ledger and fee cap.
   Each preparation generates a fresh nonce. For **Submit a review**, use the
   subject as source, the grant ID and the independently expected digest.
   Either subject or controller can choose **Revoke a grant**.
3. Simulate and review the exact action, records, policy, signer, fees and
   unsigned XDR. Freighter must be on Testnet with the selected source.
   Studio accepts one source-account authorization and one wallet signature
   over the exact envelope. Use the transaction link to resolve uncertain
   outcomes before retrying. Inspect the grant and receipt again after submission.

A record read does not authorize an operation. Contract checks run atomically
on execution. See [delegation semantics](../../docs/delegation-v1.md).
Browser smoke tests use synthetic RPC responses and real SDK assembly for grant,
submit and revoke, including signer, fee and invocation denials. They do not
use a wallet extension or submit transactions.

## Passport management in Studio

Open `/#passports` and provide independently selected Testnet registry and
issuer addresses, their release WASM hashes, an immutable policy ID and a
public source account. Inspection checks both executable pins, the registry
binding, the canonical passport ID and the current pinned policy simulation.
Historical records remain visible after revocation. A denied current policy
cannot authorize another action.

A subject or controller can simulate passport revocation with a fee cap, review
the exact unsigned transaction and confirm with Freighter. The returned
signature and source account are checked against the reviewed envelope before
submission. The page links to the resulting Testnet transaction.

Issuance preparation reconstructs the passport ID and checks the simulation's
three distinct Soroban authorization roles. The transaction source may satisfy
one role through a source-account entry. The browser exposes the unsigned
envelope for a compatible multi-party signing workflow. A single Freighter
signature cannot satisfy the subject, controller and admitted model owner
requirements, so the page does not submit an issuance transaction. Inspect the
certificate, profile and model-owner role independently before authorizing it.
The [signed passport runner](../../docs/agent-passports-v1.md) demonstrates the
full role set on Testnet.

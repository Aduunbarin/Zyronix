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
directory. These exact versions were used for the December 2026 review; no global
installation or system package changes are required.

```sh
npm install --prefix dist/browser-tools --no-save --package-lock=false --ignore-scripts playwright@1.61.1
PLAYWRIGHT_BROWSERS_PATH=dist/browser-tools/browsers dist/browser-tools/node_modules/.bin/playwright install chromium --only-shell
npm run site:build
python3 -m http.server 3014 --bind 127.0.0.1 --directory dist/site
```

With that server running, in a second terminal:

```sh
PLAYWRIGHT_BROWSERS_PATH=dist/browser-tools/browsers node apps/website/browser-smoke.mjs
PLAYWRIGHT_BROWSERS_PATH=dist/browser-tools/browsers node apps/website/browser-proof-smoke.mjs
```

The first script checks keyboard navigation, native disclosure, receipt links,
nine viewport widths, reduced motion, unavailable receipts and JavaScript-disabled
public pages. It writes screenshots to `dist/browser-review`. The second generates
a genuine synthetic browser proof, verifies locally, exports only the public
package, re-imports it and checks that page requests stay local. Both require a
loopback server; neither connects a wallet, signs or submits transactions. These
checks do not establish complete WCAG conformance or an independent privacy audit.

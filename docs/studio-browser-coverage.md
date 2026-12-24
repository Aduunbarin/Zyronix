# Studio browser coverage

What the automated browser checks for the built site (`dist/site`) exercise, and
what they do not. Tracks [issue #27](https://github.com/Zyronix-protocol/Zyronix/issues/27).

## Run

CI runs these in the `typescript` job. Locally, from the repository root, with
Node 22.12+, the pinned Rust toolchain and `wasm32-unknown-unknown`:

```sh
npm ci --ignore-scripts
npm run build
npx playwright install chromium --only-shell
npm run site:build
python3 -m http.server 3014 --bind 127.0.0.1 --directory dist/site
```

In a second terminal run `npm run test:browser`. Set `ZYRONIX_REVIEW_URL` to use
another loopback address. The workflow suite runs `cargo run -p zyronix-prover`,
so the first run also compiles the native prover.

## What is real and what is synthetic

| Part | In these tests |
| --- | --- |
| Built site, browser worker, DOM | Real, in headless Chromium |
| Proof generation and verification | Real WASM. Sample proofs, and one proof from a synthetic witness with a proving key from the native CLI |
| Transaction building, XDR, hash and signature checks | Real SDK code |
| Freighter | **Synthetic.** A script answers the extension's page messages with throwaway keys |
| Stellar RPC and contract records | **Synthetic.** Requests to the Testnet RPC URL are intercepted |

The synthetic doubles test interface behaviour only. A "satisfied", "confirmed"
or "record found" state reached through them is not a deployment receipt, wallet
consent or evidence of proof validity. No test signs with a real account or
sends anything to Testnet, and the workflow suite fails on any unmocked request
to another host.

## Cases

| Suite (`apps/website/`) | Exercises |
| --- | --- |
| `studio-workflows-smoke.mjs`, proving | Witness and proving-key upload, public-only export and re-import, salts absent from requests, storage and page text, malformed witness, mismatched key |
| same, invalid proof | Changed score, swapped and off-curve points, changed commitment, out-of-range score, unknown version, non-JSON, oversized file, wrong context; earlier result removed |
| same, wallet and envelope | No extension, rejected access, rejected signature, wrong account, changed envelope, forged and missing signature, declined passport role approval. A control case checks that an exact signature reaches submission |
| same, network | Wallet on another network at connect and between simulation and signing; RPC reporting another network at certification |
| same, RPC failure | Abort, HTTP 500 and JSON-RPC error for Verify, Registry and Dashboard reads; failed certification simulation, submission and polling; Studio import, Core V2, delegation and passport outages |
| same, privacy clearing | Selected files, proof, unsigned certification, delegation and passport reviews, account, artifact and Core V2 summaries; late wallet answer; refusal while busy |
| `studio-accessibility-smoke.mjs` | Tab and Enter through workspace routes and the sample proof round trip, visible focus outline, focus after busy actions, control labels, axe WCAG A/AA including contrast, overflow at 320, 390, 768 and 1280 px in empty, proof, review and error states |
| `browser-smoke.mjs`, `delegation-smoke.mjs` | Public pages with and without JavaScript, skip link, challenge timeline, reduced motion, delegation preparation, three-role passport handoff |
| `browser-proof-smoke.mjs` | Sample proof, export, re-import, dedicated workers, no external requests |
| `passport-handoff.test.mjs` | Handoff signing, rejection and stale responses without a browser |

## Not covered

- **The real Freighter extension**: its consent screens, its own network and
  account switching, Soroban authorization signing and any version difference in
  its page messages. This needs a manual Testnet walkthrough, such as the one in
  [passport handoff](passport-handoff.md).
- Live Stellar RPC, submission, ledger confirmation and readback. The successful
  certification and confirmation screens are not asserted.
- Firefox, WebKit, real mobile devices and touch use of wallet flows.
- Screen readers. axe and keyboard checks do not establish WCAG conformance, and
  contrast of disabled controls and focus indicators is not measured.
- Secure memory erasure, extension permissions, downloaded files and browser
  caches. The privacy checks cover what the page holds and shows.
- Clearing does not reset the public lookup forms in Verify, Registry and History;
  the privacy page does not claim to.
- The indexed history view with a running index, and the classic explorer beyond
  `explorer/reviews-smoke.mjs`.

# Zyronix verification workspace

The public workspace connects local proof generation, Testnet certification, policy checking and registry records. The classic explorer stays available at `/explorer/`.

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

The Core V2 view also displays five ordered transactions from the committed synthetic challenge receipt, with source revision, issuer, round, certificate, and minimum metric. The UI validates the expected receipt shape, identity bindings, ledger windows and transaction identifier format before displaying links. These are consistency checks on public historical artifacts, not independent proof verification, a live chain query, or authorization. Invalid or missing artifacts produce an unavailable state. The responsive timeline uses short decorative motion only when the user has not requested reduced motion. Run `node --test apps/website/site.test.mjs` for the fixture and negative tests; full browser interaction and visual coverage remain outstanding under #27.

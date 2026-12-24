# BLS12-381 replacement-curve experiment

A separately versioned supplied-key Groth16 verification experiment, using CAP-0059 native Soroban BLS12-381 functions. This package is isolated from the original workspace and does not modify the reference contract or its Mainnet restrictions. The experiment itself also denies Mainnet verification.

**Supplied-key verification is not certification.** The caller supplies the verification key to the mathematical entrypoints; the separate experimental admitted-key registry is described below. An accepted proof establishes the pairing equation for the supplied key and inputs only, not key provenance, model quality, subject authorization or replay resistance. Context scalar 1 is synthetic. No live deployment or trusted ceremony is claimed.

## Relation

The bounded reference classifier uses two unsigned 8-bit weights, two unsigned features per row, bias and threshold. Four ordered private rows, Boolean labels, and independent nonzero salts are private. The public statement is (model commitment, benchmark commitment, context, exact correct count 0..4, evidence). The circuit enforces distinct nonzero salts, bounded comparison and the exact public correct count. The model and benchmark packing are little-endian byte concatenations of fixed length, injective in the new scalar field.

Poseidon parameters are generated for the BLS12-381 scalar modulus using Arkworks' parameter generator (width 3, rate 2, capacity 1, alpha 5, 8 full and 57 partial rounds, skip 0); domain tags 101/102/103 distinguish the experimental commitments. A standard-library [Python implementation](poseidon.py) derives the same parameters, reproduces the Poseidon authors' published `poseidonperm_x5_255_3` vector, and recomputes the Atlas16, Veil16 and Horizon commitments. Independent security review remains required. No BN254 commitment, proof or key is reused.

CAP-0059 uncompressed coordinates: G1 x||y (96 bytes), G2 x.c1||x.c0||y.c1||y.c0 (192 bytes). Reject identity, noncanonical limbs and malformed flags; explicitly check both subgroups before MSM and the four-pair equation. Host errors must be treated as denial. Public scalars are 32-byte big-endian canonical Fr values. The key has six IC points. Proof point encoding is 384 bytes.

## Reproduce

From this directory, with repository Rust pin and Python 3.12 (or compatible):

    mkdir -p fixtures
    cargo run --locked --example vector > fixtures/vector.json
    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -m unittest -v test_verify
    cargo test --locked --profile dev --test interop
    cargo build --locked --release --target wasm32v1-none --lib
    ZYRONIX_BLS_WASM="$PWD/target/wasm32v1-none/release/zyronix_bls_experiment.wasm" ZYRONIX_BLS_VECTOR="$PWD/fixtures/vector.json" cargo test --locked --profile dev --test interop release_wasm -- --ignored --nocapture

Fresh randomness generates a public key/proof package; no private witness, salts or setup secrets are exported. The generator locally verifies the genuine proof and rejects changes to every public input. Python verifies the public package independently and tests rejection. The native test and release WASM test exercise actual host functions and resource measurements.

## Local observations, December 8, 2026

On LAUGHTER with Rust 1.97.1 and SDK 25.3.2: native library check and release WASM build succeeded (10,714 bytes). Fresh Arkworks proof accepted; all five altered-input checks rejected. Independent py_ecc 8.0.0 suite passed 7/7. Measured setup-mode shape: 1,639 constraints, six instance variables including constant one, 1,633 witness variables. Remote access stopped returning final results during host test linking. The branch reconstructs the local implementation from its original source inputs and includes fresh-vector generation in CI rather than claiming the inaccessible local vector is published. Exact branch build and host resource results must be confirmed by CI.

## Release manifest and size budgets

Run the four release builds from this directory on a committed, unmodified checkout:

    cargo build --locked --release --target wasm32v1-none --lib
    cargo build --locked --release --target wasm32v1-none -p zyronix-capability-gate
    cargo build --locked --release --target wasm32v1-none -p zyronix-agent-passport
    cargo build --locked --release --target wasm32v1-none -p zyronix-review-delegation
    python3 release_manifest.py create > /tmp/release-manifest.json
    python3 release_manifest.py check --manifest /tmp/release-manifest.json
    python3 release_manifest.py sbom > /tmp/sbom.json

`create` refuses a modified tree or a rustc that differs from `rust-toolchain.toml`, and records the source commit, toolchain, build commands, SHA-256 of the build inputs (manifests, `Cargo.lock`, toolchain pin) and each WASM's digest and size. `check` fails on digest, path, size or budget metadata drift against a manifest or on a size above the reviewed budget in `release_manifest.py` (issuer 57,344 bytes, gate 12,288 bytes, passport 24,576 bytes); `budget` checks sizes alone. `sbom` is a CycloneDX 1.5 inventory of every `Cargo.lock` package, dev and build tooling included, with crates.io checksums. CI runs all three after the release builds. Status is always `unsigned_unreviewed`: the manifest is not a signature, audit or deployment record.

On 8 December 2026 two clean rebuilds with Rust 1.94.0 produced identical WASM (issuer 50,599 bytes `7fec7dcd…`, gate 9,069 bytes `714bb030…`). The deployed Testnet build in `docs/deployments/bls-testnet.json` came from an earlier source and toolchain; its digests are expected to differ.

Release checklist: build from a reviewed commit with the pinned toolchain; run the CI matrix; keep the manifest and SBOM with the release notes; raise a budget only in a reviewed change that states why; record simulated maximum fees separately from charged fees; treat Testnet receipts as historical because resets and archival can remove state; roll back by redeploying a previously manifested build rather than upgrading in place; keep the Mainnet restrictions. No package is published by these steps.

## Reproducible resource measurements

The Atlas16 smoke script creates a fresh synthetic witness and setup in a
private temporary directory. It now records proof-generation elapsed seconds
and peak child RSS (KiB on Linux/macOS), and fails if the public proof is not
384 bytes or the declared circuit shape differs from the reviewed baseline
of 2,130 constraints, six instance variables, and 2,110 witness variables.
On December 22, 2026, a local synthetic run using the existing pinned desktop build reported 384 proof bytes, 2.057 seconds and 18,048 KiB peak RSS; all four independent Atlas verifier tests passed. Proving time and RSS are observations, not machine-independent CI ceilings.
Fresh randomized proof bytes are not expected to match a prior fixture.

The CI release-WASM `interop` and `policy_gate` tests print the local host
instruction, memory, storage-entry and byte resource estimates. The existing
host budget assertions and release manifest enforce ceilings independently
of the timing observation. Local host estimates are not network fees.
For historical network charges and maximum simulated fees consult
[the signed challenge receipt](../../docs/deployments/bls-challenge-testnet.json)
and [archival recovery](../../docs/archival-recovery.md).
The [Horizon receipt history](../../docs/horizon-testnet.md) independently
checks public transaction signatures and results; do not claim that an
unsigned release manifest verifies a release signature.

Review a changed circuit shape explicitly; preserve private witness and key
cleanup and do not upload secret proving artifacts. Release CI must run the
fresh randomized smoke and independent verifier before publishing anything.

## Next steps

Pin reviewed circuit and key identity in a new profile, derive a network/verifier/subject/profile/nonce context, enforce owners' authorization and certificate semantics, add resource regression budgets based on measurement, establish trusted setup, and review commitment parameters. See issues #7–#10. This is experimental and unaudited; no production use.

## Shared Atlas16 verification

The original Atlas16 experimental branch is consolidated here: the `prover` member retains the BLS threshold CLI, and the same native verifier exposes separate `verify_ref` (exact score 0–4) and `verify_atlas` (minimum 1–16) entrypoints over the shared pairing implementation. Both are supplied-key math checks, not trusted profiles. A caller can supply a key for a different relation with compatible public inputs: the entrypoint itself does not authenticate relation identity. Only a future admitted-key registry can establish it. Both entrypoints deny Mainnet. The independent Python verifier requires an explicitly selected relation. The BLS threshold branch previously measured 2,130 constraints and 384 proof bytes; integrated resource tests must be rerun for the shared artifact.

    cargo test --locked -p zyronix-bls-prover
    cargo build --locked -p zyronix-bls-prover
    python3 -m pip install -r requirements.txt
    bash atlas-smoke.sh target/debug/zyronix-bls-prover
    cargo test --locked --test atlas_interop

This supplied-key section does not assert certificate issuance. The separate registry below has historical Testnet certification evidence; #7 and #8 track the broader governance and metrics work.

## Admitted-key certification prototype

The experimental contract now requires an administrator at construction. Admission pins a relation, both artifact owners, canonical commitments, nonzero circuit and setup digests, and the full validated verification key. The content-addressed profile is immutable and can be disabled. Certification requires subject authorization and a proof bound to the network, current contract, profile, subject and nonce via a canonical 248-bit context. Certificate identity prevents duplicate issuance for the same tuple. Content-addressed policies pin profile, minimum and ledger freshness; revocation and disabling fail closed. The threshold metric is a lower bound, never an exact score. Setup digests are declarations rather than verified ceremony transcripts, and admin/owners are trusted for correct key admission. No production claim. Historical Testnet certification and revocation are recorded in [Core V2 evidence](../../docs/bls-testnet.md), and local archival recovery is separately documented in [archival recovery](../../docs/archival-recovery.md). Audited admission and independent review remain outstanding.

    cargo test --locked --test certification

## Commit-before-reveal challenges (experimental)

The BLS registry and challenge mutations now require the exact Stellar Testnet network ID (host tests emulate it). The general supplied-key mathematical verifier remains separate. See [challenge protocol](../../docs/challenges-v2.md) for seal construction, ledger windows, profile ownership, round nonces, cancellation, finalization and caveats. Run `cargo test --locked --test challenge`.

## Veil16 metrics

See [private metric thresholds](../../docs/veil-metrics.md) for separate precision, recall and F1 experimental relations. These are offline proofs only; existing certification accepts no such relation.

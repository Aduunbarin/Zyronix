#!/usr/bin/env bash
# Run from a checkout with rustup's wasm32v1-none target installed.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-1}"
target="${CARGO_TARGET_DIR:-target}"
release="$target/wasm32v1-none/release"
mkdir -p "$target"
out=$(mktemp -d "$target/review.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
# The Horizon feature and default issuer share one output filename.
cargo build --locked --release --target wasm32v1-none -p zyronix-bls-experiment --features horizon-wasm
cp "$release/zyronix_bls_experiment.wasm" "$out/horizon.wasm"
cargo build --locked --release --target wasm32v1-none -p zyronix-bls-experiment \
    -p zyronix-agent-passport -p zyronix-review-delegation -p zyronix-verified-review
for name in bls_experiment agent_passport review_delegation verified_review; do
    cp "$release/zyronix_$name.wasm" "$out/"
done
wc -c "$out"/*.wasm
sha256sum "$out"/*.wasm
ZYRONIX_REVIEW_WASM_DIR="$out" cargo test --locked --test verified_review atomic_review_wasm -- --ignored --nocapture

#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 || "$1" != /* || -e "$1" ]]; then
  echo "Usage: bash scripts/horizon-testnet.sh NEW_ABSOLUTE_RECEIPT_PATH MAX_STROOPS_PER_TX" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
unset CARGO_TARGET_DIR
npm ci
npm run build
cd experiments/bls12-381
cargo build --locked --profile test -p zyronix-bls-prover
cargo build --locked --target-dir target/horizon-release --release --target wasm32v1-none \
  -p zyronix-bls-experiment --features horizon-wasm
node horizon-testnet.mjs --testnet "$1" "$2"
node validate-horizon.mjs "$1"

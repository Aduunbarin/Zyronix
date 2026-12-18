#!/usr/bin/env bash
set -euo pipefail
prover="$(realpath "${1:?path to zyronix-bls-prover}")"
python_bin="${ZYRONIX_VERIFY_PYTHON:-python3}"
if [[ "$python_bin" == */* && "$python_bin" != /* ]]; then
  python_bin="$PWD/$python_bin"
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../experiments/bls12-381"
umask 077
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-1}"
"$python_bin" horizon_smoke.py "$prover" "${2:-}"

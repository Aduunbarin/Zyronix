#!/usr/bin/env bash
set -euo pipefail
prover="$(realpath "${1:?path to prover}")"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
python3 - "$work/witness.secret" <<'PY'
import json,secrets,sys
r=0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
a,b=secrets.randbelow(r-1)+1,secrets.randbelow(r-1)+1
while a==b: b=secrets.randbelow(r-1)+1
rows=[{"features":[int(i<6),0],"label":i<4 or 6<=i<10} for i in range(16)]
with open(sys.argv[1],"x") as f:
    json.dump({"weights":[1,0],"bias":0,"threshold":1,"rows":rows,
               "model_salt":f"{a:064x}","benchmark_salt":f"{b:064x}"},f)
PY
for pair in precision:6666 recall:5000 f1:5714; do
  metric="${pair%:*}"; minimum="${pair#*:}"
  "$prover" metrics-setup "$metric" "$work/$metric.key.secret" >/dev/null
  "$prover" metrics-prove "$metric" "$work/$metric.key.secret" "$work/witness.secret" "$(printf '%064d' 7)" "$minimum" > "$work/$metric.json"
  python3 verify.py "$work/$metric.json" "veil16-bls12-381-$metric-v1"
  python3 poseidon_check.py "$work/witness.secret" "$work/$metric.json"
  if "$prover" metrics-prove "$metric" "$work/$metric.key.secret" "$work/witness.secret" "$(printf '%064d' 7)" "$((minimum+1))" >/dev/null 2>&1; then
    echo "unsatisfied threshold accepted" >&2;exit 1
  fi
  "$prover" metrics-describe "$metric"
done
ZYRONIX_METRIC_VECTORS="$work" python3 -m unittest -v test_metrics_verify

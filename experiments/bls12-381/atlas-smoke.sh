#!/usr/bin/env bash
set -euo pipefail
prover="$(realpath "${1:?path to atlas prover}")"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
python3 - "$work/witness.secret" <<'PY'
import json,secrets,sys
r=0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
a,b=secrets.randbelow(r-1)+1,secrets.randbelow(r-1)+1
while a==b: b=secrets.randbelow(r-1)+1
rows=[{"features":[0,0],"label":False} for _ in range(16)]
rows[0]["label"]=True
with open(sys.argv[1],"x") as f:
    json.dump({"weights":[0,0],"bias":0,"threshold":1,"rows":rows,
               "model_salt":f"{a:064x}","benchmark_salt":f"{b:064x}"},f)
PY
"$prover" setup "$work/key.secret" > "$work/vk.json"
python3 - "$prover" "$work" <<'PY'
import json, pathlib, resource, subprocess, sys, time
prover, work = sys.argv[1], pathlib.Path(sys.argv[2])
start = time.perf_counter()
with (work/"evaluation.json").open("x") as out:
    subprocess.run([prover, "prove", str(work/"key.secret"), str(work/"witness.secret"),
                    "1".zfill(64), "12"], stdout=out, check=True)
elapsed = time.perf_counter() - start
proof = json.loads((work/"evaluation.json").read_text())["proof"]
proof_bytes = sum(len(bytes.fromhex(proof[name])) for name in ("a", "b", "c"))
if proof_bytes != 384:
    raise SystemExit("Atlas16 proof encoding size regression")
# Linux ru_maxrss is KiB. Record, rather than gate on, machine-dependent latency/RSS.
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
if sys.platform == "darwin":
    rss //= 1024
print(json.dumps({"scope": "synthetic_local_proving", "proof_bytes": proof_bytes,
                  "prove_seconds": round(elapsed, 3), "peak_rss_kib": rss}))
PY
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);e=json.loads((p/"evaluation.json").read_text())
assert e.pop("curve")=="BLS12-381"
assert e.pop("relation")=="atlas16-bls12-381-threshold-v1"
assert e["minimum_correct"]==12 and "score" not in e
v={"curve":"bls12-381","relation":"atlas16-bls12-381-threshold-v1","key":json.loads((p/"vk.json").read_text()),"evaluation":e}
(p/"atlas-vector.json").write_text(json.dumps(v))
PY
python3 verify.py "$work/atlas-vector.json" atlas16-bls12-381-threshold-v1
python3 poseidon_check.py "$work/witness.secret" "$work/atlas-vector.json"
ZYRONIX_ATLAS_VECTOR="$work/atlas-vector.json" python3 -m unittest -v test_atlas_verify
python3 - "$prover" <<'PY'
import json, subprocess, sys
shape = json.loads(subprocess.check_output([sys.argv[1], "describe"]))
if (shape["relation"], shape["constraints"], shape["instance_variables"], shape["witness_variables"]) != (
        "atlas16-bls12-381-threshold-v1", 2130, 6, 2110):
    raise SystemExit("Atlas16 circuit shape changed; review and update the baseline")
print(json.dumps(shape))
PY

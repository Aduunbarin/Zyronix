"""Create a fresh local key and synthetic private data, export public files only."""
import json
import resource
import secrets
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

import poseidon
from horizon import RELATION, SIGNED, context, digest_key
from verify import curve_order


# Relation: (CLI prefix, model fields, features for outputs 1 and 0).
CASES = {
    RELATION: ("horizon", {"weights": [4, 5], "bias": 1, "threshold": 10}, ([1, 1], [1, 0])),
    SIGNED: ("horizon4-signed", {"weights": [-7, 5, 3, -128], "bias": -10},
             ([-2, 1, 0, 0], [2, 1, 127, 3])),
}


def expected_claim(relation, witness, request_context, output):
    """Recompute both commitments and the evidence without the prover's code."""
    if relation == RELATION:
        base = 4011
        model = [*witness["weights"], witness["bias"], witness["threshold"]]
        features = witness["features"]
    else:
        base = 4021
        bias = witness["bias"] + (1 << 15)
        model = [*(w + 128 for w in witness["weights"]), bias & 255, bias >> 8]
        features = [x + 128 for x in witness["features"]]
    m = poseidon.hash_fields(base, [poseidon.pack(model), int(witness["model_salt"], 16)])
    x = poseidon.hash_fields(base + 1, [poseidon.pack(features), int(witness["input_salt"], 16)])
    e = poseidon.hash_fields(base + 2, [m, x, int(request_context, 16), output])
    return {"model_commitment": f"{m:064x}", "input_commitment": f"{x:064x}", "evidence": f"{e:064x}"}


def exercise(prover, export, relation):
    prefix, model, features = CASES[relation]

    def run(command, *args):
        return subprocess.check_output([prover, f"{prefix}-{command}", *args])

    with TemporaryDirectory(dir=".") as temp:
        work = Path(temp)
        key = work / "key.secret"
        private = work / "witness.secret"
        start = perf_counter()
        vk = json.loads(run("setup", key))
        setup = perf_counter() - start
        print(run("describe").decode().strip())
        points = [vk["alpha"], vk["beta"], vk["gamma"], vk["delta"], *vk["ic"]]
        print(json.dumps({"setup_cli_s": setup, "pk_bytes": key.stat().st_size,
                          "vk_point_bytes": sum(len(bytes.fromhex(p)) for p in points)}))
        salts = set()
        while len(salts) < 3:
            salts.add(f"{secrets.randbelow(curve_order-1)+1:064x}")
        model_salt = salts.pop()
        for output in (1, 0):
            witness = {**model, "features": features[1 - output], "model_salt": model_salt,
                       "input_salt": salts.pop()}
            if output == 1:
                for malformed in (json.dumps(list(witness.values())),
                                  '{"bias":1,' + json.dumps(witness)[1:]):
                    private.write_text(malformed)
                    rejected = subprocess.run([prover, f"{prefix}-commitments", private],
                                              capture_output=True)
                    if rejected.returncode <= 0 or rejected.stdout:
                        raise ValueError("expected malformed witness rejection")
            private.write_text(json.dumps(witness))
            pins = json.loads(run("commitments", private))
            request = {name: secrets.token_hex(32) for name in
                       ("network", "verifier", "profile", "subject", "nonce", "action")}
            request.update(relation=relation, key_digest=digest_key(vk, relation), **pins)
            vector = json.loads(run("prove", key, private, context(request)))
            claim = vector["inference"]
            for field, value in expected_claim(relation, witness, claim["context"], output).items():
                if claim[field] != value:
                    raise ValueError(f"independent {field} differs")
            proof = vector["inference"]["proof"]
            print(json.dumps({"proof_point_bytes": sum(len(bytes.fromhex(p)) for p in proof.values())}))
            if vector["inference"]["output"] != output:
                raise ValueError("incorrect decision")
            for kind, data in (("request", request), ("vector", vector)):
                path = work / f"{kind}{output}.json"
                path.write_text(json.dumps(data, indent=2) + "\n")
                if export:
                    with (Path(export) / relation / path.name).open("x") as dest:
                        dest.write(path.read_text())
        print(json.dumps({"prover_child_maxrss": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))
        subprocess.run([sys.executable, "test_horizon.py", str(work), relation], check=True)



def main(prover, export):
    for relation in CASES:
        exercise(prover, export, relation)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")

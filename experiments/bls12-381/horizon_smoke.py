"""Create a fresh local key and synthetic private data, export public files only."""
import json
import resource
import secrets
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from horizon import RELATION, context, digest_key
from verify import curve_order


def main(prover, export):
    def run(*args):
        return subprocess.check_output([prover, *args])

    with TemporaryDirectory(dir=".") as temp:
        work = Path(temp)
        key = work / "key.secret"
        private = work / "witness.secret"
        start = perf_counter()
        vk = json.loads(run("horizon-setup", key))
        setup = perf_counter() - start
        print(run("horizon-describe").decode().strip())
        points = [vk["alpha"], vk["beta"], vk["gamma"], vk["delta"], *vk["ic"]]
        print(json.dumps({"setup_cli_s": setup, "pk_bytes": key.stat().st_size,
                          "vk_point_bytes": sum(len(bytes.fromhex(p)) for p in points)}))
        salts = set()
        while len(salts) < 3:
            salts.add(f"{secrets.randbelow(curve_order-1)+1:064x}")
        model_salt = salts.pop()
        for output in (1, 0):
            witness = {"weights": [4, 5], "bias": 1, "threshold": 10,
                       "features": [1, output], "model_salt": model_salt,
                       "input_salt": salts.pop()}
            if output == 1:
                for malformed in (json.dumps(list(witness.values())),
                                  '{"bias":1,' + json.dumps(witness)[1:]):
                    private.write_text(malformed)
                    rejected = subprocess.run([prover, "horizon-commitments", private],
                                              capture_output=True)
                    if rejected.returncode <= 0 or rejected.stdout:
                        raise ValueError("expected malformed witness rejection")
            private.write_text(json.dumps(witness))
            pins = json.loads(run("horizon-commitments", private))
            request = {name: secrets.token_hex(32) for name in
                       ("network", "verifier", "profile", "subject", "nonce", "action")}
            request.update(relation=RELATION, key_digest=digest_key(vk), **pins)
            vector = json.loads(run("horizon-prove", key, private, context(request)))
            proof = vector["inference"]["proof"]
            print(json.dumps({"proof_point_bytes": sum(len(bytes.fromhex(p)) for p in proof.values())}))
            if vector["inference"]["output"] != output:
                raise ValueError("incorrect decision")
            for kind, data in (("request", request), ("vector", vector)):
                path = work / f"{kind}{output}.json"
                path.write_text(json.dumps(data, indent=2) + "\n")
                if export:
                    with (Path(export) / path.name).open("x") as dest:
                        dest.write(path.read_text())
        print(json.dumps({"prover_child_maxrss": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))
        subprocess.run([sys.executable, "test_horizon.py", str(work)], check=True)


if __name__ == "__main__":
    main(*sys.argv[1:])

"""Unsigned release manifest, lockfile SBOM and WASM size budgets for the BLS12-381 experiment.

Records what was built and from which source; it is not a signature, an audit or a deployment claim.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

VERSION = "zyronix-bls-release-manifest-v1"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGET = "wasm32v1-none"
# Reviewed byte ceilings for the release WASM. Raising one is a deliberate, reviewed change.
ARTIFACTS = {
    "zyronix_bls_experiment": {"path": f"target/{TARGET}/release/zyronix_bls_experiment.wasm", "budget_bytes": 57344},
    "zyronix_capability_gate": {"path": f"target/{TARGET}/release/zyronix_capability_gate.wasm", "budget_bytes": 12288},
    "zyronix_agent_passport": {"path": f"target/{TARGET}/release/zyronix_agent_passport.wasm", "budget_bytes": 24576},
    "zyronix_review_delegation": {"path": f"target/{TARGET}/release/zyronix_review_delegation.wasm", "budget_bytes": 32768},
}
INPUTS = ("experiments/bls12-381/Cargo.toml", "experiments/bls12-381/Cargo.lock",
          "experiments/bls12-381/gate/Cargo.toml", "experiments/bls12-381/prover/Cargo.toml",
          "experiments/bls12-381/passport/Cargo.toml",
          "experiments/bls12-381/delegation/Cargo.toml",
          "rust-toolchain.toml")
BUILD = (f"cargo build --locked --release --target {TARGET} --lib",
         f"cargo build --locked --release --target {TARGET} -p zyronix-capability-gate",
         f"cargo build --locked --release --target {TARGET} -p zyronix-agent-passport",
         f"cargo build --locked --release --target {TARGET} -p zyronix-review-delegation")
COMMIT = re.compile(r"[0-9a-f]{40}")
WASM_MAGIC = b"\0asm\1\0\0\0"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(*args, cwd=HERE):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True, timeout=60).stdout.strip()


def toolchain(root=ROOT):
    pin = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]
    return {"channel": pin["channel"], "target": TARGET, "rustc": run("rustc", "-V")}


def source(root=ROOT):
    commit = run("git", "rev-parse", "HEAD", cwd=root)
    if not COMMIT.fullmatch(commit):
        raise ValueError("source commit is not a full SHA-1 revision")
    dirty = bool(run("git", "status", "--porcelain", "--untracked-files=no", cwd=root))
    return {"commit": commit, "dirty": dirty}


def artifact(name, base=HERE):
    spec = ARTIFACTS[name]
    path = base / spec["path"]
    data = path.read_bytes()
    if not data.startswith(WASM_MAGIC):
        raise ValueError(f"{name}: not a WebAssembly module")
    return {"name": name, "path": spec["path"], "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "budget_bytes": spec["budget_bytes"]}


def create(base=HERE, root=ROOT):
    src = source(root)
    if src["dirty"]:
        raise ValueError("tracked files are modified; build a release only from a committed revision")
    pin = toolchain(root)
    if not pin["rustc"].startswith(f"rustc {pin['channel']} "):
        raise ValueError(f"rustc does not match the pinned toolchain {pin['channel']}")
    return {"version": VERSION, "status": "unsigned_unreviewed", "source": src, "toolchain": pin,
            "build": list(BUILD), "inputs": {p: sha256(root / p) for p in INPUTS},
            "artifacts": [artifact(name, base) for name in ARTIFACTS]}


def check(manifest=None, base=HERE):
    """Return a list of problems: budget overruns and, given a manifest, digest drift against it."""
    problems, recorded = [], {}
    if manifest is not None:
        if manifest.get("version") != VERSION:
            return ["unsupported manifest version"]
        artifacts = manifest.get("artifacts", [])
        recorded = {a["name"]: a for a in artifacts}
        if len(artifacts) != len(ARTIFACTS) or set(recorded) != set(ARTIFACTS):
            problems.append("manifest artifact set differs from the release set")
    for name in ARTIFACTS:
        current = artifact(name, base)
        if current["bytes"] > current["budget_bytes"]:
            problems.append(f"{name}: {current['bytes']} bytes exceeds budget {current['budget_bytes']}")
        if name in recorded:
            for field in ("sha256", "path", "bytes", "budget_bytes"):
                if type(recorded[name].get(field)) is not type(current[field]) or recorded[name].get(field) != current[field]:
                    problems.append(f"{name}: {field} {current[field]} differs from manifest {recorded[name].get(field)}")
    return problems


def sbom(lockfile=HERE / "Cargo.lock"):
    """CycloneDX inventory of every locked package (runtime, dev and build tooling alike)."""
    packages = tomllib.loads(Path(lockfile).read_text()).get("package", [])
    components = []
    for package in sorted(packages, key=lambda p: (p["name"], p["version"])):
        component = {"type": "library", "name": package["name"], "version": package["version"],
                     "purl": f"pkg:cargo/{package['name']}@{package['version']}"}
        if "checksum" in package:
            component["hashes"] = [{"alg": "SHA-256", "content": package["checksum"]}]
        if "source" not in package:
            component["scope"] = "excluded"  # workspace member, built from this source tree
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "zyronix-bls-experiment"},
                         "properties": [{"name": "zyronix:inventory", "value": "Cargo.lock, all targets"}]},
            "components": components}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create", help="print a manifest for the current release build")
    verify = commands.add_parser("check", help="compare built WASM with a manifest and the size budgets")
    verify.add_argument("--manifest", required=True)
    commands.add_parser("budget", help="check only the size budgets (no manifest)")
    commands.add_parser("sbom", help="print a CycloneDX inventory of Cargo.lock")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            print(json.dumps(create(), indent=2))
        elif args.command == "sbom":
            print(json.dumps(sbom(), indent=2))
        else:
            problems = check(json.loads(Path(args.manifest).read_text()) if args.command == "check" else None)
            for problem in problems:
                print(problem, file=sys.stderr)
            if problems:
                return 1
            for name in ARTIFACTS:
                a = artifact(name)
                print(f"{name}: {a['bytes']}/{a['budget_bytes']} bytes sha256={a['sha256']}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

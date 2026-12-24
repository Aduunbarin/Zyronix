"""Core V2 (BLS12-381) provenance manifest and reviewer-attestation verifier.

Reports artifact integrity, the reviewer threshold and the setup status as separate
statements. It does not verify an MPC ceremony, read the chain, or authorize admission.
See docs/core-v2-provenance.md. The BN254 v1 manifest (manifest.py) is unrelated.
"""
import argparse
import functools
import importlib.util
import json
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from manifest import HEX64, canonical, file_hash, invoke, sha

MANIFEST_FORMAT = "zyronix-core-v2-manifest-v1"
TRANSCRIPT_FORMAT = "zyronix-core-v2-setup-transcript-v1"
ATTESTATION_FORMAT = "zyronix-core-v2-attestation-v1"
POLICY_FORMAT = "zyronix-core-v2-trust-policy-v1"

PREFIX = b"ZYRONIX/COREV2/PROVENANCE/V1/"
MANIFEST_DOMAIN = PREFIX + b"MANIFEST\0"
SHAPE_DOMAIN = PREFIX + b"SHAPE\0"
COMMITMENT_DOMAIN = PREFIX + b"COMMITMENTS\0"
KEY_DOMAIN = PREFIX + b"VK\0"
TRANSCRIPT_DOMAIN = PREFIX + b"TRANSCRIPT\0"
CONTRIBUTION_DOMAIN = PREFIX + b"CONTRIBUTION\0"
ATTESTATION_DOMAIN = PREFIX + b"ATTESTATION\0"
ATTESTATION_ID_DOMAIN = PREFIX + b"ATTESTATION-ID\0"
# Exactly VK_DOMAIN in experiments/bls12-381/src/horizon_contract.rs.
HORIZON_KEY_DOMAIN = b"ZYRONIX/HORIZON2/V1/VK\0"

MAX_JSON = 64 * 1024
MAX_ATTESTATIONS = 32
MAX_CONTRIBUTIONS = 64
MAX_INT = 2**53 - 1
ZERO = "0" * 64
ROLES = ("circuit", "setup", "release")
SETUP_STATUS = {
    "development": "unreviewed_development",
    # No tool in this repository verifies contributions, so a claim stays a claim.
    "external_ceremony_claim": "ceremony_claim_unverified",
}
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
HEX128 = re.compile(r"[a-f0-9]{128}")
TOOL_ROOT = Path(__file__).resolve().parents[2]
BLS = "experiments/bls12-381"


def _relation(command, fields, module, domains, snippets):
    return {"describe": command,
            "public_inputs": ["model_commitment", *fields],
            "domains": domains, "module": module, "snippets": snippets}


def _veil(name, domain):
    return _relation(
        ("metrics-describe", name),
        ["benchmark_commitment", "context", "minimum_bps", "evidence"], "metrics.rs",
        {"model": 2011, "benchmark": 2012, "evidence": domain},
        ["hash(&cfg,2011,", "hash(&cfg,2012,", f"Self::{name.title()}=>{domain}"])


# Identifiers exactly as the source spells them. bls-reference-exact-v1 is deliberately
# absent: its circuit is a test helper with no prover command to describe its shape.
RELATIONS = {
    "atlas16-bls12-381-threshold-v1": _relation(
        ("describe",), ["benchmark_commitment", "context", "minimum_correct", "evidence"], "atlas.rs",
        {"model": 2011, "benchmark": 2012, "evidence": 2013},
        ["MODEL_DOMAIN:u64=2011;", "BENCHMARK_DOMAIN:u64=2012;", "EVIDENCE_DOMAIN:u64=2013;"]),
    "veil16-bls12-381-precision-v1": _veil("precision", 3013),
    "veil16-bls12-381-recall-v1": _veil("recall", 3014),
    "veil16-bls12-381-f1-v1": _veil("f1", 3015),
    "horizon2-bls12-381-inference-v1": _relation(
        ("horizon-describe",), ["input_commitment", "context", "output", "evidence"], "horizon.rs",
        {"model": 4011, "input": 4012, "evidence": 4013},
        ["constMODEL:u64=4011;", "constINPUT:u64=4012;", "constEVIDENCE:u64=4013;"]),
}
POSEIDON_SNIPPETS = ["Fr::MODULUS_BIT_SIZEasu64,2,8,57,0)", "PoseidonConfig::new(8,57,5,mds,ark,2,1)"]


class ProvenanceError(ValueError):
    """The input is malformed, or an artifact does not match. Nothing was accepted."""


def require(condition, message):
    if not condition:
        raise ProvenanceError(message)


# --- strict parsing -----------------------------------------------------------------

def _unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def _no_number(_):
    raise ProvenanceError("floating point and non-finite numbers are not allowed")


def _integer(text):
    require(len(text) <= 17 and abs(int(text)) <= MAX_INT, "integer out of range")
    return int(text)


def parse(raw, *, exact_encoding=True):
    """Parse bounded JSON. With exact_encoding, only the canonical byte form is accepted."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_JSON, "JSON input is empty or too large")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique, parse_float=_no_number,
                           parse_constant=_no_number, parse_int=_integer)
        encoded = canonical(value) if exact_encoding else None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ProvenanceError("input is not bounded ASCII JSON") from error
    require(not exact_encoding or encoded == raw, "input is not canonically encoded")
    return value


def read(path, maximum=MAX_JSON):
    with Path(path).open("rb") as handle:
        raw = handle.read(maximum + 1)
    require(len(raw) <= maximum, "file exceeds allowed size")
    return raw


def fields(value, names, what):
    require(isinstance(value, dict) and set(value) == set(names), f"{what}: unexpected or missing fields")
    return value


def hex64(value, what):
    require(isinstance(value, str) and HEX64.fullmatch(value) is not None, f"{what}: expected 64 lowercase hex")
    return value


def integer(value, what, minimum=0):
    require(type(value) is int and minimum <= value <= MAX_INT, f"{what}: expected an integer >= {minimum}")
    return value


def name(value, what):
    require(isinstance(value, str) and NAME.fullmatch(value) is not None, f"{what}: invalid identifier")
    return value


def unique_list(value, what, item, maximum=256):
    require(isinstance(value, list) and len(value) <= maximum, f"{what}: expected a bounded list")
    for entry in value:
        item(entry, what)
    require(len(set(value)) == len(value), f"{what}: duplicate entry")
    return value


# --- recomputation from real artifacts ----------------------------------------------

@functools.lru_cache(maxsize=None)
def _pairing_module():
    """Load the committed independent verifiers from this repository, never from --root."""
    directory = TOOL_ROOT / BLS

    def load(alias, filename):
        spec = importlib.util.spec_from_file_location(alias, directory / filename)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    core = load("zyronix_bls_verify", "verify.py")
    saved = sys.modules.get("verify")
    sys.modules["verify"] = core  # horizon.py imports its sibling by this name
    try:
        horizon = load("zyronix_bls_horizon", "horizon.py")
    finally:
        if saved is None:
            del sys.modules["verify"]
        else:
            sys.modules["verify"] = saved
    return core, horizon


def key_fingerprint(key, relation):
    """SHA-256 over the raw point bytes in the order of the contract Key struct.

    For Horizon this is byte-for-byte the key_digest that horizon_contract.rs stores.
    registry.rs stores the points themselves and no key digest, so for Core V2 registry
    relations the digest is an off-chain identifier with its own domain.
    """
    core, _ = _pairing_module()
    fields(key, ("alpha", "beta", "gamma", "delta", "ic"), "verification key")
    require(isinstance(key["ic"], list) and len(key["ic"]) == 6, "verification key: expected six IC points")
    g1 = [key["alpha"], *key["ic"]]
    g2 = [key["beta"], key["gamma"], key["delta"]]
    try:
        for point in g1:
            core.g1(point)  # canonical, on curve, prime-order subgroup, not identity
        for point in g2:
            core.g2(point)
    except (ValueError, TypeError) as error:
        raise ProvenanceError("verification key: invalid curve point") from error
    domain = HORIZON_KEY_DOMAIN if relation.startswith("horizon2-") else KEY_DOMAIN
    ordered = [key["alpha"], key["beta"], key["gamma"], key["delta"], *key["ic"]]
    return sha(domain + b"".join(bytes.fromhex(point) for point in ordered))


def source_digests(root):
    """Every Rust file and manifest of the prover crate, plus the workspace pins."""
    root = Path(root)
    prover = root / BLS / "prover"
    # rglob skips linked directories silently, so refuse any link rather than omit its files.
    require(not any(p.is_symlink() for p in (prover, *prover.rglob("*"))), "linked path in prover sources")
    paths = [root / BLS / "Cargo.toml", root / "rust-toolchain.toml", prover / "Cargo.toml"]
    paths += sorted(p for p in prover.rglob("*.rs") if "target" not in p.relative_to(prover).parts)
    out = {}
    for path in paths:
        require(path.is_file() and not path.is_symlink(), f"missing or linked source file: {path.name}")
        out[path.relative_to(root).as_posix()] = file_hash(path)
    return out


def commitment_digest(relation, root):
    spec = RELATIONS[relation]
    source = Path(root) / BLS / "prover" / "src"

    def compact(filename):
        return "".join(read(source / filename, 1 << 20).decode("utf-8").split())

    for filename, snippets in (("lib.rs", POSEIDON_SNIPPETS), (spec["module"], spec["snippets"])):
        text = compact(filename)
        for snippet in snippets:
            require(snippet in text, f"commitment parameters differ from {filename}: {snippet}")
    return sha(COMMITMENT_DOMAIN + canonical({
        "hash": "poseidon", "field": "bls12-381-fr", "full_rounds": 8, "partial_rounds": 57,
        "alpha": 5, "rate": 2, "capacity": 1, "constants": "find_poseidon_ark_and_mds(255,2,8,57,0)",
        "domains": spec["domains"]}))


def constraint_shape(relation, prover):
    """Ask a caller-trusted prover binary. Counts only: this is not an R1CS matrix hash."""
    out = invoke(prover, *RELATIONS[relation]["describe"])
    fields(out, ("relation", "constraints", "instance_variables", "witness_variables"), "circuit descriptor")
    require(out["relation"] == relation, "prover described a different relation")
    shape = {k: integer(out[k], k, 1) for k in ("constraints", "instance_variables", "witness_variables")}
    require(shape["instance_variables"] == 6, "expected five public inputs")
    return shape


def shape_digest(relation, shape):
    return sha(SHAPE_DOMAIN + canonical({"relation": relation, **shape}))


def check_public_vector(raw, relation, key):
    core, horizon = _pairing_module()
    vector = parse(raw, exact_encoding=False)
    require(isinstance(vector, dict) and vector.get("relation") == relation, "public vector: wrong relation")
    require(vector.get("key") == key, "public vector: verification key differs from the key artifact")
    try:
        if relation.startswith("horizon2-"):
            valid = horizon.verify(vector)
        else:
            valid = core.verify(vector, relation)
    except (ValueError, TypeError, KeyError, IndexError) as error:
        raise ProvenanceError("public vector: malformed") from error
    require(valid is True, "public vector: proof does not verify under the key artifact")


def check_transcript(raw, manifest):
    """Structure and binding only. Contributions are not cryptographically verified."""
    value = fields(parse(raw), ("format", "relation", "setup_kind", "constraint_shape_sha256",
                                "verification_key_sha256", "proving_key_sha256", "contributions"),
                   "setup transcript")
    require(value["format"] == TRANSCRIPT_FORMAT, "setup transcript: unsupported format")
    for field in ("relation", "setup_kind", "constraint_shape_sha256",
                  "verification_key_sha256", "proving_key_sha256"):
        require(value[field] == manifest[field], f"setup transcript: {field} differs from the artifacts")
    entries = value["contributions"]
    require(isinstance(entries, list) and 0 < len(entries) <= MAX_CONTRIBUTIONS,
            "setup transcript: contribution count out of range")
    previous, participants = ZERO, set()
    for index, entry in enumerate(entries):
        fields(entry, ("index", "participant", "previous_sha256", "contribution_sha256"), "contribution")
        require(integer(entry["index"], "index") == index, "setup transcript: contributions out of order")
        require(entry["previous_sha256"] == previous, "setup transcript: broken contribution chain")
        hex64(entry["contribution_sha256"], "contribution_sha256")
        participants.add(name(entry["participant"], "participant"))
        previous = sha(CONTRIBUTION_DOMAIN + canonical(entry))
    require(len(participants) == len(entries), "setup transcript: repeated participant")
    if manifest["setup_kind"] == "development":
        require(len(entries) == 1, "setup transcript: a development setup has exactly one contribution")
    else:
        require(len(entries) >= 2, "setup transcript: a ceremony claim needs at least two participants")


def make_transcript(relation, prover, vk_raw, setup_kind, contributions, pk=None):
    """Canonical transcript from (participant, contribution file digest) pairs."""
    require(relation in RELATIONS, "relation is not allowlisted")
    require(setup_kind in SETUP_STATUS, "unsupported setup kind")
    record = {"format": TRANSCRIPT_FORMAT, "relation": relation, "setup_kind": setup_kind,
              "constraint_shape_sha256": shape_digest(relation, constraint_shape(relation, prover)),
              "verification_key_sha256": key_fingerprint(parse(vk_raw, exact_encoding=False), relation),
              "proving_key_sha256": None if pk is None else file_hash(pk, 256 * 1024 * 1024)}
    entries, previous = [], ZERO
    for index, (participant, digest) in enumerate(contributions):
        entries.append({"index": index, "participant": participant, "previous_sha256": previous,
                        "contribution_sha256": digest})
        previous = sha(CONTRIBUTION_DOMAIN + canonical(entries[-1]))
    raw = canonical({**record, "contributions": entries})
    check_transcript(raw, record)
    return raw


def build_fields(relation, root, prover, vk_raw, setup_kind):
    """Everything derivable from the source tree, prover binary and verification key."""
    require(relation in RELATIONS, "relation is not allowlisted")
    require(setup_kind in SETUP_STATUS, "unsupported setup kind")
    root = Path(root)
    key = parse(vk_raw, exact_encoding=False)
    sources = source_digests(root)
    shape = constraint_shape(relation, prover)
    pins = tomllib.loads(read(root / "rust-toolchain.toml").decode())
    crate = tomllib.loads(read(root / BLS / "prover" / "Cargo.toml").decode())
    return key, {
        "format": MANIFEST_FORMAT, "relation": relation, "curve": "bls12-381", "proof_system": "groth16",
        "setup_kind": setup_kind, "sources": sources, "constraint_shape": shape,
        "constraint_shape_sha256": shape_digest(relation, shape),
        "commitment_parameters_sha256": commitment_digest(relation, root),
        "public_inputs": RELATIONS[relation]["public_inputs"],
        "dependency_lock_sha256": file_hash(root / BLS / "Cargo.lock"),
        "toolchain": {"rust_channel": pins["toolchain"]["channel"],
                      "prover_version": crate["package"]["version"],
                      "prover_sha256": file_hash(prover)},
        "verification_key_sha256": key_fingerprint(key, relation),
    }


def create(relation, root, prover, vk_raw, transcript_raw, setup_kind,
           pk=None, vector_raw=None, supersedes=None):
    key, manifest = build_fields(relation, root, prover, vk_raw, setup_kind)
    manifest["proving_key_sha256"] = None if pk is None else file_hash(pk, 256 * 1024 * 1024)
    check_transcript(transcript_raw, manifest)
    manifest["setup_transcript_sha256"] = sha(TRANSCRIPT_DOMAIN + transcript_raw)
    if vector_raw is not None:
        check_public_vector(vector_raw, relation, key)
    manifest["public_vector_sha256"] = None if vector_raw is None else sha(vector_raw)
    manifest["supersedes"] = None if supersedes is None else hex64(supersedes, "supersedes")
    return canonical(manifest)


def manifest_digest(raw):
    return sha(MANIFEST_DOMAIN + raw)


def verify_artifacts(manifest_raw, relation, root, prover, vk_raw, transcript_raw,
                     pk=None, vector_raw=None):
    """relation is the caller's expectation; the manifest is never asked what to expect."""
    manifest = parse(manifest_raw)
    require(isinstance(manifest, dict), "manifest: expected an object")
    require(manifest.get("format") == MANIFEST_FORMAT, "manifest: unsupported format")
    require(manifest.get("relation") == relation, "manifest: relation differs from the trust policy")
    kind = manifest.get("setup_kind")
    require(isinstance(kind, str) and kind in SETUP_STATUS, "manifest: unsupported setup kind")
    key, expected = build_fields(relation, root, prover, vk_raw, kind)
    declared = ("proving_key_sha256", "setup_transcript_sha256", "public_vector_sha256", "supersedes")
    fields(manifest, (*expected, *declared), "manifest")
    for field, value in expected.items():
        require(canonical(manifest[field]) == canonical(value), f"manifest mismatch: {field}")
    for field in ("proving_key_sha256", "public_vector_sha256", "supersedes"):
        if manifest[field] is not None:
            hex64(manifest[field], field)

    proving_key = "not_declared" if manifest["proving_key_sha256"] is None else "not_checked"
    if pk is not None:
        require(file_hash(pk, 256 * 1024 * 1024) == manifest["proving_key_sha256"],
                "manifest mismatch: proving_key_sha256")
        proving_key = "bytes_matched_correspondence_not_checked"

    require(manifest["setup_transcript_sha256"] == sha(TRANSCRIPT_DOMAIN + transcript_raw),
            "manifest mismatch: setup_transcript_sha256")
    check_transcript(transcript_raw, manifest)

    declared_vector = manifest["public_vector_sha256"]
    require((declared_vector is None) == (vector_raw is None),
            "a public vector must be supplied exactly when the manifest declares one")
    if vector_raw is not None:
        require(sha(vector_raw) == declared_vector, "manifest mismatch: public_vector_sha256")
        check_public_vector(vector_raw, relation, key)
    return manifest, {
        "status": "matched", "relation": relation,
        "verification_key_sha256": manifest["verification_key_sha256"],
        "public_vector": "not_supplied" if vector_raw is None else "proof_verified_under_key",
        "proving_key": proving_key,
    }


# --- reviewer attestations ----------------------------------------------------------

def load_policy(raw):
    policy = fields(parse(raw, exact_encoding=False), (
        "format", "relation", "threshold", "reviewers", "required_roles", "max_attestation_seconds",
        "require_public_vector", "revoked_reviewers", "revoked_keys", "revoked_attestations",
        "revoked_manifests"), "trust policy")
    require(policy["format"] == POLICY_FORMAT, "trust policy: unsupported format")
    require(isinstance(policy["relation"], str) and policy["relation"] in RELATIONS,
            "trust policy: relation is not allowlisted")
    require(type(policy["require_public_vector"]) is bool, "require_public_vector: expected a boolean")
    integer(policy["max_attestation_seconds"], "max_attestation_seconds", 1)

    def role(value, what):
        require(isinstance(value, str) and value in ROLES, f"{what}: unknown role")

    unique_list(policy["required_roles"], "required_roles", role)
    unique_list(policy["revoked_reviewers"], "revoked_reviewers", name)
    for field in ("revoked_keys", "revoked_attestations", "revoked_manifests"):
        unique_list(policy[field], field, hex64)
    reviewers = policy["reviewers"]
    require(isinstance(reviewers, list) and 0 < len(reviewers) <= MAX_ATTESTATIONS,
            "trust policy: reviewer count out of range")
    ids, keys = set(), set()
    for reviewer in reviewers:
        fields(reviewer, ("id", "roles", "keys"), "reviewer")
        require(name(reviewer["id"], "reviewer id") not in ids, "trust policy: duplicate reviewer")
        ids.add(reviewer["id"])
        require(unique_list(reviewer["roles"], "roles", role), "trust policy: reviewer without a role")
        require(unique_list(reviewer["keys"], "keys", hex64), "trust policy: reviewer without a key")
        require(keys.isdisjoint(reviewer["keys"]), "trust policy: one key listed for two reviewers")
        keys.update(reviewer["keys"])
    require(1 <= integer(policy["threshold"], "threshold", 1) <= len(reviewers),
            "trust policy: threshold is impossible to satisfy")
    return policy


def signing_message(attestation):
    """Bytes a reviewer signs: domain || canonical JSON of every field except signature."""
    body = {k: v for k, v in attestation.items() if k != "signature"}
    fields(body, ("format", "manifest_sha256", "reviewer_key", "role", "decision",
                  "issued_at", "expires_at"), "attestation")
    require(body["format"] == ATTESTATION_FORMAT, "attestation: unsupported format")
    hex64(body["manifest_sha256"], "manifest_sha256")
    hex64(body["reviewer_key"], "reviewer_key")
    require(isinstance(body["role"], str) and body["role"] in ROLES, "attestation: unknown role")
    require(body["decision"] in ("approve", "reject"), "attestation: unknown decision")
    integer(body["issued_at"], "issued_at")
    integer(body["expires_at"], "expires_at")
    return ATTESTATION_DOMAIN + canonical(body)


def attestation_id(attestation):
    """Derived from the signed statement, not the signature, so revocation survives re-signing."""
    return sha(ATTESTATION_ID_DOMAIN + signing_message(attestation))


def evaluate_attestations(attestations, policy, digest, now):
    """Any defective attestation in the presented set fails the whole set."""
    require(len(attestations) <= MAX_ATTESTATIONS, "too many attestations")
    owners = {key: r for r in policy["reviewers"] for key in r["keys"]}
    failures, approvers, roles, seen, ids = [], set(), set(), set(), []
    if digest in policy["revoked_manifests"]:
        failures.append("manifest is revoked")
    for index, raw in enumerate(attestations):
        item = parse(raw)
        require(isinstance(item, dict) and isinstance(item.get("signature"), str)
                and HEX128.fullmatch(item["signature"]) is not None, "attestation: invalid signature field")
        message = signing_message(item)
        identifier = attestation_id(item)
        ids.append(identifier)

        def fail(reason):
            failures.append(f"attestation {index}: {reason}")

        reviewer = owners.get(item["reviewer_key"])
        if reviewer is None:
            fail("unknown reviewer key")
            continue
        try:
            Keypair.from_raw_ed25519_public_key(bytes.fromhex(item["reviewer_key"])).verify(
                message, bytes.fromhex(item["signature"]))
        except (BadSignatureError, ValueError):
            fail("invalid signature")
            continue
        if reviewer["id"] in seen:
            fail("duplicate reviewer")
            continue
        seen.add(reviewer["id"])
        problems = []
        if item["manifest_sha256"] != digest:
            problems.append("signed for a different manifest")
        if item["role"] not in reviewer["roles"]:
            problems.append("role not granted to this reviewer")
        if reviewer["id"] in policy["revoked_reviewers"]:
            problems.append("reviewer is revoked")
        if item["reviewer_key"] in policy["revoked_keys"]:
            problems.append("reviewer key is revoked")
        if identifier in policy["revoked_attestations"]:
            problems.append("attestation is revoked")
        if not item["issued_at"] <= now:
            problems.append("not yet valid")
        if not now < item["expires_at"]:
            problems.append("expired")
        if not 0 < item["expires_at"] - item["issued_at"] <= policy["max_attestation_seconds"]:
            problems.append("validity window exceeds policy or is empty")
        if item["decision"] != "approve":
            problems.append("reviewer rejected the manifest")
        if problems:
            for problem in problems:
                fail(problem)
            continue
        approvers.add(reviewer["id"])
        roles.add(item["role"])
    missing = sorted(set(policy["required_roles"]) - roles)
    if len(approvers) < policy["threshold"]:
        failures.append(f"threshold not reached: {len(approvers)} of {policy['threshold']}")
    if missing:
        failures.append("required roles missing: " + ",".join(missing))
    return {"status": "not_met" if failures else "threshold_met", "threshold": policy["threshold"],
            "approving_reviewers": sorted(approvers), "attestation_ids": ids, "failures": failures}


def verify(manifest_raw, policy_raw, attestations, root, prover, vk_raw, transcript_raw,
           pk=None, vector_raw=None, now=None):
    policy = load_policy(policy_raw)
    require(vector_raw is not None or not policy["require_public_vector"],
            "trust policy requires a public vector")
    manifest, integrity = verify_artifacts(manifest_raw, policy["relation"], root, prover, vk_raw,
                                           transcript_raw, pk, vector_raw)
    digest = manifest_digest(manifest_raw)
    return {
        "manifest_sha256": digest,
        "artifact_integrity": integrity,
        "attestations": evaluate_attestations(attestations, policy, digest,
                                              int(time.time()) if now is None else now),
        "setup": {"status": SETUP_STATUS[manifest["setup_kind"]], "contributions_verified": False},
        "on_chain_admission": "not_checked",
        "production_gate": "blocked",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create", help="print a canonical manifest for local artifacts")
    make.add_argument("--relation", choices=sorted(RELATIONS), required=True)
    make.add_argument("--setup-kind", choices=sorted(SETUP_STATUS), required=True)
    make.add_argument("--supersedes")
    record = commands.add_parser("transcript", help="print a canonical setup transcript")
    record.add_argument("--relation", choices=sorted(RELATIONS), required=True)
    record.add_argument("--setup-kind", choices=sorted(SETUP_STATUS), required=True)
    record.add_argument("--prover", required=True)
    record.add_argument("--vk", required=True)
    record.add_argument("--pk")
    record.add_argument("--contribution", nargs=2, action="append", required=True,
                        metavar=("PARTICIPANT", "FILE"), help="repeat in contribution order")
    check = commands.add_parser("verify", help="check artifacts and attestations against a trust policy")
    check.add_argument("--manifest", required=True)
    check.add_argument("--policy", required=True)
    check.add_argument("--attestation", action="append", default=[])
    for command in (make, check):
        command.add_argument("--root", type=Path, default=TOOL_ROOT)
        command.add_argument("--prover", required=True, help="locally built, caller-trusted prover")
        command.add_argument("--vk", required=True)
        command.add_argument("--transcript", required=True)
        command.add_argument("--pk")
        command.add_argument("--vector")
    message = commands.add_parser("message", help="print the hex bytes a reviewer signs")
    message.add_argument("attestation", help="canonical attestation JSON without signature")
    args = parser.parse_args(argv)
    try:
        if args.command == "message":
            print(signing_message(parse(read(args.attestation))).hex())
            return 0
        if args.command == "transcript":
            entries = [(who, file_hash(path, 256 * 1024 * 1024)) for who, path in args.contribution]
            sys.stdout.write(make_transcript(args.relation, args.prover, read(args.vk), args.setup_kind,
                                             entries, args.pk).decode("ascii"))
            return 0
        vector = None if args.vector is None else read(args.vector)
        if args.command == "create":
            sys.stdout.write(create(args.relation, args.root, args.prover, read(args.vk), read(args.transcript),
                                    args.setup_kind, args.pk, vector, args.supersedes).decode("ascii"))
            return 0
        require(len(args.attestation) <= MAX_ATTESTATIONS, "too many attestations")
        result = verify(read(args.manifest), read(args.policy), [read(p) for p in args.attestation],
                        args.root, args.prover, read(args.vk), read(args.transcript), args.pk, vector)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["attestations"]["status"] == "threshold_met" else 1
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError, RecursionError) as error:
        print(f"provenance: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

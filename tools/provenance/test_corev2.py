"""Tests for corev2.py. Reviewer keys are synthetic, generated per run and never written."""
import contextlib
import copy
import functools
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stellar_sdk import Keypair

import corev2 as c
from manifest import canonical, sha

REPO = c.TOOL_ROOT
ATLAS = "atlas16-bls12-381-threshold-v1"
HORIZON = "horizon2-bls12-381-inference-v1"
NOW = 1_800_000_000
# Counts printed by the prover's describe commands; test_real_prover checks them for real.
SHAPES = {
    ("describe",): {"relation": ATLAS, "constraints": 2130, "instance_variables": 6, "witness_variables": 2110},
    ("horizon-describe",): {"relation": HORIZON, "constraints": 1760, "instance_variables": 6,
                            "witness_variables": 1757},
}
VECTOR = (REPO / "tools/verify/fixtures/bls-atlas16/vector.json").read_bytes()
# A second genuine key and proof for the same relation: the substitute in swap tests.
OTHER_VECTOR = (REPO / "tools/verify/fixtures/bls-challenge-testnet/vector.json").read_bytes()
HORIZON_VECTOR = (REPO / c.BLS / "fixtures/horizon-v1/vector0.json").read_bytes()


def _memoize_curve_arithmetic():
    """py_ecc takes seconds per call. Cache successful results of identical real computations."""
    fingerprint, vector = c.key_fingerprint, c.check_public_vector

    @functools.lru_cache(maxsize=None)
    def cached_fingerprint(encoded, relation):
        return fingerprint(json.loads(encoded), relation)

    @functools.lru_cache(maxsize=None)
    def cached_vector(raw, relation, encoded):
        vector(raw, relation, json.loads(encoded))  # failures raise and are never cached

    return (patch("corev2.key_fingerprint", lambda key, relation: cached_fingerprint(canonical(key), relation)),
            patch("corev2.check_public_vector",
                  lambda raw, relation, key: cached_vector(raw, relation, canonical(key))))


PATCHES = _memoize_curve_arithmetic()


def setUpModule():
    for patcher in PATCHES:
        patcher.start()


def tearDownModule():
    for patcher in PATCHES:
        patcher.stop()


def fake_invoke(prover, *args):
    return dict(SHAPES[args])


def copy_sources(root):
    for relative in [*c.source_digests(REPO), f"{c.BLS}/Cargo.lock"]:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / relative, target)


def key_of(vector):
    return canonical(json.loads(vector)["key"])


def transcript(relation, shape, vk, kind="development", participants=("synthetic-dev",), pk=None):
    entries, previous = [], c.ZERO
    for index, participant in enumerate(participants):
        entry = {"index": index, "participant": participant, "previous_sha256": previous,
                 "contribution_sha256": sha(participant.encode())}
        entries.append(entry)
        previous = sha(c.CONTRIBUTION_DOMAIN + canonical(entry))
    return canonical({"format": c.TRANSCRIPT_FORMAT, "relation": relation, "setup_kind": kind,
                      "constraint_shape_sha256": c.shape_digest(relation, shape),
                      "verification_key_sha256": c.key_fingerprint(json.loads(vk), relation),
                      "proving_key_sha256": pk, "contributions": entries})


def shape_of(relation):
    out = next(dict(v) for v in SHAPES.values() if v["relation"] == relation)
    del out["relation"]
    return out


class Base(unittest.TestCase):
    relation, vector = ATLAS, VECTOR

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        copy_sources(cls.root)
        cls.prover = cls.root / "prover-binary"
        cls.prover.write_bytes(b"synthetic prover")
        cls.vk = key_of(cls.vector)
        cls.transcript = transcript(cls.relation, shape_of(cls.relation), cls.vk)
        with patch("corev2.invoke", fake_invoke):
            cls.manifest = c.create(cls.relation, cls.root, cls.prover, cls.vk, cls.transcript,
                                    "development", vector_raw=cls.vector)
        cls.alice, cls.bob = Keypair.random(), Keypair.random()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        patcher = patch("corev2.invoke", fake_invoke)
        patcher.start()
        self.addCleanup(patcher.stop)

    def policy(self, **changes):
        value = {
            "format": c.POLICY_FORMAT, "relation": self.relation, "threshold": 2,
            "reviewers": [
                {"id": "synthetic-alice", "roles": ["circuit"], "keys": [self.alice.raw_public_key().hex()]},
                {"id": "synthetic-bob", "roles": ["setup"], "keys": [self.bob.raw_public_key().hex()]}],
            "required_roles": ["circuit", "setup"], "max_attestation_seconds": 1000,
            "require_public_vector": True, "revoked_reviewers": [], "revoked_keys": [],
            "revoked_attestations": [], "revoked_manifests": []}
        value.update(changes)
        return json.dumps(value).encode()

    def attest(self, key, role, **changes):
        body = {"format": c.ATTESTATION_FORMAT, "manifest_sha256": c.manifest_digest(self.manifest),
                "reviewer_key": key.raw_public_key().hex(), "role": role, "decision": "approve",
                "issued_at": NOW - 10, "expires_at": NOW + 500}
        body.update(changes)
        body["signature"] = key.sign(c.signing_message(body)).hex()
        return canonical(body)

    def both(self):
        return [self.attest(self.alice, "circuit"), self.attest(self.bob, "setup")]

    def run_verify(self, attestations=None, manifest=None, policy=None, vk=None, transcript_raw=None,
                   vector="default", root=None, prover=None, pk=None, now=NOW):
        return c.verify(
            self.manifest if manifest is None else manifest, self.policy() if policy is None else policy,
            self.both() if attestations is None else attestations, root or self.root,
            prover or self.prover, self.vk if vk is None else vk,
            self.transcript if transcript_raw is None else transcript_raw, pk,
            self.vector if vector == "default" else vector, now)

    def edited(self, **changes):
        value = json.loads(self.manifest)
        value.update(changes)
        return canonical(value)

    def rejects(self, message, **arguments):
        with self.assertRaisesRegex(c.ProvenanceError, message):
            self.run_verify(**arguments)

    def not_met(self, reason, **arguments):
        result = self.run_verify(**arguments)["attestations"]
        self.assertEqual(result["status"], "not_met", result)
        self.assertTrue(any(reason in f for f in result["failures"]), result["failures"])


class Artifacts(Base):
    def test_statements_stay_separate_and_deny_production(self):
        result = self.run_verify()
        self.assertEqual(set(result), {"manifest_sha256", "artifact_integrity", "attestations", "setup",
                                       "on_chain_admission", "production_gate"})
        self.assertEqual(result["artifact_integrity"]["status"], "matched")
        self.assertEqual(result["artifact_integrity"]["public_vector"], "proof_verified_under_key")
        self.assertEqual(result["attestations"]["status"], "threshold_met")
        self.assertEqual(result["setup"], {"status": "unreviewed_development", "contributions_verified": False})
        self.assertEqual(result["on_chain_admission"], "not_checked")
        self.assertEqual(result["production_gate"], "blocked")
        self.assertNotIn("verified", result)

    def test_manifest_is_deterministic_and_domain_separated(self):
        self.assertEqual(canonical(json.loads(self.manifest)), self.manifest)
        self.assertEqual(c.manifest_digest(self.manifest), sha(b"ZYRONIX/COREV2/PROVENANCE/V1/MANIFEST\0"
                                                              + self.manifest))
        self.assertNotEqual(c.manifest_digest(self.manifest), sha(self.manifest))

    def test_swapped_key(self):
        other = key_of(OTHER_VECTOR)
        self.assertNotEqual(other, self.vk)
        self.rejects("verification_key_sha256", vk=other)
        # Rewriting the manifest for the other key still fails: the transcript names the old one.
        fingerprint = c.key_fingerprint(json.loads(other), ATLAS)
        rewritten = self.edited(verification_key_sha256=fingerprint)
        self.rejects("transcript: verification_key_sha256", manifest=rewritten, vk=other)
        # A fully self-consistent substitution is only caught by the reviewers' signatures.
        swapped = transcript(ATLAS, shape_of(ATLAS), other)
        forged = c.create(ATLAS, self.root, self.prover, other, swapped, "development",
                          vector_raw=OTHER_VECTOR)
        self.not_met("different manifest", manifest=forged, vk=other, transcript_raw=swapped,
                     vector=OTHER_VECTOR)

    def test_public_vector_from_another_key(self):
        self.rejects("public_vector_sha256", vector=OTHER_VECTOR)
        self.rejects("differs from the key artifact", vector=OTHER_VECTOR,
                     manifest=self.edited(public_vector_sha256=sha(OTHER_VECTOR)))

    def test_public_vector_with_altered_statement(self):
        vector = json.loads(self.vector)
        vector["evaluation"]["minimum_correct"] += 1
        altered = canonical(vector)
        self.rejects("does not verify", vector=altered,
                     manifest=self.edited(public_vector_sha256=sha(altered)))

    def test_public_vector_cannot_be_dropped(self):
        self.rejects("requires a public vector", vector=None)
        relaxed = self.policy(require_public_vector=False)
        self.rejects("exactly when the manifest declares", vector=None, policy=relaxed)

    def test_swapped_relation(self):
        self.rejects("relation differs from the trust policy", policy=self.policy(relation=HORIZON))
        self.rejects("relation differs", manifest=self.edited(relation=HORIZON))
        self.rejects("relation is not allowlisted", policy=self.policy(relation="bls-reference-exact-v1"))

    def test_prover_describing_another_relation(self):
        with patch("corev2.invoke", lambda *a: dict(SHAPES[("horizon-describe",)])):
            self.rejects("different relation")

    def test_changed_constraint_count(self):
        shape = dict(SHAPES[("describe",)], constraints=2131)
        with patch("corev2.invoke", lambda *a: shape):
            self.rejects("manifest mismatch: constraint_shape")

    def test_swapped_setup(self):
        other = transcript(ATLAS, shape_of(ATLAS), self.vk, participants=("synthetic-other",))
        self.rejects("setup_transcript_sha256", transcript_raw=other)
        for_other_key = transcript(ATLAS, shape_of(ATLAS), key_of(OTHER_VECTOR))
        self.rejects("transcript: verification_key_sha256", transcript_raw=for_other_key,
                     manifest=self.edited(setup_transcript_sha256=sha(c.TRANSCRIPT_DOMAIN + for_other_key)))

    def test_development_setup_cannot_become_a_reviewed_ceremony(self):
        for kind in ("reviewed_ceremony", "mpc_ceremony", "ceremony_verified"):
            self.rejects("unsupported setup kind", manifest=self.edited(setup_kind=kind))
        self.rejects("transcript: setup_kind", manifest=self.edited(setup_kind="external_ceremony_claim"))
        with self.assertRaisesRegex(c.ProvenanceError, "at least two"):
            c.create(ATLAS, self.root, self.prover, self.vk,
                     transcript(ATLAS, shape_of(ATLAS), self.vk, "external_ceremony_claim"),
                     "external_ceremony_claim")

    def test_even_a_fully_attested_ceremony_claim_stays_unverified(self):
        claim = transcript(ATLAS, shape_of(ATLAS), self.vk, "external_ceremony_claim",
                           ("synthetic-one", "synthetic-two"))
        manifest = c.create(ATLAS, self.root, self.prover, self.vk, claim, "external_ceremony_claim",
                            vector_raw=self.vector)
        digest = c.manifest_digest(manifest)
        result = self.run_verify(
            manifest=manifest, transcript_raw=claim,
            attestations=[self.attest(self.alice, "circuit", manifest_sha256=digest),
                          self.attest(self.bob, "setup", manifest_sha256=digest)])
        self.assertEqual(result["attestations"]["status"], "threshold_met")
        self.assertEqual(result["setup"], {"status": "ceremony_claim_unverified", "contributions_verified": False})
        self.assertEqual(result["production_gate"], "blocked")

    def test_broken_transcript_chain_and_repeated_participant(self):
        value = json.loads(transcript(ATLAS, shape_of(ATLAS), self.vk, "external_ceremony_claim", ("a", "b")))
        broken = copy.deepcopy(value)
        broken["contributions"][1]["previous_sha256"] = c.ZERO
        repeated = json.loads(transcript(ATLAS, shape_of(ATLAS), self.vk, "external_ceremony_claim", ("a", "a")))
        for bad, message in ((broken, "broken contribution chain"), (repeated, "repeated participant")):
            with self.subTest(message), self.assertRaisesRegex(c.ProvenanceError, message):
                c.create(ATLAS, self.root, self.prover, self.vk, canonical(bad), "external_ceremony_claim")

    def test_manifest_field_tampering(self):
        value = json.loads(self.manifest)
        for field in ("constraint_shape_sha256", "commitment_parameters_sha256", "dependency_lock_sha256",
                      "verification_key_sha256"):
            with self.subTest(field):
                self.rejects("manifest mismatch: " + field, manifest=self.edited(**{field: "0" * 64}))
        for field, changed in (("curve", "bn254"), ("proof_system", "plonk"), ("public_inputs", []),
                               ("toolchain", dict(value["toolchain"], prover_version="9.9.9")),
                               ("sources", {})):
            with self.subTest(field):
                self.rejects("manifest mismatch: " + field, manifest=self.edited(**{field: changed}))

    def test_strict_encoding(self):
        value = json.loads(self.manifest)
        missing = {k: v for k, v in value.items() if k != "supersedes"}
        cases = {
            "duplicate JSON key": b'{"format":"x",' + self.manifest[1:],
            "not canonically encoded": self.manifest + b"\n",
            "floating point": self.manifest.replace(b'"constraints":2130', b'"constraints":2130.0'),
            "non-finite": self.manifest.replace(b'"constraints":2130', b'"constraints":NaN'),
            "integer out of range": self.manifest.replace(b'"constraints":2130', b'"constraints":' + b"9" * 40),
            "too large": b" " * (c.MAX_JSON + 1),
            "bounded ASCII JSON": b"[" * 30000 + b"]" * 30000 + b"\xff",
            "unexpected or missing": canonical(missing),
            "unsupported format": self.edited(format="zyronix-setup-manifest-v1"),
        }
        for message, raw in cases.items():
            with self.subTest(message):
                self.rejects(message, manifest=raw)
        self.rejects("unexpected or missing", manifest=self.edited(approved=True))
        self.rejects("manifest mismatch: constraint_shape",
                     manifest=self.edited(constraint_shape=dict(value["constraint_shape"], constraints=True)))

    def test_deep_nesting_fails_closed(self):
        # Whether the JSON library overflows or not depends on the Python version.
        deep = b"[" * 30000 + b"]" * 30000
        for argument in ("manifest", "policy", "vk"):
            with self.subTest(argument):
                self.rejects("", **{argument: deep})
        with self.assertRaises(c.ProvenanceError):
            self.run_verify(attestations=[deep])

    def test_source_lockfile_and_prover_tampering(self):
        for relative, message in ((f"{c.BLS}/prover/src/atlas.rs", "manifest mismatch: sources"),
                                  (f"{c.BLS}/Cargo.lock", "dependency_lock_sha256")):
            with self.subTest(relative), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                copy_sources(root)
                with (root / relative).open("a") as handle:
                    handle.write("\n// changed\n")
                self.rejects(message, root=root)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copy_sources(root)
            (root / c.BLS / "prover/src/extra.rs").write_text("// new module\n")
            self.rejects("manifest mismatch: sources", root=root)
        other = self.root / "other-prover"
        other.write_bytes(b"another binary")
        self.rejects("manifest mismatch: toolchain", prover=other)

    def test_linked_source_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            copy_sources(root)
            (Path(outside) / "hidden.rs").write_text("// not hashed\n")
            (root / c.BLS / "prover/src/hidden").symlink_to(outside)
            self.rejects("linked path", root=root)

    def test_commitment_parameters_must_match_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copy_sources(root)
            module = root / c.BLS / "prover/src/atlas.rs"
            module.write_text(module.read_text().replace("MODEL_DOMAIN: u64 = 2011", "MODEL_DOMAIN: u64 = 9"))
            self.rejects("commitment parameters differ", root=root)

    def test_hardcoded_parameters_match_the_committed_source(self):
        for relation in c.RELATIONS:
            with self.subTest(relation):
                c.commitment_digest(relation, REPO)

    def test_proving_key_bytes(self):
        key = self.root / "pk.secret"
        key.write_bytes(b"synthetic proving key")
        digest = sha(key.read_bytes())
        bound = transcript(ATLAS, shape_of(ATLAS), self.vk, pk=digest)
        manifest = c.create(ATLAS, self.root, self.prover, self.vk, bound, "development", pk=key)
        relaxed = self.policy(require_public_vector=False)
        common = {"manifest": manifest, "transcript_raw": bound, "vector": None, "policy": relaxed}
        self.assertEqual(self.run_verify(pk=key, **common)["artifact_integrity"]["proving_key"],
                         "bytes_matched_correspondence_not_checked")
        self.assertEqual(self.run_verify(**common)["artifact_integrity"]["proving_key"], "not_checked")
        key.write_bytes(b"different")
        self.rejects("proving_key_sha256", pk=key, **common)

    def test_key_points_are_validated(self):
        key = json.loads(self.vk)
        for bad in (dict(key, alpha="00" * 96), dict(key, alpha=key["alpha"].upper()),
                    dict(key, ic=key["ic"][:5]), dict(key, extra="")):
            with self.assertRaises(c.ProvenanceError):
                c.key_fingerprint(bad, ATLAS)


class Transcript(Base):
    def test_helper_matches_the_documented_construction(self):
        made = c.make_transcript(ATLAS, self.prover, self.vk, "development",
                                 [("synthetic-dev", sha(b"synthetic-dev"))])
        self.assertEqual(made, self.transcript)
        with self.assertRaisesRegex(c.ProvenanceError, "exactly one"):
            c.make_transcript(ATLAS, self.prover, self.vk, "development",
                              [("a", "1" * 64), ("b", "2" * 64)])


class Attestations(Base):
    def test_threshold_and_roles(self):
        self.not_met("threshold not reached", attestations=[])
        self.not_met("threshold not reached", attestations=self.both()[:1])
        self.not_met("required roles missing: setup", attestations=self.both()[:1],
                     policy=self.policy(threshold=1))
        self.not_met("role not granted",
                     attestations=[self.attest(self.alice, "setup"), self.attest(self.bob, "setup")])

    def test_unknown_reviewer(self):
        self.not_met("unknown reviewer", attestations=[*self.both(), self.attest(Keypair.random(), "circuit")])

    def test_one_reviewer_counts_once(self):
        first = self.attest(self.alice, "circuit")
        self.not_met("duplicate reviewer", attestations=[first, first])
        # A second key of the same reviewer is still the same reviewer.
        spare = Keypair.random()
        reviewers = json.loads(self.policy())["reviewers"]
        reviewers[0]["keys"].append(spare.raw_public_key().hex())
        self.not_met("duplicate reviewer", policy=self.policy(reviewers=reviewers, required_roles=[]),
                     attestations=[first, self.attest(spare, "circuit")])

    def test_time_window(self):
        self.not_met("expired", now=NOW + 500)
        self.not_met("not yet valid", now=NOW - 11)
        for changes in ({"expires_at": NOW + 5000}, {"issued_at": NOW + 1, "expires_at": NOW + 1}):
            self.not_met("validity window", attestations=[self.attest(self.alice, "circuit", **changes),
                                                          self.attest(self.bob, "setup")])

    def test_revocation(self):
        identifier = c.attestation_id(json.loads(self.both()[0]))
        for reason, changes in (
                ("reviewer is revoked", {"revoked_reviewers": ["synthetic-alice"]}),
                ("key is revoked", {"revoked_keys": [self.alice.raw_public_key().hex()]}),
                ("attestation is revoked", {"revoked_attestations": [identifier]}),
                ("manifest is revoked", {"revoked_manifests": [c.manifest_digest(self.manifest)]})):
            with self.subTest(reason):
                self.not_met(reason, policy=self.policy(**changes))

    def test_wrong_manifest_and_rejection(self):
        self.not_met("different manifest", attestations=[
            self.attest(self.alice, "circuit", manifest_sha256="ab" * 32), self.attest(self.bob, "setup")])
        carol = Keypair.random()
        reviewers = json.loads(self.policy())["reviewers"]
        reviewers.append({"id": "synthetic-carol", "roles": ["release"],
                          "keys": [carol.raw_public_key().hex()]})
        self.not_met("rejected", policy=self.policy(reviewers=reviewers),
                     attestations=[*self.both(), self.attest(carol, "release", decision="reject")])

    def test_altered_statement_or_signature(self):
        good, other = self.both()
        for field, value in (("expires_at", NOW + 600), ("role", "release"), ("decision", "reject"),
                             ("signature", "00" * 64)):
            with self.subTest(field):
                item = dict(json.loads(good), **{field: value})
                self.not_met("invalid signature", attestations=[canonical(item), other])

    def test_signature_is_bound_to_the_domain(self):
        item = json.loads(self.both()[0])
        body = {k: v for k, v in item.items() if k != "signature"}
        item["signature"] = self.alice.sign(canonical(body)).hex()
        self.not_met("invalid signature", attestations=[canonical(item), self.both()[1]])

    def test_malformed_attestations(self):
        item = json.loads(self.both()[0])
        for raw in (canonical(dict(item, note="x")), canonical(dict(item, issued_at=True)),
                    canonical(dict(item, signature=item["signature"].upper())), json.dumps(item).encode(),
                    canonical([item])):
            with self.assertRaises(c.ProvenanceError):
                self.run_verify(attestations=[raw, self.both()[1]])

    def test_small_order_reviewer_key_cannot_forge(self):
        # Identity point as public key with R = identity, S = 0 satisfies the naive equation.
        identity = "01" + "00" * 31
        reviewers = json.loads(self.policy())["reviewers"]
        reviewers[0]["keys"] = [identity]
        item = json.loads(self.attest(self.alice, "circuit"))
        item.update(reviewer_key=identity, signature=identity + "00" * 32)
        self.not_met("invalid signature", policy=self.policy(reviewers=reviewers),
                     attestations=[canonical(item), self.both()[1]])

    def test_zero_impossible_or_ambiguous_policy(self):
        reviewers = json.loads(self.policy())["reviewers"]
        shared = copy.deepcopy(reviewers)
        shared[1]["keys"] = shared[0]["keys"]
        twice = copy.deepcopy(reviewers)
        twice[1]["id"] = twice[0]["id"]
        for message, changes in (
                ("threshold", {"threshold": 0}), ("threshold is impossible", {"threshold": 3}),
                ("threshold", {"threshold": True}), ("one key listed", {"reviewers": shared}),
                ("duplicate reviewer", {"reviewers": twice}), ("reviewer count", {"reviewers": []}),
                ("unexpected or missing", {"allow_all": True})):
            with self.subTest(message=message, changes=changes):
                self.rejects(message, policy=self.policy(**changes))
        self.rejects("duplicate JSON key", policy=b'{"threshold":1,' + self.policy()[1:])


class Horizon(Base):
    relation, vector = HORIZON, HORIZON_VECTOR

    def test_fingerprint_is_the_on_chain_key_digest(self):
        _, horizon = c._pairing_module()
        result = self.run_verify()
        self.assertEqual(result["artifact_integrity"]["verification_key_sha256"],
                         horizon.digest_key(json.loads(self.vk)))
        request = json.loads((REPO / c.BLS / "fixtures/horizon-v1/request0.json").read_bytes())
        self.assertEqual(c.key_fingerprint(json.loads(self.vk), HORIZON), request["key_digest"])
        source = (REPO / c.BLS / "src/horizon_contract.rs").read_text()
        self.assertIn('b"ZYRONIX/HORIZON2/V1/VK\\0"', source)


class CommandLine(Base):
    def arguments(self, directory, attestations):
        paths = {}
        for label, data in (("manifest", self.manifest), ("policy", self.policy()), ("vk", self.vk),
                            ("transcript", self.transcript), ("vector", self.vector)):
            paths[label] = Path(directory) / label
            paths[label].write_bytes(data)
        out = ["verify", "--root", str(self.root), "--prover", str(self.prover)]
        for label, path in paths.items():
            out += ["--" + label, str(path)]
        for index, data in enumerate(attestations):
            path = Path(directory) / f"attestation-{index}"
            path.write_bytes(data)
            out += ["--attestation", str(path)]
        return out

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory, patch("corev2.time.time", lambda: NOW):
            sink = io.StringIO()
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                self.assertEqual(c.main(self.arguments(directory, self.both())), 0)
                self.assertEqual(c.main(self.arguments(directory, self.both()[:1])), 1)
                arguments = self.arguments(directory, self.both())
                (Path(directory) / "manifest").write_bytes(b"{}")
                self.assertEqual(c.main(arguments), 2)


@unittest.skipUnless(os.environ.get("ZYRONIX_BLS_PROVER"), "set ZYRONIX_BLS_PROVER to a built prover")
class RealProver(unittest.TestCase):
    """Fresh development setup and proof with synthetic witnesses, then the whole pipeline."""

    def test_real_prover(self):
        prover = str(Path(os.environ["ZYRONIX_BLS_PROVER"]).resolve())
        rows = [{"features": [0, 0], "label": False} for _ in range(16)]
        rows[0]["label"] = True
        salts = {"model_salt": f"{17:064x}", "benchmark_salt": f"{19:064x}"}

        def run(*args):
            return subprocess.run([prover, *args], capture_output=True, check=True, timeout=600).stdout

        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "atlas.secret").write_text(json.dumps(
                {"weights": [0, 0], "bias": 0, "threshold": 1, "rows": rows, **salts}))
            (work / "horizon.secret").write_text(json.dumps(
                {"weights": [1, 1], "bias": 0, "threshold": 1, "features": [1, 0],
                 "model_salt": salts["model_salt"], "input_salt": salts["benchmark_salt"]}))
            context = f"{7:064x}"
            for relation in c.RELATIONS:
                with self.subTest(relation):
                    pk = str(work / (relation + ".key"))
                    if relation == ATLAS:
                        vk = run("setup", pk)
                        evaluation = json.loads(run("prove", pk, str(work / "atlas.secret"), context, "12"))
                        del evaluation["curve"], evaluation["relation"]
                        vector = canonical({"curve": "bls12-381", "relation": relation,
                                            "key": json.loads(vk), "evaluation": evaluation})
                    elif relation == HORIZON:
                        vk = run("horizon-setup", pk)
                        vector = run("horizon-prove", pk, str(work / "horizon.secret"), context)
                    else:
                        metric = relation.split("-")[-2]
                        vk = run("metrics-setup", metric, pk)
                        # All-zero weights with threshold 1 predict nothing; use a positive predictor.
                        witness = {"weights": [1, 0], "bias": 0, "threshold": 1,
                                   "rows": [{"features": [1, 0], "label": True}] * 16, **salts}
                        (work / "metric.secret").write_text(json.dumps(witness))
                        vector = run("metrics-prove", metric, pk, str(work / "metric.secret"), context, "10000")
                    shape = c.constraint_shape(relation, prover)
                    digest = c.file_hash(pk)
                    record = transcript(relation, shape, vk, pk=digest)
                    manifest = c.create(relation, REPO, prover, vk, record, "development",
                                        pk=pk, vector_raw=vector)
                    _, integrity = c.verify_artifacts(manifest, relation, REPO, prover, vk, record, pk, vector)
                    self.assertEqual(integrity["status"], "matched")
                    if relation in (ATLAS, HORIZON):  # the counts the mocked tests assume
                        self.assertEqual(shape, shape_of(relation))


if __name__ == "__main__":
    unittest.main()

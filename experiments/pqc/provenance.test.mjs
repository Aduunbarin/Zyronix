import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { ALGORITHM, SCHEMA, signManifest, verifyManifest } from "./provenance.mjs";

const key = generateKeyPairSync(ALGORITHM);
const manifest = Buffer.from('{"artifact":"synthetic.wasm","sha256":"' + "ab".repeat(32) + '"}\n');
const envelope = signManifest(manifest, key.privateKey);

test("genuine ML-DSA signature verifies against separately supplied key", () => {
  assert.equal(verifyManifest(manifest, JSON.parse(JSON.stringify(envelope)), key.publicKey), true);
});
test("every one-byte mutation in the manifest is rejected", () => {
  for (let i = 0; i < manifest.length; i++) {
    const changed = Buffer.from(manifest); changed[i] ^= 1;
    assert.equal(verifyManifest(changed, envelope, key.publicKey), false);
  }
});
test("wrong trust anchor, algorithm, schema, digest and signature are rejected", () => {
  assert.equal(verifyManifest(manifest, envelope, generateKeyPairSync(ALGORITHM).publicKey), false);
  for (const mutation of [
    { algorithm: "ed25519" }, { schema: SCHEMA + "2" }, { keyId: "00".repeat(32) },
    { manifestSha256: "00".repeat(32) }, { signature: "A".repeat(4412) },
    { signature: envelope.signature + "\n" }, { signature: "x" }, { extra: true },
  ]) assert.equal(verifyManifest(manifest, { ...envelope, ...mutation }, key.publicKey), false);
});
test("signature from a different context cannot be reused", () => {
  const signature = sign(null, manifest, { key: key.privateKey, context: Buffer.from("other-product") });
  assert.equal(verifyManifest(manifest, { ...envelope, signature: signature.toString("base64") }, key.publicKey), false);
});
test("bounds, malformed envelopes and wrong key types fail closed", () => {
  for (const data of [Buffer.alloc(0), Buffer.alloc(1048577), "manifest"]) {
    assert.throws(() => signManifest(data, key.privateKey));
    assert.equal(verifyManifest(data, envelope, key.publicKey), false);
  }
  for (const data of [null, [], {}, 1]) assert.equal(verifyManifest(manifest, data, key.publicKey), false);
  const ed = generateKeyPairSync("ed25519");
  assert.throws(() => signManifest(manifest, ed.privateKey));
  assert.equal(verifyManifest(manifest, envelope, ed.publicKey), false);
});

test("recomputed digest does not turn a changed manifest into a valid signature", () => {
  const changed = Buffer.from(manifest);
  changed[0] ^= 1;
  const substituted = { ...envelope, manifestSha256: createHash("sha256").update(changed).digest("hex") };
  assert.equal(verifyManifest(changed, substituted, key.publicKey), false);
  const signature = Buffer.from(envelope.signature, "base64");
  signature[0] ^= 1;
  assert.equal(verifyManifest(manifest, { ...envelope, signature: signature.toString("base64") }, key.publicKey), false);
});

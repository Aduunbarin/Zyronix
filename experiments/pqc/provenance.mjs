// Isolated research only. Never imported by a protocol verifier or release gate.
import { createHash, createPublicKey, sign, verify } from "node:crypto";

export const ALGORITHM = "ml-dsa-65";
export const SCHEMA = "zyronix-pqc-provenance-experiment-v1";
const CONTEXT = Buffer.from(SCHEMA, "ascii");
const MAX_MANIFEST_BYTES = 1024 * 1024;
const SIGNATURE_BYTES = 3309;

function manifestBytes(manifest) {
  if (!Buffer.isBuffer(manifest) || manifest.length === 0 || manifest.length > MAX_MANIFEST_BYTES) {
    throw new Error("Expected 1..1048576 exact manifest bytes");
  }
  return manifest;
}

function publicKey(key) {
  const result = key.type === "private" ? createPublicKey(key) : key;
  if (result.type !== "public" || result.asymmetricKeyType !== ALGORITHM) {
    throw new Error("Expected an independently trusted ML-DSA-65 public key");
  }
  return result;
}

export function keyId(key) {
  return createHash("sha256").update(publicKey(key).export({ type: "spki", format: "der" })).digest("hex");
}

export function signManifest(manifest, privateKey) {
  manifestBytes(manifest);
  if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== ALGORITHM) {
    throw new Error("Expected an ML-DSA-65 private key");
  }
  return {
    schema: SCHEMA,
    algorithm: ALGORITHM,
    keyId: keyId(privateKey),
    manifestSha256: createHash("sha256").update(manifest).digest("hex"),
    signature: sign(null, manifest, { key: privateKey, context: CONTEXT }).toString("base64"),
  };
}

// The caller supplies a trusted key. An envelope never supplies its own trust anchor
// or selects an algorithm. Malformed and unsupported envelopes fail closed.
export function verifyManifest(manifest, envelope, trustedKey) {
  try {
    manifestBytes(manifest);
    const key = publicKey(trustedKey);
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)
        || Object.keys(envelope).sort().join(",") !== "algorithm,keyId,manifestSha256,schema,signature"
        || envelope.schema !== SCHEMA || envelope.algorithm !== ALGORITHM
        || envelope.keyId !== keyId(key)
        || envelope.manifestSha256 !== createHash("sha256").update(manifest).digest("hex")
        || typeof envelope.signature !== "string" || envelope.signature.length !== 4412) return false;
    const signature = Buffer.from(envelope.signature, "base64");
    if (signature.length !== SIGNATURE_BYTES || signature.toString("base64") !== envelope.signature) return false;
    return verify(null, manifest, { key, context: CONTEXT }, signature);
  } catch {
    return false;
  }
}

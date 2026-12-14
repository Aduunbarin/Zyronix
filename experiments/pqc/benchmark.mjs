import { generateKeyPairSync } from "node:crypto";
import { execFileSync } from "node:child_process";
import { cpus, platform, release, totalmem } from "node:os";
import { ALGORITHM, signManifest, verifyManifest } from "./provenance.mjs";

const iterations = 20;
const manifest = Buffer.from(JSON.stringify({ artifact: "synthetic.wasm", sha256: "ab".repeat(32) }));
const start = performance.now();
const key = generateKeyPairSync(ALGORITHM);
const keygenMs = performance.now() - start;
const timings = { sign: [], verify: [] };
let envelope;
for (let i = 0; i < iterations; i++) {
  let t = performance.now();
  envelope = signManifest(manifest, key.privateKey);
  timings.sign.push(performance.now() - t);
  t = performance.now();
  if (!verifyManifest(manifest, envelope, key.publicKey)) throw new Error("Verification failed");
  timings.verify.push(performance.now() - t);
}
function summary(values) {
  const ordered = values.toSorted((a, b) => a - b);
  return { min: ordered[0], median: ordered[Math.floor(ordered.length / 2)], max: ordered.at(-1) };
}
console.log(JSON.stringify({
  schema: "zyronix-pqc-measurement-v1", experimental: true,
  commit: execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
  worktreeDirty: Boolean(execFileSync("git", ["status", "--porcelain"], { encoding: "utf8" }).trim()),
  measuredAt: new Date().toISOString(), node: process.version, openssl: process.versions.openssl,
  os: `${platform()} ${release()}`, cpu: cpus()[0].model, logicalCpus: cpus().length, totalMemoryBytes: totalmem(),
  algorithm: ALGORITHM, iterations, manifestBytes: manifest.length, keygenMs,
  publicKeySpkiBytes: key.publicKey.export({ type: "spki", format: "der" }).length,
  signatureBytes: Buffer.from(envelope.signature, "base64").length,
  envelopeJsonBytes: Buffer.byteLength(JSON.stringify(envelope)),
  milliseconds: { sign: summary(timings.sign), verify: summary(timings.verify) },
  processPeakRssKiB: process.resourceUsage().maxRSS,
  limitations: "Single process, synthetic payload, includes wrapper overhead, no warmup exclusion. Same OpenSSL provider signs and verifies; not independent implementation verification. No Soroban execution, no audit or FIPS module validation claim. Keys remain in process memory and are not exported.",
}, null, 2));

import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { Keypair } from "@stellar/stellar-sdk";
import { BlsClient } from "../dist/sdk/typescript/src/bls.js";
import { inspectPublicProof } from "../dist/sdk/typescript/src/artifacts.js";

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const relation = "atlas16-bls12-381-threshold-v1";
const vector = load("../tools/verify/fixtures/bls-atlas16/vector.json");
const receipt = load("../docs/deployments/bls-testnet.json");

export function inspectHistorical(vector, receipt) {
  const result = inspectPublicProof(vector, relation);
  assert.equal(receipt.network, "testnet");
  assert.equal(receipt.relation, relation);
  assert.equal(receipt.stored.metric, vector.evaluation.minimum_correct);
  assert.equal(receipt.stored.evidence, vector.evaluation.evidence);
  assert.equal(receipt.revoked_denied, true);
  return { relation, publicInputs: result.publicInputs, scope: result.scope,
    historicalCertificate: receipt.certificate, historicalRevocationRecorded: true,
    authorized: false };
}

const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && args[0] !== "--live")) {
  throw new Error("Usage: node examples/core-v2-quickstart.mjs [--live]");
}
console.log(JSON.stringify(inspectHistorical(vector, receipt), null, 2));
if (args[0] === "--live") {
  // No transaction is signed or submitted. Pin this historical issuer before reading.
  const client = new BlsClient(receipt.contract, Keypair.random().publicKey());
  await client.assertIssuer(receipt.wasm_sha256);
  const certificate = await client.blsCertificate(receipt.certificate);
  console.log(JSON.stringify({ scope: "live_read_only", certificate, authorized: false }, null, 2));
}

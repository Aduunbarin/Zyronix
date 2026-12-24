import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { Networks, xdr } from "@stellar/stellar-sdk";
import { BlsClient, blsCertifyArgs, challengeSeal } from "../../../dist/sdk/typescript/src/bls.js";

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const vector = read("../../../tools/verify/fixtures/bls-atlas16/vector.json");
const receipt = read("../../../docs/deployments/bls-testnet.json");
const wire = read("fixtures/core-v2-wire.json");
const { contract, source, nonce, circuit_digest, setup_digest } = receipt;
const { model_commitment, benchmark_commitment } = vector.evaluation;
const { ids } = wire;
const relation = "atlas16-bls12-381-threshold-v1";
const admission = { relation, model_owner: source, benchmark_owner: source, model_commitment, benchmark_commitment,
  circuit_digest, setup_digest, key: vector.key };
const windows = { ...wire.windows, curator: source };

test("Core V2 builders produce the exact arguments the Rust contract accepted", async () => {
  assert.equal(await challengeSeal(contract, windows, benchmark_commitment, wire.opening), ids.seal);
  const client = new BlsClient(contract, source);
  const operations = {
    admit: client.admit(admission),
    publish_policy: client.publishPolicy({ profile: ids.profile, ...wire.policy }),
    certify: client.blsCertify(ids.profile, source, nonce, vector, relation),
    challenge_create: client.challengeCreate({ ...windows, seal: ids.seal }),
    challenge_commit: client.challengeCommit(ids.round, source, model_commitment),
    challenge_reveal: client.challengeReveal(ids.round, benchmark_commitment, wire.opening),
    challenge_submit: client.challengeSubmit(ids.round, ids.profile, source, vector),
    revoke: client.blsRevoke(ids.certificate),
    disable: client.blsDisable(ids.profile),
  };
  assert.deepEqual(Object.keys(operations).sort(), Object.keys(wire.xdr).sort());
  for (const [name, operation] of Object.entries(operations)) {
    const call = operation.body.value.hostFunction.value;
    assert.equal(call.functionName.toString(), name);
    assert.equal(Buffer.from(xdr.ScVal.scvVec([...call.args]).toXDR()).toString("hex"), wire.xdr[name], name);
  }
});

test("Core V2 builders reject another curve, relation, network, subject or malformed value", async () => {
  const client = new BlsClient(contract, source);
  const v1 = read("../../../tools/verify/fixtures/vk.json");
  assert.throws(() => client.admit({ ...admission, key: v1 }));
  for (const change of [{ curve: "bn254" }, { relation: "veil16-bls12-381-f1-v1" }]) {
    assert.throws(() => blsCertifyArgs(ids.profile, source, nonce, { ...vector, ...change }, relation));
  }
  assert.throws(() => blsCertifyArgs(ids.profile, source, nonce, vector, "bls-reference-exact-v1"));
  assert.throws(() => blsCertifyArgs(ids.profile, source.slice(0, -1) + "A", nonce, vector, relation));
  assert.throws(() => blsCertifyArgs(ids.profile, source, nonce.slice(2), vector, relation));
  const mainnet = new BlsClient(contract, source, { getNetwork: async () => ({ passphrase: Networks.PUBLIC }) });
  await assert.rejects(mainnet.assertIssuer(receipt.wasm_sha256), /not Stellar Testnet/);
});

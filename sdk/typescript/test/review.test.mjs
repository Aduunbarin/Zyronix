import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { Address, StrKey, scValToNative, scvSortedMap, xdr } from "@stellar/stellar-sdk";
import { ReviewClient, decodeAcceptance, reviewAction, reviewConfigValue, reviewRequestValue } from "../../../dist/sdk/typescript/src/review.js";
import { BLS_FR } from "../../../dist/sdk/typescript/src/bls.js";
import { validateReviewRun, reviewCalls } from "../../../experiments/bls12-381/validate-review.mjs";

const load = path => JSON.parse(readFileSync(new URL("../../../" + path, import.meta.url)));
// Signed Testnet evidence. The stored action was computed by the deployed contract and checked before use.
const run = load("docs/deployments/verified-review-testnet.json");
const proofs = load("docs/deployments/verified-review-public-proofs.json");
const capture = load("services/indexer/fixtures/verified-review-testnet-events.json");
const { trust } = run, { accepted, direct } = run.requests;
const other = StrKey.encodeContract(Buffer.alloc(32, 99)), digest = "aa".repeat(32);
const map = values => scvSortedMap(Object.entries(values).map(([key, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val })));
const bytes = value => xdr.ScVal.scvBytes(Buffer.from(value, "hex"));

test("the offline action matches the one accepted on ledger and binds every field", async () => {
  assert.equal(await reviewAction(trust, accepted.request), accepted.action);
  for (const change of [{ subject: run.roles.controller }, { passport: digest }, { content: digest }, { request_id: digest }, { input: "00".repeat(31) + "01" }]) {
    assert.notEqual(await reviewAction(trust, { ...accepted.request, ...change }), accepted.action);
  }
  assert.notEqual(await reviewAction({ ...trust, application: other }, accepted.request), accepted.action);
  for (const name of ["verifier", "delegation", "registry", "issuer"]) {
    for (const change of [{ address: other }, { wasm: digest }]) {
      const config = { ...trust.config, [name]: { ...trust.config[name], ...change } };
      assert.notEqual(await reviewAction({ ...trust, config }, accepted.request), accepted.action);
    }
  }
  for (const name of ["policy", "profile"]) {
    assert.notEqual(await reviewAction({ ...trust, config: { ...trust.config, [name]: digest } }, accepted.request), accepted.action);
  }
  for (const name of ["evaluation_model", "benchmark", "inference_model"]) {
    assert.notEqual(await reviewAction({ ...trust, config: { ...trust.config, [name]: "00".repeat(32) } }, accepted.request), accepted.action);
  }
});

test("ambiguous pins and malformed requests fail before any call is built", () => {
  const { config } = trust;
  assert.throws(() => reviewConfigValue({ ...config, issuer: config.registry }), /Distinct/);
  assert.throws(() => reviewConfigValue({ ...config, extra: 1 }), /fields/);
  assert.throws(() => reviewConfigValue({ ...config, inference_model: BLS_FR.toString(16) }), /scalar/);
  assert.throws(() => new ReviewClient({ ...trust, application: config.verifier.address }, run.roles.subject), /distinct/);
  for (const change of [{ content: "00".repeat(32) }, { request_id: "00".repeat(32) }, { passport: digest.toUpperCase() }, { subject: "bad" }, { input: "1" }]) {
    assert.throws(() => reviewRequestValue({ ...accepted.request, ...change }));
  }
});

test("the consent tree names exactly the two pinned child calls", async () => {
  const client = new ReviewClient(trust, run.roles.subject);
  const tree = await client.consent(accepted.request, accepted.inference.receipt, accepted.grants.main.id);
  const call = node => ({ target: Address.fromScAddress(node.function.value.contractAddress).toString(),
    method: node.function.value.functionName.toString(), args: node.function.value.args.map(scValToNative) });
  assert.equal(call(tree).target, trust.application);
  assert.equal(call(tree).method, "execute");
  const child = (target, method, reference) => ({ target, method, args: [reference, run.roles.subject, accepted.action]
    .map(value => value.length === 64 ? Uint8Array.from(Buffer.from(value, "hex")) : value) });
  assert.deepEqual(tree.subInvocations.map(call), [
    child(trust.config.verifier.address, "consume", accepted.inference.receipt),
    child(trust.config.delegation.address, "submit", accepted.grants.main.id),
  ]);
  assert(tree.subInvocations.every(node => node.subInvocations.length === 0));
});

test("acceptance decoding is strict", () => {
  const value = (changes = {}) => map({ request: reviewRequestValue(accepted.request), inference: bytes(accepted.inference.receipt),
    grant: bytes(accepted.grants.main.id), accepted_at: xdr.ScVal.scvU32(run.transactions.execute.ledger), ...changes });
  assert.deepEqual(decodeAcceptance(value()), accepted.after.acceptance);
  assert.equal(decodeAcceptance(xdr.ScVal.scvVoid()), null);
  assert.throws(() => decodeAcceptance(value({ extra: xdr.ScVal.scvU32(1) })), /structure/);
  assert.throws(() => decodeAcceptance(value({ accepted_at: xdr.ScVal.scvU32(0) })), /ledger/);
  assert.throws(() => decodeAcceptance(value({ grant: xdr.ScVal.scvU32(1) })), /field/);
  assert.throws(() => decodeAcceptance(value({ inference: bytes("aabb") })), /digest/);
  assert.throws(() => decodeAcceptance(xdr.ScVal.scvMap(value().value.toReversed())), /field/);
});

test("the signed composite evidence is consistent and tampering is detected", async () => {
  await validateReviewRun(run, proofs, capture);
  assert.equal(Object.keys(await reviewCalls(run, proofs)).length, 11);
  const tampered = async change => {
    const copy = structuredClone({ run, proofs, capture });
    change(copy);
    await assert.rejects(validateReviewRun(copy.run, copy.proofs, copy.capture));
  };
  await tampered(c => { c.run.requests.accepted.request.content = digest; });
  await tampered(c => { c.run.requests.accepted.grants.main.id = direct.grants.main.id; });
  await tampered(c => { c.run.requests.direct.after.acceptance = accepted.after.acceptance; });
  await tampered(c => { c.run.rollback.state.inference.consumed = true; });
  await tampered(c => { c.run.transactions.execute_rolled_back.status = "SUCCESS"; });
  await tampered(c => { c.run.denials.replay.contractError = 5; });
  await tampered(c => { c.run.denials.passport_revoked.simulationLedger = 1; });
  await tampered(c => { c.run.trust.config.issuer.wasm = digest; });
  await tampered(c => { c.proofs.inference.records.zero.output = 1; });
  await tampered(c => { c.proofs.inference.key.ic.reverse(); });
  // An event attributed to the failed transaction, or a reordered acceptance, contradicts rollback and atomicity.
  await tampered(c => { c.capture.events.find(e => e.txHash === run.transactions.execute.hash).txHash = run.transactions.execute_rolled_back.hash; });
  await tampered(c => { c.capture.events = c.capture.events.filter(e => e.contractId !== trust.application); });
});

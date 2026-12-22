// Check the public Testnet capture offline without accounts, an RPC or a proving key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Account, Keypair, Networks, TransactionBuilder, SorobanDataBuilder, xdr } from "@stellar/stellar-sdk";
import { checkTransaction, historyOperations, replayHistory } from "../../../experiments/bls12-381/check-horizon-history.mjs";
import { validateHorizonRun } from "../../../experiments/bls12-381/validate-horizon.mjs";

const receipt = JSON.parse(readFileSync(
  new URL("../../../docs/deployments/horizon-testnet.json", import.meta.url), "utf8"));

test("signed Testnet exercise links both outcomes, replay and profile disablement", async () => {
  await validateHorizonRun(receipt);
  for (const edit of [
    r => { r.network = "different"; },
    r => { r.trust.verifierWasm = "01".repeat(32); },
    r => { r.transactions.consume.fee = r.transactions.consume.maxFee + 1; },
    r => { r.transactions.disable.hash = r.transactions.upload.hash; },
    r => { r.requests.zero.output = 1; },
    r => { r.requests.accepted.after.consumed = false; },
    r => { r.requests.disabled.after.consumed = true; },
    r => { r.requests.wrong_action.request.action = r.requests.accepted.request.action; },
    r => { r.denials.expired.simulationLedger = r.requests.expired.request.expiresAt - 1; },
    r => { r.denials.disabled.simulationLedger = r.transactions.disable.ledger - 1; },
    r => { delete r.denials.replay; },
    r => { r.completed = false; },
  ]) {
    const changed = structuredClone(receipt);
    edit(changed);
    await assert.rejects(validateHorizonRun(changed));
  }
});

const bundle = JSON.parse(readFileSync(
  new URL("../../../docs/deployments/horizon-public-proofs.json", import.meta.url), "utf8"));

test("public Horizon calls bind six archived proof hashes and reject swapped evidence", async () => {
  const calls = await historyOperations(receipt, bundle);
  assert.equal(Object.keys(calls).length, 9);
  for (const edit of [
    b => { b.records.zero.output = 1; },
    b => { b.records.accepted.proof = b.records.duplicate.proof; },
    b => { b.key.gamma = b.key.beta; },
    b => { delete b.records.disabled; },
    b => { b.records.expired = b.records.zero; },
  ]) {
    const changed = structuredClone(bundle);
    edit(changed);
    await assert.rejects(historyOperations(receipt, changed));
  }
  let lookups = 0;
  const server = {
    getNetwork: async () => ({passphrase:"wrong network"}),
    getTransaction: async hash => {
      lookups++;
      assert.equal(hash, receipt.transactions.upload.hash);
      return {status:"NOT_FOUND"};
    },
  };
  await assert.rejects(replayHistory(receipt, calls, server), /wrong network/);
  assert.equal(lookups, 0);
  server.getNetwork = async () => ({passphrase:receipt.network});
  await assert.rejects(replayHistory(receipt, calls, server), /retention/);
  assert.equal(lookups, 1);
});

test("replay checks the signer and exact call even when a reported hash matches", async () => {
  const calls = await historyOperations(receipt, bundle);
  const admin = Keypair.random();
  const data = new SorobanDataBuilder().setResources(400, 200, 100).build();
  const tx = new TransactionBuilder(new Account(admin.publicKey(), "1"),
    {fee:"100", networkPassphrase:Networks.TESTNET})
    .addOperation(calls.disable).setSorobanData(data).setTimeout(120).build();
  tx.sign(admin);
  const run = structuredClone(receipt);
  run.admin = admin.publicKey();
  run.transactions.disable = {
    hash:Buffer.from(tx.hash()).toString("hex"), ledger:123, fee:90, maxFee:100,
    signedBytes:tx.toEnvelope().toXDR().length, instructions:400, writeBytes:100,
  };
  const result = {status:"SUCCESS", ledger:123, resultXdr:{feeCharged:90n},
    envelopeXdr:tx.toEnvelope(), returnValue:xdr.ScVal.scvVoid()};
  const verify = () => checkTransaction(run, calls, "disable", result);
  verify();
  assert.throws(() => checkTransaction(run, {...calls, disable:calls.consume}, "disable", result), /mismatch/);
  result.resultXdr.feeCharged++;
  assert.throws(verify);
  result.resultXdr.feeCharged--;
  result.envelopeXdr.value.signatures[0].signature.value[0] ^= 1;
  assert.throws(verify, /signature/);
});

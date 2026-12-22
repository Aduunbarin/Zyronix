import { test } from "node:test";
import assert from "node:assert/strict";
import { Account, Keypair, Networks, Operation, SorobanDataBuilder } from "@stellar/stellar-sdk";
import { buildOperation } from "../../../dist/sdk/typescript/src/index.js";
import { prepareUpload } from "../../../experiments/bls12-381/horizon-upload.mjs";

test("Testnet WASM upload covers the full resource fee with a capped outer envelope", () => {
  const k = Keypair.random();
  const draft = network => buildOperation(new Account(k.publicKey(), "1"),
    Operation.uploadContractWasm({wasm: Buffer.from([1])}), network);
  const data = new SorobanDataBuilder().setResourceFee("10166135604").build();
  const cap = 10166135804;
  assert.throws(() => prepareUpload(draft(Networks.PUBLIC), data, cap));
  assert.throws(() => prepareUpload(draft(Networks.TESTNET), data, cap - 1));
  const {inner, wrap} = prepareUpload(draft(Networks.TESTNET), data, cap);
  assert.equal(inner.toEnvelope().value.tx.ext.value.resourceFee, 10166135604n);
  inner.sign(k);
  const outer = wrap();
  outer.sign(k);
  assert.equal(outer.feeSource, k.publicKey());
  assert.equal(outer.fee, String(cap));
  assert.equal(outer.innerTransaction.signatures.length, 1);
  assert.equal(outer.signatures.length, 1);
});

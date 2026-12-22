// Public synthetic development fixtures, with an inert executable pin. No RPC or keys.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Networks } from "@stellar/stellar-sdk";
import { horizonContext, horizonReceiptId, horizonRecordOperation } from "../../../dist/sdk/typescript/src/index.js";

const data = JSON.parse(readFileSync(new URL("../test/fixtures/horizon-sdk.json", import.meta.url)));
const {verifier, profile, model, keyDigest, subject} = data;
const pins = {network: Networks.TESTNET, verifier, verifierWasm: "11".repeat(32), profile, model, keyDigest};

for (const {nonce, action, input, vector, receipt} of data.cases) {
  const request = {subject, nonce, action, input, expiresAt: 110};
  const context = await horizonContext(pins, request);
  const receiptId = await horizonReceiptId(profile, request);
  assert.equal(context, vector.inference.context);
  assert.equal(receiptId, receipt);
  const op = await horizonRecordOperation(pins, request, vector);
  console.log({output: vector.inference.output, context, receiptId, unsignedOperationBytes: op.toXDR().length});
}

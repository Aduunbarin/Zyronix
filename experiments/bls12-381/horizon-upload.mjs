// CAP-0066 for a Testnet WASM upload above the inner uint32 fee range.
import assert from "node:assert/strict";
import { BASE_FEE, Networks, Transaction, TransactionBuilder, xdr } from "@stellar/stellar-sdk";

export function prepareUpload(draft, data, cap) {
  assert.equal(draft.networkPassphrase, Networks.TESTNET);
  assert.equal(draft.signatures.length, 0);
  assert.equal(draft.operations.length, 1);
  const op = draft.operations[0];
  assert.equal(op.type, "invokeHostFunction");
  assert.equal(op.func.type, "hostFunctionTypeUploadContractWasm");
  assert(!op.source && !op.auth?.length);
  assert(Number.isSafeInteger(cap) && cap > 0 && cap <= 15_000_000_000);
  const fee = BigInt(data.resourceFee) + 2n * BigInt(BASE_FEE);
  assert(fee > 0xffffffffn && fee <= BigInt(cap), "Upload exceeds configured fee cap");
  // Keep the original inner base fee. The outer envelope pays the full
  // resource amount and both inclusion fees.
  const envelope = draft.toEnvelope();
  envelope.value.tx.ext = xdr.TransactionExt.sorobanData(data);
  const inner = new Transaction(envelope, Networks.TESTNET);
  const wrap = () => TransactionBuilder.buildFeeBumpTransaction(
    inner.source, BASE_FEE, inner, Networks.TESTNET);
  assert.equal(BigInt(wrap().fee), fee);
  return { inner, wrap };
}

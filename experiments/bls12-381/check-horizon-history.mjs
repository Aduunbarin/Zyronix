// Public evidence only. Never signs or submits. The optional RPC check needs retained history.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import {
  Address, Contract, Keypair, Networks, Operation, TransactionBuilder,
  nativeToScVal, rpc, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import { address, hex, horizonRecordOperation, id, TESTNET_RPC } from "../../dist/sdk/typescript/src/index.js";
import { blsKeyValue } from "../../dist/sdk/typescript/src/bls.js";
import { validateHorizonRun } from "./validate-horizon.mjs";

const sha = value => createHash("sha256").update(value).digest("hex");
const field = value => nativeToScVal(BigInt("0x" + value), {type: "u256"});
const struct = values => scvSortedMap(Object.entries(values).map(([name, val]) =>
  new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(name), val})));

// Rust emits a struct in declaration order for setup and a sorted serde_json
// value for each proof. Reproduce the original bytes regardless of input order.
export async function historyOperations(run, bundle) {
  await validateHorizonRun(run);
  assert.deepEqual(Object.keys(bundle).sort(), ["key", "records"]);
  const {key, records} = bundle;
  const {alpha, beta, gamma, delta, ic} = key;
  assert.equal(sha(JSON.stringify({alpha, beta, gamma, delta, ic})), run.setupDigest);
  const expected = Object.keys(run.transactions).filter(n => n.startsWith("record_")).map(n => n.slice(7));
  assert.deepEqual(Object.keys(records).sort(), expected.sort());
  const verifier = new Contract(run.trust.verifier);
  const accepted = run.requests.accepted;
  const calls = {
    admit: verifier.call("admit", struct({
      model_commitment: field(run.trust.model), key: blsKeyValue(key),
      circuit_digest: id(run.circuitDigest), setup_digest: id(run.setupDigest),
      max_age_ledgers: xdr.ScVal.scvU32(1000),
    })),
    consume: verifier.call("consume", id(accepted.receipt), address(run.subject), id(accepted.request.action)),
    disable: verifier.call("disable", id(run.trust.profile)),
  };
  for (const [name, inference] of Object.entries(records)) {
    const item = run.requests[name];
    assert.equal(inference.output, item.output);
    const vector = {curve:"bls12-381", inference, key, relation:run.relation};
    calls["record_" + name] = await horizonRecordOperation(run.trust, item.request, vector);
    const encoded = JSON.stringify(vector, (_, value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value);
    assert.equal(sha(encoded), item.proofHash, name + " public proof digest mismatch");
  }
  return calls;
}

function verifySigner(tx, source) {
  assert.equal(tx.signatures.length, 1);
  assert(Keypair.fromPublicKey(source).verify(tx.hash(), tx.signatures[0].signature.value),
    "Invalid transaction signature");
}

export function checkTransaction(run, calls, name, result) {
  const saved = run.transactions[name];
  assert.equal(result.status, "SUCCESS", name + " missing or unsuccessful. Check RPC retention.");
  assert.equal(result.ledger, saved.ledger);
  assert.equal(BigInt(result.resultXdr.feeCharged), BigInt(saved.fee));
  const envelope = TransactionBuilder.fromXDR(result.envelopeXdr.toXDR("base64"), Networks.TESTNET);
  assert.equal(hex(envelope.hash()), saved.hash);
  assert.equal(envelope.toEnvelope().toXDR().length, saved.signedBytes);
  assert.equal(BigInt(envelope.fee), BigInt(saved.maxFee));
  if (envelope.innerTransaction) {
    assert.equal(name, "upload");
    assert.equal(envelope.feeSource, run.admin);
    verifySigner(envelope, run.admin);
  }
  const tx = envelope.innerTransaction ?? envelope;
  const signer = name.startsWith("record_") || name === "consume" ? run.subject : run.admin;
  assert.equal(tx.source, signer);
  verifySigner(tx, signer);
  const resources = tx.toEnvelope().value.tx.ext.value.resources;
  assert.equal(resources.instructions, saved.instructions);
  assert.equal(resources.writeBytes, saved.writeBytes);
  assert.equal(tx.operations.length, 1);
  const [operation] = tx.operations;
  assert.equal(operation.type, "invokeHostFunction");
  assert(!operation.source);
  const fn = operation.func;
  const returned = scValToNative(result.returnValue);
  if (name === "upload") {
    assert.equal(fn.type, "hostFunctionTypeUploadContractWasm");
    assert.equal(fn.value.length, run.wasmBytes);
    assert.equal(sha(fn.value), run.wasmHash);
    assert.equal(hex(returned), run.wasmHash);
    return;
  }
  let expected = calls[name];
  if (name === "deploy") {
    assert.equal(fn.type, "hostFunctionTypeCreateContractV2");
    expected = Operation.createCustomContract({
      wasmHash:Buffer.from(run.wasmHash, "hex"), address:Address.fromString(run.admin),
      salt:fn.value.contractIdPreimage.value.salt.value, constructorArgs:[address(run.admin)],
    });
    assert.equal(returned, run.trust.verifier);
  } else if (name === "admit") {
    assert.equal(hex(returned), run.trust.profile);
  } else if (name.startsWith("record_")) {
    assert.equal(hex(returned), run.requests[name.slice(7)].receipt);
  } else {
    assert.equal(result.returnValue.type, "scvVoid");
  }
  assert.equal(fn.toXDR("base64"), expected.body.value.hostFunction.toXDR("base64"), name + " invocation mismatch");
}

export async function replayHistory(run, calls, server) {
  assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
  let count = 0;
  for (const [name, {hash}] of Object.entries(run.transactions)) {
    checkTransaction(run, calls, name, await server.getTransaction(hash));
    count++;
  }
  return count;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [option, ...rest] = process.argv.slice(2);
  if (rest.length || (option !== undefined && option !== "--rpc")) throw Error("Expected optional --rpc");
  const load = file => JSON.parse(readFileSync(new URL("../../docs/deployments/" + file, import.meta.url)));
  const run = load("horizon-testnet.json");
  const bundle = load("horizon-public-proofs.json");
  const calls = await historyOperations(run, bundle);
  const matched = option ? await replayHistory(run, calls, new rpc.Server(TESTNET_RPC, {timeout:15000})) : null;
  console.log(JSON.stringify({
    network:run.network, verifier:run.trust.verifier, proofHashesMatched:Object.keys(bundle.records).length,
    signedTransactionsMatched:matched, proofEquationsChecked:false, currentAuthorization:"unknown",
  }));
}

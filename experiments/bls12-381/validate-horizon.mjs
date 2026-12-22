// Offline format and consistency check. No RPC, ledger finality or proof verification.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { Networks, StrKey } from "@stellar/stellar-sdk";
import { HORIZON_RELATION, horizonContext, horizonReceiptId } from "../../dist/sdk/typescript/src/index.js";

function shape(obj, keys) {
  assert.deepEqual(Object.keys(obj).sort(), keys.split(" ").sort());
}
function digest(value) {
  assert.equal(typeof value,"string");
  assert.match(value,/^[0-9a-f]{64}$/);
  assert.notEqual(value,"0".repeat(64));
}
function positive(value) {
  assert(Number.isSafeInteger(value) && value > 0);
}

export async function validateHorizonRun(run) {
  shape(run, "version relation source network protocol wasmHash wasmBytes maxFee admin subject transactions requests denials completed circuitDigest setupDigest trust");
  assert.equal(run.version,"zyronix-horizon-testnet-v1");
  assert.equal(run.relation,HORIZON_RELATION);
  assert.equal(run.completed,true);
  assert.match(run.source,/^[0-9a-f]{40}$/);
  assert.equal(run.network,Networks.TESTNET);
  assert(StrKey.isValidEd25519PublicKey(run.admin) && StrKey.isValidEd25519PublicKey(run.subject));
  assert.notEqual(run.admin,run.subject);
  for (const value of [run.protocol,run.wasmBytes,run.maxFee]) positive(value);
  assert(run.maxFee <= 15_000_000_000);
  for (const value of [run.wasmHash,run.circuitDigest,run.setupDigest]) digest(value);
  shape(run.trust,"network verifier verifierWasm keyDigest profile model");
  assert.equal(run.trust.network,run.network);
  assert.equal(run.trust.verifierWasm,run.wasmHash);

  const order = "upload deploy admit record_accepted consume record_duplicate record_wrong_action record_wrong_subject record_zero record_disabled disable";
  const transactions = run.transactions;
  shape(transactions,order);
  const hashes = new Set();
  let previous = 0;
  for (const name of order.split(" ")) {
    const tx = transactions[name];
    shape(tx,"hash ledger fee maxFee instructions writeBytes signedBytes");
    digest(tx.hash);
    assert(!hashes.has(tx.hash));
    hashes.add(tx.hash);
    for (const key of ["ledger","fee","maxFee","instructions","signedBytes"]) positive(tx[key]);
    assert(Number.isSafeInteger(tx.writeBytes) && tx.writeBytes >= 0);
    assert(tx.ledger > previous && tx.fee <= tx.maxFee && tx.maxFee <= run.maxFee);
    if (name !== "upload") assert(tx.maxFee <= 1_000_000_000);
    previous = tx.ledger;
  }
  const codes = {replay:4, duplicate:2, wrong_action:4, wrong_subject:4, zero:4, expired:3, wrong_request:5, disabled:4};
  shape(run.denials,Object.keys(codes).join(" "));
  shape(run.requests,"accepted duplicate wrong_action wrong_subject zero expired wrong_request disabled");
  const nonces = new Set();
  for (const [name,item] of Object.entries(run.requests)) {
    const submitted = !["expired","wrong_request"].includes(name);
    shape(item,"request context receipt output proofMs proofHash after"+(submitted ? " before":""));
    const {request} = item;
    shape(request,"subject input expiresAt nonce action");
    assert.equal(request.subject,run.subject);
    assert(!nonces.has(request.nonce));
    nonces.add(request.nonce);
    assert.equal(item.context,await horizonContext(run.trust,request));
    assert.equal(item.receipt,await horizonReceiptId(run.trust.profile,request));
    assert.equal(item.output,name === "zero" ? 0 : 1);
    positive(item.proofMs);
    digest(item.proofHash);
    const denied = name === "accepted" ? "replay" : name;
    const rejection = run.denials[denied];
    shape(rejection,"receipt simulationLedger contractError");
    assert.equal(rejection.contractError,codes[denied]);
    assert.equal(rejection.receipt,item.receipt);
    positive(rejection.simulationLedger);
    assert.equal(rejection.simulationLedger >= request.expiresAt, name === "expired");
    assert(rejection.simulationLedger >= transactions.admit.ledger);
    if (submitted) {
      const issuedAt = transactions["record_"+name].ledger;
      assert(issuedAt < request.expiresAt && request.expiresAt - issuedAt <= 1000);
      assert(rejection.simulationLedger >= issuedAt);
      assert.deepEqual(item.before,{...request,model:run.trust.model,profile:run.trust.profile,
        output:item.output,issuedAt,consumed:false});
      assert.deepEqual(item.after,{...item.before,consumed:name === "accepted"});
    } else {
      assert.equal(item.after,null);
    }
    if (name === "accepted") assert(rejection.simulationLedger >= transactions.consume.ledger);
    if (name === "disabled") assert(rejection.simulationLedger >= transactions.disable.ledger);
    else assert(rejection.simulationLedger < transactions.disable.ledger);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 3) throw Error("usage: node validate-horizon.mjs RECEIPT");
  await validateHorizonRun(JSON.parse(readFileSync(process.argv[2],"utf8")));
  console.log("Horizon Testnet receipt is internally consistent. No live ledger or proof verification performed.");
}

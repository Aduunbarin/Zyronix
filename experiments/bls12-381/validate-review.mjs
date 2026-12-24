// Offline consistency check for a composite review receipt. --rpc additionally replays retained public transactions.
// Neither mode verifies proof equations (see check_review.py), consensus, setup provenance or present authorization.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Keypair, Networks, StrKey, TransactionBuilder, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  HORIZON_RELATION, TESTNET_RPC, address, hex, horizonContext, horizonKeyDigest, horizonReceiptId, horizonRecordOperation, id,
} from "../../dist/sdk/typescript/src/index.js";
import { BlsClient } from "../../dist/sdk/typescript/src/bls.js";
import { grantId } from "../../dist/sdk/typescript/src/delegation.js";
import { passportId } from "../../dist/sdk/typescript/src/passport.js";
import { ReviewClient, reviewAction, reviewConfigValue } from "../../dist/sdk/typescript/src/review.js";

const sha = value => createHash("sha256").update(value).digest("hex");
const shape = (value, keys) => assert.deepEqual(Object.keys(value).sort(), keys.split(" ").sort());
const digest = value => { assert.match(value, /^[0-9a-f]{64}$/); assert.notEqual(value, "0".repeat(64)); };
const positive = value => assert(Number.isSafeInteger(value) && value > 0);
const orderedKey = ({ alpha, beta, gamma, delta, ic }) => JSON.stringify({ alpha, beta, gamma, delta, ic });

const ATLAS = "atlas16-bls12-381-threshold-v1";
const CASES = "zero direct expired accepted passport_revoked inference_profile_disabled certificate_revoked";
/** Expected application error and the request each denial used. */
const DENIALS = {
  zero_output: [5, "zero"], changed_content: [5, "accepted"], changed_subject: [5, "accepted"],
  substituted_inference: [5, "accepted"], substituted_grant: [6, "accepted"], withdrawn_grant: [8, "accepted"],
  replay: [4, "accepted"], spent_inference: [7, "direct"], expired_inference: [7, "expired"],
  passport_revoked: [8, "passport_revoked"], certificate_revoked: [8, "certificate_revoked"],
  inference_profile_disabled: [7, "inference_profile_disabled"],
};

export async function validateReviewRun(run, proofs, capture) {
  shape(run, "version source network protocol maxFee roles wasm passports requests denials transactions completed evaluation inference trust rollback");
  assert.equal(run.version, "zyronix-verified-review-testnet-v1");
  assert.equal(run.completed, true);
  assert.equal(run.network, Networks.TESTNET);
  assert.match(run.source, /^[0-9a-f]{40}$/);
  shape(run.roles, "admin benchmarkOwner modelOwner subject controller");
  const { admin, benchmarkOwner, modelOwner, subject, controller } = run.roles;
  assert.equal(new Set(Object.values(run.roles)).size, 5);
  assert(Object.values(run.roles).every(key => StrKey.isValidEd25519PublicKey(key)));

  // Pins, commitments and both public keys must agree everywhere they appear.
  shape(run.trust, "application applicationWasm config");
  const { config } = run.trust;
  reviewConfigValue(config);
  assert.equal(run.trust.applicationWasm, run.wasm.application.hash);
  shape(run.wasm, "issuer registry delegation verifier application");
  for (const [name, { hash, bytes }] of Object.entries(run.wasm)) {
    digest(hash);
    positive(bytes);
    if (name !== "application") assert.equal(config[name].wasm, hash);
  }
  assert.equal(config.controller, controller);
  assert.equal(config.profile, run.inference.profile);
  assert.equal(proofs.evaluation.relation, ATLAS);
  assert.equal(proofs.inference.relation, HORIZON_RELATION);
  assert.equal(sha(orderedKey(proofs.evaluation.key)), run.evaluation.setupDigest);
  assert.equal(sha(orderedKey(proofs.inference.key)), run.inference.setupDigest);
  assert.equal(await horizonKeyDigest(proofs.inference.key), run.inference.keyDigest);

  const networkId = id(sha(Networks.TESTNET));
  const tupleHash = (...values) => sha(xdr.ScVal.scvVec(values).toXDR());
  shape(run.passports, "first second");
  shape(proofs.evaluation.certificates, "first second");
  for (const [name, passport] of Object.entries(run.passports)) {
    const claim = proofs.evaluation.certificates[name];
    const tail = [id(run.evaluation.profile), address(subject), id(passport.nonce)];
    const context = "00" + tupleHash(xdr.ScVal.scvSymbol("ZYRONIX2"), networkId, address(config.issuer.address), ...tail).slice(2);
    assert.equal(claim.context, context);
    assert.equal(claim.model_commitment, config.evaluation_model);
    assert.equal(claim.benchmark_commitment, config.benchmark);
    assert.equal(claim.minimum_correct, run.evaluation.minimum);
    assert.equal(tupleHash(xdr.ScVal.scvSymbol("ZCERTV2"), ...tail), passport.certificate);
    assert.equal(await passportId(config.registry.address, subject, passport.certificate), passport.id);
  }

  const order = ("upload_issuer deploy_issuer admit_evaluation publish_policy upload_registry deploy_registry certify_first passport_first " +
    "certify_second passport_second upload_delegation deploy_delegation upload_verifier deploy_verifier admit_inference " +
    "upload_application deploy_application record_zero grant_zero record_direct grant_direct record_expired grant_expired " +
    "record_accepted grant_accepted grant_withdrawn grant_revoke execute_rolled_back execute consume_direct " +
    "record_passport_revoked grant_passport_revoked revoke_passport record_inference_profile_disabled grant_inference_profile_disabled " +
    "record_certificate_revoked grant_certificate_revoked revoke_certificate disable_inference disable_evaluation").split(" ");
  const { transactions } = run;
  shape(transactions, order.join(" "));
  const signers = name => name === "admit_evaluation" ? [admin, modelOwner, benchmarkOwner]
    : name.startsWith("certify_") || name.startsWith("record_") || name.startsWith("execute") || name === "consume_direct" ? [subject]
    : name.startsWith("passport_") ? [subject, controller, modelOwner]
    : name.startsWith("grant_") || name === "revoke_passport" ? [controller] : [admin];
  let previous = 0;
  for (const name of order) {
    const tx = transactions[name];
    shape(tx, "hash status ledger signers fee maxFee instructions writeBytes signedBytes");
    digest(tx.hash);
    assert.equal(tx.status, name === "execute_rolled_back" ? "FAILED" : "SUCCESS");
    assert.deepEqual(tx.signers, signers(name));
    for (const key of ["ledger", "fee", "maxFee", "instructions", "signedBytes"]) positive(tx[key]);
    assert(tx.ledger > previous && tx.fee <= tx.maxFee);
    assert(tx.maxFee <= (name.startsWith("upload_") ? run.maxFee : Math.min(run.maxFee, 1_000_000_000)));
    previous = tx.ledger;
  }
  assert.equal(new Set(order.map(name => transactions[name].hash)).size, order.length);

  const horizonTrust = { network: run.network, verifier: config.verifier.address, verifierWasm: config.verifier.wasm,
    profile: config.profile, keyDigest: run.inference.keyDigest, model: config.inference_model };
  const delegationTrust = { target: config.delegation.address, targetWasm: config.delegation.wasm, registry: config.registry.address,
    registryWasm: config.registry.wasm, issuer: config.issuer.address, issuerWasm: config.issuer.wasm, policy: config.policy };
  shape(run.requests, CASES);
  shape(proofs.inference.records, CASES);
  const seen = new Set();
  for (const [name, item] of Object.entries(run.requests)) {
    shape(item, "request action passport inference grants before after");
    const { request, action, inference } = item, passport = run.passports[item.passport];
    assert.equal(request.subject, subject);
    assert.equal(request.passport, passport.id);
    assert.equal(await reviewAction(run.trust, request), action);
    assert(!seen.has(action));
    seen.add(action);
    const decision = { subject, input: request.input, action, nonce: inference.nonce, expiresAt: inference.expiresAt };
    const claim = proofs.inference.records[name];
    assert.equal(claim.context, await horizonContext(horizonTrust, decision));
    assert.equal(claim.input_commitment, request.input);
    assert.equal(claim.model_commitment, config.inference_model);
    assert.equal(claim.output, name === "zero" ? 0 : 1);
    assert.equal(inference.output, claim.output);
    assert.equal(await horizonReceiptId(config.profile, decision), inference.receipt);
    const recorded = { ...decision, profile: config.profile, model: config.inference_model, output: claim.output,
      issuedAt: transactions["record_" + name].ledger };
    const accepted = name === "accepted";
    assert.deepEqual(item.before.inference, { ...recorded, consumed: false });
    assert.deepEqual(item.after.inference, { ...recorded, consumed: accepted || name === "direct" });
    assert.equal(item.before.acceptance, null);
    shape(item.grants, accepted ? "main withdrawn" : "main");
    for (const [label, grant] of Object.entries(item.grants)) {
      const scope = { subject, controller, model: config.evaluation_model, benchmark: config.benchmark, passport: passport.id,
        action, nonce: grant.nonce, expires_at: grant.expiresAt };
      assert.equal(await grantId(delegationTrust, scope), grant.id);
      const withdrawn = label === "withdrawn";
      const issued = { scope, issued_at: transactions["grant_" + (withdrawn ? label : name)].ledger };
      if (!withdrawn) assert.deepEqual(item.before.grants.main, { ...issued, consumed: false, revoked: false });
      assert.deepEqual(item.after.grants[label], { ...issued, consumed: accepted && !withdrawn, revoked: withdrawn });
    }
    assert.deepEqual(item.after.acceptance, accepted ? { request, inference: inference.receipt,
      grant: item.grants.main.id, accepted_at: transactions.execute.ledger } : null);
  }

  // The failed ledger transaction left both credentials and the application untouched.
  shape(run.rollback, "result contractEvents state");
  assert.equal(run.rollback.result, "invokeHostFunctionTrapped");
  assert.equal(run.rollback.contractEvents, 0);
  const { accepted } = run.requests;
  assert.deepEqual(run.rollback.state, { inference: accepted.before.inference, acceptance: null,
    grants: { main: accepted.before.grants.main, withdrawn: accepted.after.grants.withdrawn } });

  shape(run.denials, Object.keys(DENIALS).join(" ") + " wrong_signer");
  const after = (name, tx) => assert(run.denials[name].simulationLedger >= transactions[tx].ledger, name + " predates " + tx);
  for (const [name, [code, request]] of Object.entries(DENIALS)) {
    const denial = run.denials[name], item = run.requests[request];
    shape(denial, "action contractError simulationLedger");
    assert.equal(denial.contractError, code);
    assert.equal(denial.action, item.action);
    after(name, "grant_" + request);
    assert.equal(denial.simulationLedger >= item.inference.expiresAt, name === "expired_inference");
  }
  shape(run.denials.wrong_signer, "action signer simulationLedger");
  assert.equal(run.denials.wrong_signer.signer, controller);
  for (const [name, tx] of [["withdrawn_grant", "execute_rolled_back"], ["replay", "execute"], ["spent_inference", "consume_direct"],
    ["passport_revoked", "revoke_passport"], ["certificate_revoked", "revoke_certificate"],
    ["inference_profile_disabled", "disable_inference"]]) after(name, tx);
  assert(run.denials.certificate_revoked.simulationLedger < transactions.disable_inference.ledger);

  // The public event stream shows one acceptance, in order, and nothing from the failed call.
  const byHash = new Map(order.map(name => [transactions[name].hash, name]));
  const kinds = {};
  for (const event of capture.events) {
    const name = byHash.get(event.txHash);
    assert(name, "Event from an unrecorded transaction");
    assert.equal(event.ledger, transactions[name].ledger);
    const [kind, reference] = event.topic.slice(0, 2).map(topic => scValToNative(xdr.ScVal.fromXDR(topic, "base64")));
    (kinds[name] ??= []).push([event.id, event.contractId, kind, reference instanceof Uint8Array ? hex(reference) : null]);
  }
  assert.equal(kinds.execute_rolled_back, undefined);
  assert.deepEqual(kinds.execute.sort().map(row => row.slice(1)), [
    [config.verifier.address, "horizon_consumed", accepted.inference.receipt],
    [config.delegation.address, "review_submitted", accepted.grants.main.id],
    [run.trust.application, "review_accepted_v1", accepted.action],
  ]);
  assert.equal(capture.events.filter(event => event.contractId === run.trust.application).length, 1);
  assert.deepEqual(kinds.consume_direct.map(row => row[2]), ["horizon_consumed"]);
}

/** Rebuild the calls that carry proofs or the application decision, from public evidence only. */
export async function reviewCalls(run, proofs) {
  const { config } = run.trust, { subject } = run.roles;
  const issuer = new BlsClient(config.issuer.address, subject), app = new ReviewClient(run.trust, subject);
  const trust = { network: run.network, verifier: config.verifier.address, verifierWasm: config.verifier.wasm,
    profile: config.profile, keyDigest: run.inference.keyDigest, model: config.inference_model };
  const calls = {};
  for (const [name, { nonce }] of Object.entries(run.passports)) {
    const { curve, relation, key, certificates } = proofs.evaluation;
    calls["certify_" + name] = issuer.blsCertify(run.evaluation.profile, subject, nonce,
      { curve, relation, key, evaluation: certificates[name] }, relation);
  }
  for (const [name, item] of Object.entries(run.requests)) {
    const { curve, relation, key, records } = proofs.inference;
    calls["record_" + name] = await horizonRecordOperation(trust, { subject, input: item.request.input, action: item.action,
      nonce: item.inference.nonce, expiresAt: item.inference.expiresAt }, { curve, relation, key, inference: records[name] });
  }
  const { request, inference, grants } = run.requests.accepted;
  calls.execute_rolled_back = app.execute(request, inference.receipt, grants.withdrawn.id);
  calls.execute = app.execute(request, inference.receipt, grants.main.id);
  return calls;
}

/** Match each saved record with the signed envelope and result retained by public RPC. */
export function checkTransaction(name, saved, result, call) {
  assert.equal(result.status, saved.status, name + " missing or different. Check RPC retention.");
  assert.equal(result.ledger, saved.ledger);
  assert.equal(Number(result.resultXdr.feeCharged), saved.fee);
  const envelope = TransactionBuilder.fromXDR(result.envelopeXdr.toXDR("base64"), Networks.TESTNET);
  assert.equal(hex(envelope.hash()), saved.hash);
  assert.equal(Number(envelope.fee), saved.maxFee);
  assert.equal(envelope.toEnvelope().toXDR().length, saved.signedBytes);
  if (call) assert.equal((envelope.innerTransaction ?? envelope).operations[0].func.toXDR("base64"),
    call.body.value.hostFunction.toXDR("base64"), name + " signed a different call");
  const layers = envelope.innerTransaction ? [envelope, envelope.innerTransaction] : [envelope];
  for (const layer of layers) {
    assert.equal(layer.signatures.length, 1);
    assert.equal(layer.feeSource ?? layer.source, saved.signers[0]);
    assert(Keypair.fromPublicKey(saved.signers[0]).verify(layer.hash(), layer.signatures[0].signature.value), name + " signature");
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2), live = args[0] === "--rpc" && args.shift();
  if (args.length !== 0 && args.length !== 3) throw Error("usage: node validate-review.mjs [--rpc] [RECEIPT PROOFS EVENTS]");
  const root = resolve(import.meta.dirname, "../..");
  const paths = args.length ? args : [root + "/docs/deployments/verified-review-testnet.json",
    root + "/docs/deployments/verified-review-public-proofs.json", root + "/services/indexer/fixtures/verified-review-testnet-events.json"];
  const [run, proofs, capture] = paths.map(path => JSON.parse(readFileSync(path, "utf8")));
  await validateReviewRun(run, proofs, capture);
  let checked = null;
  if (live) {
    const server = new rpc.Server(TESTNET_RPC, { timeout: 30000 });
    assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
    const calls = await reviewCalls(run, proofs);
    checked = 0;
    for (const [name, saved] of Object.entries(run.transactions)) {
      checkTransaction(name, saved, await server.getTransaction(saved.hash), calls[name]);
      checked++;
    }
  }
  console.log(JSON.stringify({ consistent: true, rpcTransactions: checked, proofEquations: "not checked here", liveAuthorization: "unknown" }));
}

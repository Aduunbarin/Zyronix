// Opt-in composite exercise. Fixed Testnet endpoints, fresh disposable accounts, no secret output.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  Address, Contract, Keypair, Networks, Operation, authorizeEntry, nativeToScVal, rpc, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import {
  HorizonClient, TESTNET_RPC, address, buildOperation, decodeHorizonReceipt, hex, horizonContext, horizonKeyDigest,
  horizonNonce, horizonReceiptId, horizonRecordOperation, id, requiresRestoration,
} from "../../dist/sdk/typescript/src/index.js";
import { BlsClient, blsKeyValue } from "../../dist/sdk/typescript/src/bls.js";
import { DelegationClient, decodeGrant, grantId } from "../../dist/sdk/typescript/src/delegation.js";
import { PassportClient, passportId } from "../../dist/sdk/typescript/src/passport.js";
import { ReviewClient, decodeAcceptance, reviewAction, reviewConfigValue } from "../../dist/sdk/typescript/src/review.js";
import { prepareUpload } from "./horizon-upload.mjs";
import { validateReviewRun } from "./validate-review.mjs";

const [mode, destination, cap, ...extra] = process.argv.slice(2);
const limit = Number(cap);
if (mode !== "--testnet" || !destination || extra.length || !Number.isSafeInteger(limit) || limit < 1 || limit > 15_000_000_000) {
  throw Error("usage: node review-testnet.mjs --testnet NEW_PUBLIC_DIRECTORY MAX_STROOPS_PER_TX");
}
const out = resolve(destination);
process.chdir(import.meta.dirname);
const run = (exe, ...args) => execFileSync(exe, args, { encoding: "utf8", maxBuffer: 1024 * 1024 }).trim();
assert.equal(run("git", "status", "--porcelain", "--untracked-files=no", "--", ".", "../../sdk/typescript/src",
  "../../package-lock.json"), "", "Commit runtime sources before recording evidence");
run("git", "ls-files", "--error-unmatch", "review-testnet.mjs", "validate-review.mjs");
const python = process.env.ZYRONIX_VERIFY_PYTHON ?? "python3";
run(python, "-c", "import horizon");
const prover = resolve("target/debug/zyronix-bls-prover");
const prove = (...args) => JSON.parse(run(prover, ...args));
const sha = value => createHash("sha256").update(value).digest("hex");
const release = name => readFileSync("target/wasm32v1-none/release/zyronix_" + name + ".wasm");
const code = {
  issuer: release("bls_experiment"), registry: release("agent_passport"), delegation: release("review_delegation"),
  verifier: readFileSync("target/horizon-release/wasm32v1-none/release/zyronix_bls_experiment.wasm"),
  application: release("verified_review"),
};
const exported = wasm => WebAssembly.Module.exports(new WebAssembly.Module(wasm)).map(entry => entry.name);
assert(exported(code.issuer).includes("certify") && !exported(code.issuer).includes("record"));
assert(exported(code.verifier).includes("record") && !exported(code.verifier).includes("certify"));
assert(exported(code.application).includes("execute"));

// No usable response: a transport failure, a gateway status, or an empty body the SDK cannot parse.
const unavailable = error => (error.isAxiosError && (!error.response || [429, 502, 503, 504].includes(error.response.status))) ||
  (error instanceof TypeError && error.message === "Cannot convert undefined or null to object");
// Only for idempotent reads and simulations.
async function retry(call) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await call();
    } catch (error) {
      const busy = error.code === -32004 && /queue full/i.test(error.message);
      if (attempt >= 7 || !(busy || unavailable(error))) throw error;
      await delay(Math.min(8000, 1000 * 2 ** attempt));
    }
  }
}
// Load-balanced RPC nodes can lag. Reads must reach the last confirmed ledger, and a funded
// account can neither disappear nor return a sequence number that was already used.
let floor = 0;
const sequences = new Map();
async function current(call, ready) {
  for (let attempt = 0; ; attempt++) {
    const value = await retry(call);
    if (ready(value)) return value;
    if (attempt >= 14) throw Error("RPC stayed behind ledger " + floor);
    await delay(2000);
  }
}
class TestnetReader extends rpc.Server {
  getNetwork(...args) { return retry(() => super.getNetwork(...args)); }
  getLatestLedger(...args) { return current(() => super.getLatestLedger(...args), value => value.sequence >= floor); }
  getLedgerEntries(...args) { return current(() => super.getLedgerEntries(...args), value => value.latestLedger >= floor); }
  getTransaction(...args) { return retry(() => super.getTransaction(...args)); }
  simulateTransaction(...args) { return current(() => super.simulateTransaction(...args), value => value.latestLedger >= floor); }
  getAccount(publicKey) {
    const missing = error => {
      if (String(error.message).startsWith("Account not found:")) return null;
      throw error;
    };
    return current(() => super.getAccount(publicKey).catch(missing), account => account &&
      BigInt(account.sequenceNumber()) >= (sequences.get(publicKey) ?? 0n));
  }
}
const server = new TestnetReader(TESTNET_RPC, { timeout: 30000 });
const network = await server.getNetwork();
assert.equal(network.passphrase, Networks.TESTNET);
const latest = async () => (await server.getLatestLedger()).sequence;

const roles = Object.fromEntries(["admin", "benchmarkOwner", "modelOwner", "subject", "controller"].map(name => [name, Keypair.random()]));
const { admin, benchmarkOwner, modelOwner, subject, controller } = roles;
const who = Object.fromEntries(Object.entries(roles).map(([name, key]) => [name, key.publicKey()]));
mkdirSync(out, { mode: 0o700 });
const evidence = {
  version: "zyronix-verified-review-testnet-v1", source: run("git", "rev-parse", "HEAD"), network: network.passphrase,
  protocol: network.protocolVersion, maxFee: limit, roles: who,
  wasm: Object.fromEntries(Object.entries(code).map(([name, wasm]) => [name, { hash: sha(wasm), bytes: wasm.length }])),
  passports: {}, requests: {}, denials: {}, transactions: {}, completed: false,
};
const proofs = { evaluation: { certificates: {} }, inference: { records: {} } };
const write = (name, value) => writeFileSync(join(out, name), JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
const save = () => { write("receipt.json", evidence); write("proofs.json", proofs); };
save();

const fresh = () => hex(randomBytes(32));
const field = value => nativeToScVal(BigInt("0x" + value), { type: "u256" });
const u32 = value => xdr.ScVal.scvU32(value);
const struct = values => scvSortedMap(Object.entries(values).map(([key, val]) =>
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val })));
const native = value => hex(scValToNative(value));

function success(simulation, label) {
  if (rpc.Api.isSimulationError(simulation)) throw Error(label + " simulation failed: " + simulation.error.split("\n")[0]);
  assert(!requiresRestoration(simulation) && simulation.result, label + " needs unavailable state");
  return simulation;
}
const invocation = (kind, value, subInvocations = []) => new xdr.SorobanAuthorizedInvocation({
  function: xdr.SorobanAuthorizedFunction[kind](value), subInvocations });
const callTree = op => invocation("sorobanAuthorizedFunctionTypeContractFn", op.body.value.hostFunction.value);

/** Compare every recorded consent with an independently built tree, then sign the non-source roles. */
async function prepare(name, op, signers, expected = callTree(op)) {
  const [payer] = signers;
  const draft = buildOperation(await server.getAccount(payer.publicKey()), op, Networks.TESTNET);
  const recorded = success(await server.simulateTransaction(draft, undefined, "record"), name);
  if (typeof expected === "function") expected = expected(scValToNative(recorded.result.retval));
  const pending = new Map(signers.map(key => [key.publicKey(), key]));
  assert.equal(recorded.result.auth.length, signers.length, name + " authorization count");
  const auth = [];
  for (const entry of recorded.result.auth) {
    const { credentials } = entry;
    assert.equal(entry.rootInvocation.toXDR("base64"), expected.toXDR("base64"), name + " unexpected authorization tree");
    const own = credentials.type === "sorobanCredentialsSourceAccount";
    const actor = own ? payer.publicKey() : Address.fromScAddress(credentials.value.address).toString();
    assert(pending.has(actor) && own === (actor === payer.publicKey()), name + " unexpected authorizer");
    auth.push(own ? entry : await authorizeEntry(entry, pending.get(actor), recorded.latestLedger + 100, Networks.TESTNET, actor));
    pending.delete(actor);
  }
  const prepared = rpc.assembleTransaction(draft, { ...recorded, result: { ...recorded.result, auth } }).build();
  if (signers.length === 1) return prepared;
  // Address signatures cost extra resources, so measure again with enforcement on.
  const enforced = success(await server.simulateTransaction(prepared, undefined, "enforce"), name + " enforce");
  const final = rpc.assembleTransaction(prepared, enforced).build();
  assert.deepEqual(final.operations[0].auth.map(entry => entry.toXDR("base64")), auth.map(entry => entry.toXDR("base64")));
  return final;
}

async function submit(name, tx, signers, { wrap, status = "SUCCESS" } = {}) {
  const [payer] = signers;
  assert.equal(tx.source, payer.publicKey());
  assert.equal(tx.networkPassphrase, Networks.TESTNET);
  assert.equal(tx.signatures.length, 0);
  assert.equal(tx.operations.length, 1);
  const { resources } = tx.toEnvelope().value.tx.ext.value;
  tx.sign(payer);
  if (wrap) {
    tx = wrap();
    assert.equal(tx.feeSource, payer.publicKey());
    tx.sign(payer);
  }
  assert(BigInt(tx.fee) > 0n && BigInt(tx.fee) <= BigInt(name.startsWith("upload_") ? limit : Math.min(limit, 1_000_000_000)),
    name + " exceeds the fee cap");
  const hash = hex(tx.hash());
  // Resend only this exact signed envelope. Its hash and sequence number can apply at most once.
  for (let attempt = 0; ; attempt++) {
    try {
      const sent = await server.sendTransaction(tx);
      assert.equal(sent.hash, hash);
      if (["PENDING", "DUPLICATE"].includes(sent.status)) break;
      assert.equal(sent.status, "TRY_AGAIN_LATER", name + " submission " + sent.status);
    } catch (error) {
      if (!unavailable(error)) throw error;
    }
    console.error("No submission response for", hash);
    if (attempt >= 4) break;
    // An earlier attempt may already have been applied.
    if ((await server.getTransaction(hash)).status !== "NOT_FOUND") break;
    await delay(2000);
  }
  const result = await server.pollTransaction(hash, { attempts: 24 });
  assert.equal(result.status, status, name + " returned " + result.status);
  floor = Math.max(floor, result.ledger);
  sequences.set(payer.publicKey(), BigInt((tx.innerTransaction ?? tx).sequence));
  evidence.transactions[name] = {
    hash, status, ledger: result.ledger, signers: signers.map(key => key.publicKey()),
    fee: Number(result.resultXdr.feeCharged), maxFee: Number(tx.fee), instructions: resources.instructions,
    writeBytes: resources.writeBytes, signedBytes: tx.toEnvelope().toXDR().length,
  };
  console.error(name, status, hash, result.ledger);
  save();
  return status === "SUCCESS" ? result.returnValue : result;
}
const send = async (name, op, signers, tree) => submit(name, await prepare(name, op, signers, tree), signers);

async function upload(name) {
  const op = Operation.uploadContractWasm({ wasm: code[name] });
  const draft = buildOperation(await server.getAccount(who.admin), op, Networks.TESTNET);
  const simulation = success(await server.simulateTransaction(draft, undefined, "record"), name);
  assert.equal(simulation.result.auth.length, 0);
  const data = simulation.transactionData.build();
  const large = BigInt(data.resourceFee) + BigInt(draft.fee) > 0xffffffffn;
  const { inner, wrap } = large ? prepareUpload(draft, data, limit)
    : { inner: rpc.assembleTransaction(draft, simulation).build() };
  assert.equal(native(await submit("upload_" + name, inner, [admin], { wrap })), evidence.wasm[name].hash);
}

const targets = {};
async function deploy(name, constructorArgs, administered = false) {
  await upload(name);
  const op = Operation.createCustomContract({ wasmHash: Buffer.from(evidence.wasm[name].hash, "hex"),
    address: Address.fromString(who.admin), salt: randomBytes(32), constructorArgs });
  const target = scValToNative(await send("deploy_" + name, op, [admin], predicted => invocation(
    "sorobanAuthorizedFunctionTypeCreateContractV2HostFn", op.body.value.hostFunction.value,
    administered ? [callTree(new Contract(predicted).call("__constructor", ...constructorArgs))] : [])));
  targets[name] = target;
  await new BlsClient(target, who.admin, server).assertIssuer(evidence.wasm[name].hash);
  return target;
}

async function read(target, method, ...args) {
  const draft = buildOperation(await server.getAccount(who.admin), new Contract(target).call(method, ...args), Networks.TESTNET);
  return success(await server.simulateTransaction(draft, undefined, "record"), method).result.retval;
}

async function fund() {
  for (const publicKey of Object.values(who)) {
    // Friendbot funds an address once, so a repeated request after a lost response is harmless.
    // The account read below decides, and also waits for RPC to index the funding ledger.
    for (let attempt = 0; attempt < 4; attempt++) {
      const faucet = await fetch("https://friendbot.stellar.org/?addr=" + publicKey,
        { signal: AbortSignal.timeout(30000), redirect: "error" }).catch(() => null);
      if (faucet?.ok || faucet?.status === 400) break;
      await delay(3000);
    }
    await server.getAccount(publicKey);
  }
}

async function exercise(work) {
  const file = name => join(work, name);
  const secret = (name, value) => { writeFileSync(file(name), JSON.stringify(value), { mode: 0o600 }); return file(name); };
  // One synthetic classifier under two separate commitments and relations. The mapping is a stated trust decision.
  const model = { weights: [1, 2], bias: 1, threshold: 4, model_salt: "01" + fresh().slice(2) };
  const evaluationKey = prove("setup", file("evaluation-key"));
  const evaluationWitness = secret("evaluation", { ...model, benchmark_salt: "02" + fresh().slice(2),
    rows: Array.from({ length: 16 }, (_, i) => ({ features: [0, 0], label: i === 0 })) });
  const committed = prove("commitments", evaluationWitness);
  const inferenceKey = prove("horizon-setup", file("inference-key"));
  function input(positive) {
    const path = secret("inference", { ...model, features: positive ? [1, 2] : [0, 0], input_salt: "03" + fresh().slice(2) });
    return { path, ...prove("horizon-commitments", path) };
  }
  const inferenceModel = input(true).model_commitment;
  proofs.evaluation = { curve: "bls12-381", relation: "atlas16-bls12-381-threshold-v1", key: evaluationKey, certificates: {} };
  proofs.inference = { curve: "bls12-381", relation: "horizon2-bls12-381-inference-v1", key: inferenceKey, records: {} };

  await fund();
  const issuer = await deploy("issuer", [address(who.admin)], true);
  const issuerClient = new BlsClient(issuer, who.admin, server);
  const evaluation = evidence.evaluation = {
    circuitDigest: sha(Buffer.concat([readFileSync("prover/src/lib.rs"), readFileSync("prover/src/atlas.rs")])),
    setupDigest: sha(JSON.stringify(evaluationKey)), minimum: 12, maxAge: 5000,
  };
  evaluation.profile = native(await send("admit_evaluation", issuerClient.admit({
    relation: proofs.evaluation.relation, model_owner: who.modelOwner, benchmark_owner: who.benchmarkOwner,
    ...committed, circuit_digest: evaluation.circuitDigest, setup_digest: evaluation.setupDigest, key: evaluationKey,
  }), [admin, modelOwner, benchmarkOwner]));
  const policy = native(await send("publish_policy", issuerClient.publishPolicy({
    profile: evaluation.profile, minimum: evaluation.minimum, max_age_ledgers: evaluation.maxAge }), [admin]));

  const registry = await deploy("registry", [address(issuer), id(policy)]);
  const pins = { registry, registryWasm: evidence.wasm.registry.hash, issuer, issuerWasm: evidence.wasm.issuer.hash, policy };
  const passports = new PassportClient(pins, who.admin, server);
  const claims = { subject: who.subject, controller: who.controller, model: committed.model_commitment, benchmark: committed.benchmark_commitment };
  async function passport(name) {
    const nonce = fresh();
    const context = await issuerClient.blsContext(evaluation.profile, who.subject, nonce);
    const { curve, relation, ...claim } = prove("prove", file("evaluation-key"), evaluationWitness, context, String(evaluation.minimum));
    const vector = { curve: "bls12-381", relation, key: evaluationKey, evaluation: claim };
    writeFileSync(file("vector"), JSON.stringify(vector));
    assert.equal(JSON.parse(run(python, "verify.py", file("vector"), proofs.evaluation.relation)).valid, true);
    proofs.evaluation.certificates[name] = claim;
    const certificate = native(await send("certify_" + name,
      issuerClient.blsCertify(evaluation.profile, who.subject, nonce, vector, relation), [subject]));
    const expiresAt = await latest() + 2000;
    const reference = await passportId(registry, who.subject, certificate);
    assert.equal(native(await send("passport_" + name, passports.issue(claims, certificate, expiresAt),
      [subject, controller, modelOwner])), reference);
    assert.equal(await passports.authorized(reference, claims), true);
    evidence.passports[name] = { id: reference, certificate, nonce, expiresAt };
    save();
    return evidence.passports[name];
  }
  const first = await passport("first");
  const second = await passport("second");

  const delegation = await deploy("delegation", [address(registry), address(issuer), id(policy)]);
  const delegationTrust = { ...pins, target: delegation, targetWasm: evidence.wasm.delegation.hash };
  const grants = new DelegationClient(delegationTrust, who.admin, server);
  const verifier = await deploy("verifier", [address(who.admin)], true);
  const horizon = new Contract(verifier);
  const inference = evidence.inference = {
    circuitDigest: sha(readFileSync("prover/src/horizon.rs")), setupDigest: sha(JSON.stringify(inferenceKey)),
    keyDigest: await horizonKeyDigest(inferenceKey), maxAge: 1000,
  };
  inference.profile = native(await send("admit_inference", horizon.call("admit", struct({
    model_commitment: field(inferenceModel), key: blsKeyValue(inferenceKey), circuit_digest: id(inference.circuitDigest),
    setup_digest: id(inference.setupDigest), max_age_ledgers: u32(inference.maxAge) })), [admin]));
  const horizonTrust = { network: Networks.TESTNET, verifier, verifierWasm: evidence.wasm.verifier.hash,
    keyDigest: inference.keyDigest, profile: inference.profile, model: inferenceModel };

  const pin = (target, name) => ({ address: target, wasm: evidence.wasm[name].hash });
  const config = {
    verifier: pin(verifier, "verifier"), delegation: pin(delegation, "delegation"), registry: pin(registry, "registry"),
    issuer: pin(issuer, "issuer"), policy, controller: who.controller, evaluation_model: committed.model_commitment,
    benchmark: committed.benchmark_commitment, inference_model: inferenceModel, profile: inference.profile,
  };
  const application = await deploy("application", [reviewConfigValue(config)]);
  const trust = evidence.trust = { application, applicationWasm: evidence.wasm.application.hash, config };
  const app = new ReviewClient(trust, who.subject, server);
  await app.assertBinding();
  save();

  async function state(item) {
    const states = {
      inference: decodeHorizonReceipt(await read(verifier, "receipt", id(item.inference.receipt))),
      grants: {}, acceptance: decodeAcceptance(await read(application, "receipt", id(item.action))),
    };
    for (const [name, grant] of Object.entries(item.grants)) {
      states.grants[name] = decodeGrant(await read(delegation, "get", id(grant.id)));
    }
    return states;
  }
  async function grant(name, item, pass, label = "main") {
    const scope = { ...claims, passport: pass.id, action: item.action, nonce: fresh(), expires_at: pass.expiresAt };
    const reference = await grantId(delegationTrust, scope);
    assert.equal(native(await send("grant_" + name, grants.grant(scope), [controller])), reference);
    item.grants[label] = { id: reference, nonce: scope.nonce, expiresAt: scope.expires_at };
  }
  /** Application request first, then an inference and grant that both name its action. */
  async function request(name, pass, { positive = true, lifetime = 900 } = {}) {
    const { path, input_commitment } = input(positive);
    const wanted = { subject: who.subject, passport: pass.id, content: fresh(), request_id: fresh(), input: input_commitment };
    const action = name === "accepted" ? await app.action(wanted) : await reviewAction(trust, wanted);
    const expiresAt = await latest() + lifetime;
    const decision = { subject: who.subject, input: input_commitment, action, expiresAt, nonce: horizonNonce(expiresAt) };
    const context = await horizonContext(horizonTrust, decision);
    const vector = prove("horizon-prove", file("inference-key"), path, context);
    assert.equal(vector.inference.output, positive ? 1 : 0);
    writeFileSync(file("vector"), JSON.stringify(vector));
    assert.equal(JSON.parse(run(python, "horizon.py", "verify", file("vector"))).valid, true);
    proofs.inference.records[name] = vector.inference;
    const receipt = await horizonReceiptId(inference.profile, decision);
    const item = evidence.requests[name] = { request: wanted, action, passport: pass === first ? "first" : "second",
      inference: { nonce: decision.nonce, expiresAt, receipt, output: vector.inference.output }, grants: {} };
    assert.equal(native(await send("record_" + name, await horizonRecordOperation(horizonTrust, decision, vector), [subject])), receipt);
    await grant(name, item, pass);
    item.before = await state(item);
    save();
    return item;
  }
  const execute = (item, label = "main") => app.execute(item.request, item.inference.receipt, item.grants[label].id);
  const consent = (item, label = "main") => app.consent(item.request, item.inference.receipt, item.grants[label].id);

  /** A rejected simulation is never submitted. Compare state on both sides of it. */
  async function denied(name, item, op, contractError, payer = subject) {
    const before = await state(item);
    const draft = buildOperation(await server.getAccount(payer.publicKey()), op, Networks.TESTNET);
    const simulation = await server.simulateTransaction(draft, undefined, "record");
    assert(rpc.Api.isSimulationError(simulation), name + " unexpectedly accepted");
    assert(simulation.error.split("\n")[0].includes("Error(Contract, #" + contractError + ")"), name + " " + simulation.error.split("\n")[0]);
    item.after = await state(item);
    assert.deepEqual(item.after, before, name + " changed state");
    evidence.denials[name] = { action: item.action, contractError, simulationLedger: simulation.latestLedger };
    console.error("Rejected simulation", name, contractError);
    save();
  }

  const zero = await request("zero", first, { positive: false });
  const direct = await request("direct", first);
  const expired = await request("expired", first, { lifetime: 40 });
  const accepted = await request("accepted", first);
  const reference = accepted.inference.receipt;
  await denied("zero_output", zero, execute(zero), 5);
  await denied("changed_content", accepted, app.execute({ ...accepted.request, content: fresh() }, reference, accepted.grants.main.id), 5);
  await denied("changed_subject", accepted, app.execute({ ...accepted.request, subject: who.controller }, reference, accepted.grants.main.id), 5, controller);
  await denied("substituted_inference", accepted, app.execute(accepted.request, direct.inference.receipt, accepted.grants.main.id), 5);
  await denied("substituted_grant", accepted, app.execute(accepted.request, reference, direct.grants.main.id), 6);

  // The payer cannot stand in for the subject, even with a genuine signature of its own.
  {
    const before = await state(accepted);
    const draft = buildOperation(await server.getAccount(who.controller), execute(accepted), Networks.TESTNET);
    const recorded = success(await server.simulateTransaction(draft, undefined, "record"), "wrong signer");
    assert.equal(recorded.result.auth.length, 1);
    const forged = await authorizeEntry(recorded.result.auth[0], controller, recorded.latestLedger + 100, Networks.TESTNET, who.subject);
    const tx = rpc.assembleTransaction(draft, { ...recorded, result: { ...recorded.result, auth: [forged] } }).build();
    const rejected = await server.simulateTransaction(tx, undefined, "enforce");
    assert(rpc.Api.isSimulationError(rejected), "Wrong signer accepted");
    assert.match(rejected.error.split("\n")[0], /Error\(Auth,/);
    assert.deepEqual(await state(accepted), before);
    evidence.denials.wrong_signer = { action: accepted.action, signer: who.controller, simulationLedger: rejected.latestLedger };
    save();
  }

  // Signed atomicity: the subject's transaction is valid when prepared. The controller then withdraws
  // the grant on ledger, so consume succeeds inside the call and submit fails. Everything must roll back.
  await grant("withdrawn", accepted, first, "withdrawn");
  const overtaken = await prepare("execute_rolled_back", execute(accepted, "withdrawn"), [subject], await consent(accepted, "withdrawn"));
  await send("grant_revoke", grants.revoke(accepted.grants.withdrawn.id, who.controller), [controller]);
  const beforeFailure = await state(accepted);
  assert.equal(beforeFailure.grants.withdrawn.revoked, true);
  const failure = await submit("execute_rolled_back", overtaken, [subject], { status: "FAILED" });
  const outcome = failure.resultXdr.result.value[0].value.value;
  evidence.rollback = { result: outcome.type, contractEvents: (failure.events?.contractEventsXdr ?? []).flat().length };
  assert.equal(evidence.rollback.contractEvents, 0);
  evidence.rollback.state = await state(accepted);
  assert.deepEqual(evidence.rollback.state, beforeFailure);
  assert.equal(evidence.rollback.state.inference.consumed, false);
  assert.equal(evidence.rollback.state.acceptance, null);
  await denied("withdrawn_grant", accepted, execute(accepted, "withdrawn"), 8);

  // The same inference succeeds with the grant that is still live.
  const returned = await submit("execute", await prepare("execute", execute(accepted), [subject], await consent(accepted)), [subject]);
  assert.equal(native(returned), accepted.action);
  await denied("replay", accepted, execute(accepted), 4);
  assert.deepEqual(accepted.after.acceptance, { request: accepted.request, inference: reference,
    grant: accepted.grants.main.id, accepted_at: evidence.transactions.execute.ledger });
  assert.equal(accepted.after.inference.consumed && accepted.after.grants.main.consumed, true);
  assert.equal(accepted.after.grants.withdrawn.consumed, false);
  assert.deepEqual(await app.receipt(accepted.request), accepted.after.acceptance);

  // Spending a dependency directly must not look like an application acceptance.
  const horizonClient = new HorizonClient(horizonTrust, who.subject, server);
  await submit("consume_direct", await horizonClient.consume({ subject: who.subject, nonce: direct.inference.nonce,
    action: direct.action, input: direct.request.input, expiresAt: direct.inference.expiresAt }, limit), [subject]);
  await denied("spent_inference", direct, execute(direct), 7);
  assert.equal(direct.after.acceptance, null);
  assert.equal(direct.after.grants.main.consumed, false);

  const deadline = Date.now() + 420_000;
  while (await latest() < expired.inference.expiresAt) {
    if (Date.now() >= deadline) throw Error("Timed out awaiting inference expiry");
    await delay(3000);
  }
  await denied("expired_inference", expired, execute(expired), 7);

  // Each control is executable immediately before its credential is invalidated.
  const control = async item => { await prepare("control", execute(item), [subject], await consent(item)); };
  const passportCase = await request("passport_revoked", first);
  await control(passportCase);
  await send("revoke_passport", passports.revoke(first.id, who.controller), [controller]);
  await denied("passport_revoked", passportCase, execute(passportCase), 8);
  const disabledCase = await request("inference_profile_disabled", second);
  const certificateCase = await request("certificate_revoked", second);
  await control(certificateCase);
  await control(disabledCase);
  await send("revoke_certificate", issuerClient.blsRevoke(second.certificate), [admin]);
  await denied("certificate_revoked", certificateCase, execute(certificateCase), 8);
  await send("disable_inference", horizon.call("disable", id(inference.profile)), [admin]);
  await denied("inference_profile_disabled", disabledCase, execute(disabledCase), 7);
  await send("disable_evaluation", issuerClient.blsDisable(evaluation.profile), [admin]);
  assert.equal(await issuerClient.profileActive(evaluation.profile), false);
  assert.deepEqual(decodeAcceptance(await read(application, "receipt", id(accepted.action))), accepted.after.acceptance);
}

/** Raw public events in the shape the indexer replays. */
async function capture() {
  const contracts = [evidence.trust.application, ...["verifier", "delegation", "registry", "issuer"].map(name => evidence.trust.config[name].address)];
  const ledgers = Object.values(evidence.transactions).map(tx => tx.ledger);
  const last = Math.max(...ledgers), events = [];
  const filters = [{ type: "contract", contractIds: contracts }];
  let cursor;
  for (let page = 0; page < 50; page++) {
    const params = cursor ? { filters, pagination: { cursor, limit: 100 } }
      : { startLedger: Math.min(...ledgers), filters, pagination: { limit: 100 } };
    let reply;
    for (let attempt = 0; !reply; attempt++) {
      try {
        reply = await (await fetch(TESTNET_RPC, { method: "POST", headers: { "content-type": "application/json" }, redirect: "error",
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getEvents", params }), signal: AbortSignal.timeout(30000) })).json();
      } catch (error) {
        if (attempt >= 7) throw error;
        await delay(3000);
      }
    }
    const { result, error } = reply;
    if (error) throw Error("getEvents " + error.message);
    events.push(...result.events);
    if (!result.events.length || !result.cursor || result.cursor === cursor) break;
    cursor = result.cursor;
  }
  write("events.json", { source: "Stellar Testnet RPC getEvents", contracts, events: events.filter(event => event.ledger <= last)
    .map(({ id, type, contractId, topic, value, ledger, txHash }) => ({ id, type, contractId, topic, value, ledger, txHash })) });
}

/** An aborted run must not leave an active development profile behind its lost administrator key. */
async function abandon() {
  const { evaluation, inference, transactions } = evidence, pending = [];
  if (evaluation?.profile && !transactions.disable_evaluation) pending.push(["abandon_evaluation", targets.issuer, evaluation.profile]);
  if (inference?.profile && !transactions.disable_inference) pending.push(["abandon_inference", targets.verifier, inference.profile]);
  for (const [name, target, profile] of pending) {
    try {
      await send(name, new Contract(target).call("disable", id(profile)), [admin]);
    } catch (error) {
      console.error(name, "failed. Never trust profile", profile, "on", target, "-", error.message);
    }
  }
}

const work = mkdtempSync(join(tmpdir(), "zyronix-review-"));
try {
  await exercise(work);
  await capture();
  evidence.completed = true;
  await validateReviewRun(evidence, proofs, JSON.parse(readFileSync(join(out, "events.json"), "utf8")));
  save();
  console.error("Completed", evidence.trust.application);
} catch (error) {
  await abandon();
  throw error;
} finally {
  rmSync(work, { recursive: true, force: true });
}

// Opt-in exercise only. Fixed endpoints and fresh disposable accounts. No secret output.
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  Address, Contract, Keypair, Networks, Operation, nativeToScVal, rpc, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import {
  HorizonClient, HORIZON_RELATION, TESTNET_RPC, address, buildOperation, hex, id,
  horizonContext, horizonKeyDigest, horizonNonce, horizonReceiptId, horizonRecordOperation, requiresRestoration,
} from "../../dist/sdk/typescript/src/index.js";
import { BlsClient, blsKeyValue } from "../../dist/sdk/typescript/src/bls.js";
import { prepareUpload } from "./horizon-upload.mjs";
import { validateHorizonRun } from "./validate-horizon.mjs";

const [mode, destination, cap, ...extra] = process.argv.slice(2);
const limit = Number(cap);
if (mode !== "--testnet" || !destination || extra.length || !Number.isSafeInteger(limit) || limit < 1 || limit > 15_000_000_000) {
  throw Error("usage: node horizon-testnet.mjs --testnet NEW_PUBLIC_RECEIPT MAX_STROOPS_PER_TX");
}
process.chdir(import.meta.dirname);
const run = (exe, ...args) => execFileSync(exe, args, {encoding:"utf8", maxBuffer:1024*1024}).trim();
const source = run("git", "rev-parse", "HEAD");
assert.equal(run("git", "status", "--porcelain", "--", "src", "prover", "Cargo.toml", "Cargo.lock",
  "horizon-testnet.mjs", "horizon-upload.mjs", "validate-horizon.mjs", "horizon.py", "verify.py", "../../scripts/horizon-testnet.sh",
  "../../sdk/typescript/src", "../../package-lock.json"), "", "Commit runtime sources before recording evidence");
const python = process.env.ZYRONIX_VERIFY_PYTHON ?? "python3";
run(python, "-c", "import horizon");
const prover = resolve("target/debug/zyronix-bls-prover");
const wasm = readFileSync("target/horizon-release/wasm32v1-none/release/zyronix_bls_experiment.wasm");
const exports = WebAssembly.Module.exports(new WebAssembly.Module(wasm)).map(e => e.name);
for (const method of ["request_context","record","consume","receipt","admit","disable"]) assert(exports.includes(method));
assert(!exports.includes("certify"));
const sha = value => createHash("sha256").update(value).digest("hex");
const wasmHash = sha(wasm);
// Only repeat transport failures for idempotent reads and simulations.
// Propagate contract denials and never repeat a transaction submission.
async function readRpc(call) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await call();
    } catch (error) {
      const busy = error.code === -32004 && /queue full/i.test(error.message);
      const transient = error.isAxiosError &&
        (!error.response || [429, 502, 503, 504].includes(error.response.status));
      if (attempt >= 7 || !(busy || transient)) throw error;
      await delay(Math.min(8000, 1000 * (2 ** attempt)));
    }
  }
}
class TestnetReader extends rpc.Server {
  getNetwork(...args) { return readRpc(() => super.getNetwork(...args)); }
  getLatestLedger(...args) { return readRpc(() => super.getLatestLedger(...args)); }
  getLedgerEntries(...args) { return readRpc(() => super.getLedgerEntries(...args)); }
  getTransaction(...args) { return readRpc(() => super.getTransaction(...args)); }
  simulateTransaction(...args) { return readRpc(() => super.simulateTransaction(...args)); }
}
const server = new TestnetReader(TESTNET_RPC, {timeout: 30000});
const network = await server.getNetwork();
assert.equal(network.passphrase, Networks.TESTNET);
const admin = Keypair.random(), actor = Keypair.random();
const subject = actor.publicKey();
const evidence = {
  version:"zyronix-horizon-testnet-v1", relation:HORIZON_RELATION, source, network:network.passphrase,
  protocol:network.protocolVersion, wasmHash, wasmBytes:wasm.length, maxFee:limit,
  admin:admin.publicKey(), subject, transactions:{}, requests:{}, denials:{}, completed:false,
};
const save = () => writeFileSync(destination, JSON.stringify(evidence, null, 2)+"\n", {mode:0o600});
writeFileSync(destination, "{}\n", {mode:0o600, flag:"wx"});
save();

async function account(signer) {
  const result = await server.getAccount(signer.publicKey());
  assert.equal(result.accountId(), signer.publicKey());
  return result;
}

async function submit(name, tx, signer, wrap) {
  assert.equal(tx.source, signer.publicKey());
  assert.equal(tx.networkPassphrase, Networks.TESTNET);
  assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
  assert.equal(tx.signatures.length,0);
  assert.equal(tx.operations.length,1);
  assert(BigInt(tx.fee) > 0n && BigInt(tx.fee) <= BigInt(name === "upload" ? limit : Math.min(limit, 1_000_000_000)), name+" exceeds fee cap");
  const resources = tx.toEnvelope().value.tx.ext.value.resources;
  tx.sign(signer);
  if (wrap) {
    tx = wrap();
    assert.equal(tx.feeSource, signer.publicKey());
    assert(BigInt(tx.fee) <= BigInt(limit));
    tx.sign(signer);
  }
  const hash = hex(tx.hash());
  try {
    const sent = await server.sendTransaction(tx);
    assert.equal(sent.hash, hash);
    assert(["PENDING","DUPLICATE"].includes(sent.status), name+" submission "+sent.status);
  } catch (error) {
    if (!error.isAxiosError) throw error;
    console.error("Submission response unavailable. Checking exact hash", hash);
  }
  const result = await server.pollTransaction(hash, {attempts:24});
  assert.equal(result.status, rpc.Api.GetTransactionStatus.SUCCESS, name+" failed");
  evidence.transactions[name] = {
    hash, ledger:result.ledger, fee:Number(result.resultXdr.feeCharged), maxFee:Number(tx.fee),
    instructions:resources.instructions, writeBytes:resources.writeBytes, signedBytes:tx.toEnvelope().toXDR().length,
  };
  console.log(name, hash, result.ledger);
  save();
  return result.returnValue;
}

async function administer(name, op) {
  const draft = buildOperation(await account(admin),op,Networks.TESTNET);
  const sim = await server.simulateTransaction(draft, undefined, "record");
  if (rpc.Api.isSimulationError(sim)) throw Error(name+" simulation failed: "+sim.error.split("\n")[0]);
  assert(!requiresRestoration(sim));
  const auth = sim.result.auth;
  const host = op.body.value.hostFunction;
  if (name === "upload") {
    assert.equal(auth.length, 0);
  } else {
    assert.equal(auth.length, 1);
    assert.equal(auth[0].credentials.type, "sorobanCredentialsSourceAccount");
    const root = auth[0].rootInvocation;
    assert.equal(root.function.value.toXDR("base64"), host.value.toXDR("base64"));
    if (name === "deploy") {
      assert.equal(root.function.type, "sorobanAuthorizedFunctionTypeCreateContractV2HostFn");
      assert.equal(root.subInvocations.length, 1);
      const [child] = root.subInvocations;
      const target = new Contract(scValToNative(sim.result.retval));
      const expected = target.call("__constructor", address(admin.publicKey()));
      assert.equal(child.function.type, "sorobanAuthorizedFunctionTypeContractFn");
      assert.equal(child.function.value.toXDR("base64"), expected.body.value.hostFunction.value.toXDR("base64"));
      assert.equal(child.subInvocations.length, 0);
    } else {
      assert.equal(root.function.type, "sorobanAuthorizedFunctionTypeContractFn");
      assert.equal(root.subInvocations.length, 0);
    }
  }
  const data = sim.transactionData.build();
  if (name === "upload" && BigInt(data.resourceFee) + BigInt(draft.fee) > 0xffffffffn) {
    assert.equal(auth.length, 0);
    const {inner, wrap} = prepareUpload(draft, data, limit);
    return submit(name, inner, admin, wrap);
  }
  return submit(name,rpc.assembleTransaction(draft,sim).build(),admin);
}

const fresh = () => hex(randomBytes(32));
const field = h => nativeToScVal(BigInt("0x"+h),{type:"u256"});
const struct = values => scvSortedMap(Object.entries(values).map(([k,val]) =>
  new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val})));
const latest = async () => (await server.getLatestLedger()).sequence;

async function exercise(work) {
  const keyPath = join(work,"setup"), witnessPath = join(work,"private"), proofPath = join(work,"vector");
  const modelSalt = "01"+fresh().slice(2);
  const prove = (...args) => JSON.parse(run(prover,...args));
  const key = prove("horizon-setup", keyPath);
  function commitments(output) {
    writeFileSync(witnessPath,JSON.stringify({weights:[4,5],bias:1,threshold:10,features:[1,output],
      model_salt:modelSalt,input_salt:"02"+fresh().slice(2)}),{mode:0o600});
    return prove("horizon-commitments", witnessPath);
  }
  const model = commitments(1).model_commitment;
  for (const signer of [admin,actor]) {
    const faucet = await fetch("https://friendbot.stellar.org/?addr="+signer.publicKey(),
      {signal:AbortSignal.timeout(30000), redirect:"error"});
    if (!faucet.ok) throw Error("Testnet faucet returned "+faucet.status);
    await faucet.json();
    // Friendbot can confirm before the selected RPC has indexed the funding ledger.
    // Retry only the read, never funding, signing or submission.
    for (let attempt = 0; ; attempt++) {
      try {
        await account(signer);
        break;
      } catch (error) {
        if (attempt >= 14 || !String(error.message).startsWith("Account not found:")) throw error;
        await delay(2000);
      }
    }
  }

  const uploaded = await administer("upload", Operation.uploadContractWasm({wasm}));
  assert.equal(hex(scValToNative(uploaded)),wasmHash);
  const verifier = scValToNative(await administer("deploy",Operation.createCustomContract({
    wasmHash:Buffer.from(wasmHash,"hex"), address:Address.fromString(admin.publicKey()),
    salt:randomBytes(32), constructorArgs:[address(admin.publicKey())],
  })));
  const checkExecutable = () => new BlsClient(verifier,subject,server).assertIssuer(wasmHash);
  await checkExecutable();
  const contract = new Contract(verifier);
  evidence.circuitDigest = sha(readFileSync("prover/src/horizon.rs"));
  evidence.setupDigest = sha(JSON.stringify(key));
  const profile = hex(scValToNative(await administer("admit",contract.call("admit",struct({
    model_commitment:field(model), key:blsKeyValue(key), circuit_digest:id(evidence.circuitDigest),
    setup_digest:id(evidence.setupDigest),max_age_ledgers:xdr.ScVal.scvU32(1000),
  })))));
  const trust = {network:Networks.TESTNET, verifier, verifierWasm:wasmHash, keyDigest:await horizonKeyDigest(key), profile, model};
  evidence.trust = trust;
  save();
  const client = new HorizonClient(trust,subject,server);

  async function prepare(name, output = 1, expired = false) {
    const {input_commitment:input, model_commitment} = commitments(output);
    assert.equal(model_commitment,model);
    const expiresAt = await latest() + (expired ? 0 : 900);
    const request = {subject, input, expiresAt, nonce:horizonNonce(expiresAt), action:fresh()};
    const context = await horizonContext(trust,request);
    const receipt = await horizonReceiptId(profile,request);
    const start = performance.now();
    const vector = prove("horizon-prove",keyPath,witnessPath,context);
    const proofMs = Math.round(performance.now()-start);
    assert.equal(vector.inference.output,output);
    writeFileSync(proofPath,JSON.stringify(vector),{mode:0o600});
    assert.equal(JSON.parse(run(python,"horizon.py","verify",proofPath)).valid,true);
    const op = await horizonRecordOperation(trust,request,vector);
    assert.equal(await client.receipt(request),null);
    const item = {request, context, receipt, output, proofMs, proofHash:sha(JSON.stringify(vector))};
    evidence.requests[name] = item;
    save();
    return {item,vector,op};
  }

  async function record(name, output = 1) {
    const data = await prepare(name,output);
    const {item,vector} = data;
    const tx = await client.record(item.request,vector,limit);
    const result = await submit("record_"+name,tx,actor);
    assert.equal(hex(scValToNative(result)),item.receipt);
    item.before = await client.receipt(item.request);
    assert.deepEqual(item.before,{...item.request,profile,model,issuedAt:evidence.transactions["record_"+name].ledger,
      output,consumed:false});
    save();
    return data;
  }

  async function denied(name, item, op, code, signer=actor) {
    const before = await client.receipt(item.request);
    const draft = buildOperation(await account(signer),op,Networks.TESTNET);
    const sim = await server.simulateTransaction(draft,undefined,"record");
    assert(rpc.Api.isSimulationError(sim),name+" unexpectedly simulated successfully");
    assert(sim.error.includes("Error(Contract, #"+code+")"), name+" unexpected error: "+sim.error.split("\n")[0]);
    assert.equal(sim.latestLedger >= item.request.expiresAt,name === "expired");
    item.after = await client.receipt(item.request);
    assert.deepEqual(item.after,before);
    evidence.denials[name] = {receipt:item.receipt,simulationLedger:sim.latestLedger,contractError:code};
    console.log("Rejected simulation",name,code);
    save();
  }

  const consume = (item, who=subject, action=item.request.action) =>
    contract.call("consume",id(item.receipt),address(who),id(action));
  const {item:accepted} = await record("accepted");
  await submit("consume",await client.consume(accepted.request,limit),actor);
  accepted.after = await client.receipt(accepted.request);
  assert.deepEqual(accepted.after,{...accepted.before,consumed:true});
  await denied("replay",accepted,consume(accepted),4);

  const duplicate = await record("duplicate");
  await denied("duplicate",duplicate.item,duplicate.op,2);
  const {item:wrongAction} = await record("wrong_action");
  await denied("wrong_action",wrongAction,consume(wrongAction,subject,fresh()),4);
  const {item:wrongSubject} = await record("wrong_subject");
  await denied("wrong_subject",wrongSubject,consume(wrongSubject,admin.publicKey()),4,admin);
  const {item:zero} = await record("zero",0);
  await denied("zero",zero,consume(zero),4);
  const expired = await prepare("expired",1,true);
  await denied("expired",expired.item,expired.op,3);

  const swapped = await prepare("wrong_request");
  const otherInput = commitments(1).input_commitment;
  await assert.rejects(client.record({...swapped.item.request,input:otherInput},swapped.vector,limit),{code:"REQUEST"});
  const args = [...swapped.op.body.value.hostFunction.value.args];
  args[4] = field(otherInput);
  await denied("wrong_request",swapped.item,contract.call("record",...args),5);

  const {item:disabled} = await record("disabled");
  // A valid control before disablement distinguishes a policy denial from an already spent receipt.
  await client.consume(disabled.request,limit);
  await checkExecutable();
  await administer("disable",contract.call("disable",id(profile)));
  await denied("disabled",disabled,consume(disabled),4);
  evidence.completed = true;
  await validateHorizonRun(evidence);
  save();
}

const work = mkdtempSync(join(tmpdir(),"zyronix-horizon-"));
try {
  await exercise(work);
} finally {
  rmSync(work,{recursive:true,force:true});
}

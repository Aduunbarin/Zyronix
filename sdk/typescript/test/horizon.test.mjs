import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  Account, Address, Keypair, Networks, SorobanDataBuilder, nativeToScVal, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import {
  HorizonClient, address, decodeHorizonReceipt, hex, horizonContext, horizonKeyDigest,
  horizonNonce, horizonReceiptId, horizonRecordOperation, id,
} from "../../../dist/sdk/typescript/src/index.js";

const fixture = JSON.parse(readFileSync(new URL("fixtures/horizon-sdk.json", import.meta.url)));
const {subject, verifier, profile, model, keyDigest, cases} = fixture;
const trust = {network: Networks.TESTNET, verifier, verifierWasm: "11".repeat(32), profile, keyDigest, model};
const request = ({nonce, action, input}) => ({subject, nonce, action, input, expiresAt: 110});
const [negative, positive] = cases;
const r = request(positive);
const digest = "33".repeat(32);
const u256 = value => nativeToScVal(BigInt("0x" + value), {type: "u256"});

test("Rust contract vectors reproduce the exact context, fingerprint, receipt ID and record arguments", async () => {
  for (const [output, data] of cases.entries()) {
    const req = request(data);
    assert.equal(await horizonKeyDigest(data.vector.key), keyDigest);
    assert.equal(await horizonContext(trust, req), data.vector.inference.context);
    assert.equal(await horizonReceiptId(profile, req), data.receipt);
    const op = await horizonRecordOperation(trust, req, data.vector);
    const fn = op.body.value.hostFunction.value;
    assert.equal(Address.fromScAddress(fn.contractAddress).toString(), verifier);
    assert.equal(fn.functionName.toString(), "record");
    const args = fn.args.map(scValToNative);
    assert.deepEqual([hex(args[0]), args[1], hex(args[2]), hex(args[3]), args[4], args[5], args[6], hex(args[7].a)],
      [profile, subject, req.nonce, req.action, BigInt("0x"+req.input), output,
       BigInt("0x"+data.vector.inference.evidence), data.vector.inference.proof.a]);
  }
});

test("requests use a big-endian exclusive deadline and fresh entropy", async () => {
  const nonce = horizonNonce(0x01020304);
  assert.equal(nonce.slice(0, 8), "01020304");
  assert.notEqual(nonce, horizonNonce(0x01020304));
  for (const bad of [0, -1, 1.5, 2**32, NaN]) assert.throws(() => horizonNonce(bad));
  for (const override of [{nonce:"0000006e"+"00".repeat(28)}, {expiresAt:111}, {input:"ff".repeat(32)},
    {action:"00".repeat(32)}, {subject:verifier}, {action:digest.toUpperCase().replace("3","A")}]) {
    await assert.rejects(horizonContext(trust, {...r, ...override}));
  }
});

test("offline preflight rejects swapped statements, invalid encodings and altered pins", async () => {
  const vector = positive.vector;
  for (const override of [{action:digest}, {subject:Keypair.random().publicKey()}, {input:negative.input},
    {nonce:negative.nonce}]) {
    await assert.rejects(horizonRecordOperation(trust, {...r,...override}, vector));
  }
  for (const override of [{network:Networks.PUBLIC}, {model:digest}, {keyDigest:digest}, {profile:digest}]) {
    await assert.rejects(horizonRecordOperation({...trust, ...override}, r, vector));
  }
  for (const value of [{...vector,relation:"bls-reference-exact-v1"}, {...vector, extra:true}, negative.vector,
    {...vector,key:{...vector.key,ic:[]}}, ...[{context:digest}, {output:2}, {output:true},
      {evidence:"ff".repeat(32)}, {proof:{...vector.inference.proof,a:"00".repeat(96)}}]
      .map(change => ({...vector,inference:{...vector.inference,...change}}))]) {
    await assert.rejects(horizonRecordOperation(trust, r, value));
  }
});

function receipt(data, fields = {}) {
  return scvSortedMap(Object.entries({
    profile:id(profile), subject:address(subject), model_commitment:u256(model), input_commitment:u256(data.input),
    output:xdr.ScVal.scvU32(data.vector.inference.output), nonce:id(data.nonce), action:id(data.action),
    issued_at:xdr.ScVal.scvU32(100), expires_at:xdr.ScVal.scvU32(110), consumed:xdr.ScVal.scvBool(false), ...fields,
  }).map(([key,val]) => new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(key),val})));
}

test("strict receipt decoder rejects malformed and inconsistent state", () => {
  assert.equal(decodeHorizonReceipt(xdr.ScVal.scvVoid()), null);
  for (const override of [{extra:id(digest)}, {output:xdr.ScVal.scvU32(2)}, {issued_at:xdr.ScVal.scvU32(110)},
    {expires_at:xdr.ScVal.scvU32(111)}, {profile:xdr.ScVal.scvBytes(new Uint8Array(4))}, {subject:address(verifier)},
    {consumed:xdr.ScVal.scvU32(1)}, {consumed:xdr.ScVal.scvBool(true)}]) {
    assert.throws(() => decodeHorizonReceipt(receipt(negative, override)));
  }
});

// Synthetic RPC transport. The native contract and Python tests verify the real proofs.
function client(data = positive, options = {}) {
  const server = {
    getNetwork:async () => ({passphrase:options.network ?? Networks.TESTNET}),
    getAccount:async () => new Account(options.source ?? subject, "42"),
    getLedgerEntries:async key => {
      const k = key.value;
      const executable = xdr.ContractExecutable.contractExecutableWasm(Buffer.from(options.wasm ?? trust.verifierWasm, "hex"));
      const val = xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({executable,storage:null}));
      const entry = new xdr.ContractDataEntry({ext:xdr.ExtensionPoint.v0(),contract:k.contract,key:k.key,durability:k.durability,val});
      return {latestLedger:100,entries:[{key,liveUntilLedgerSeq:200,val:xdr.LedgerEntryData.contractData(entry)}]};
    },
    simulateTransaction:async tx => {
      const call = tx.operations[0].func.invokeContract;
      const method = call.functionName.toString();
      let retval;
      const auth = [];
      if (method === "request_context") retval = u256(options.context ?? data.vector.inference.context);
      else if (method === "receipt") retval = options.missing ? xdr.ScVal.scvVoid() : receipt(data, options.fields);
      else {
        if (options.error) return {error:"contract denied",latestLedger:100};
        assert.ok(method === "record" || method === "consume");
        const rootInvocation = new xdr.SorobanAuthorizedInvocation({
          function:xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
            options.altered ? new xdr.InvokeContractArgs({...call, functionName:"unrelated"}) : call),
          subInvocations:[],
        });
        const credentials = xdr.SorobanCredentials.sorobanCredentialsSourceAccount();
        if (!options.noAuth) auth.push(new xdr.SorobanAuthorizationEntry({credentials, rootInvocation}));
        if (options.duplicate) auth.push(auth[0]);
        retval = method === "record" ? id(options.id ?? data.receipt) : xdr.ScVal.scvVoid();
      }
      const transactionData = new SorobanDataBuilder().setResourceFee(400);
      return {_parsed:true, latestLedger:options.at ?? 100, transactionData, minResourceFee:"400", result:{retval,auth},
        ...(options.restore ? {restorePreamble:{transactionData,minResourceFee:"1"}} : {})};
    },
    sendTransaction:() => assert.fail("no submission"),
  };
  return new HorizonClient(trust,subject,server);
}

test("simulations return unsigned, fee-capped source-only transactions and distinguish history from permission", async () => {
  for (const data of cases) {
    const c = client(data);
    const req = request(data);
    const tx = await c.record(req, data.vector, 500);
    assert.equal(tx.signatures.length, 0);
    assert.equal(tx.fee, "500");
    assert.equal(tx.operations[0].auth.length, 1);
    assert.equal((await c.receipt(req)).output, data.vector.inference.output);
  }
  const tx = await client().consume(r,500);
  assert.equal(tx.signatures.length, 0);
  const call = tx.operations[0].func.invokeContract;
  assert.equal(call.functionName.toString(),"consume");
  assert.equal(hex(scValToNative(call.args[0])),positive.receipt);
  await assert.rejects(client(negative).consume(request(negative),500),{code:"DENIED"});
  for (const options of [{missing:true},{fields:{consumed:xdr.ScVal.scvBool(true)}},{at:110}]) {
    const c = client(positive,options);
    await c.receipt(r);
    await assert.rejects(c.consume(r,500));
  }
});

test("simulation fails closed for unexpected auth, wrong verifier, receipt mismatch, restoration and fees", async () => {
  for (const [options, code] of [
    [{network:Networks.PUBLIC},"PIN"], [{wasm:digest},"PIN"], [{context:digest},"PIN"],
    [{at:110},"DEADLINE"], [{restore:true},"RESTORE"], [{altered:true},"AUTH"],
    [{noAuth:true},"AUTH"], [{duplicate:true},"AUTH"], [{source:Keypair.random().publicKey()},"AUTH"],
    [{id:digest},"SIMULATION"], [{error:true},"SIMULATION"],
  ]) {
    await assert.rejects(client(positive,options).record(r,positive.vector,500),{code});
  }
  for (const fields of [{action:id(digest)}, {nonce:id(negative.nonce)}, {input_commitment:u256(negative.input)}]) {
    await assert.rejects(client(positive,{fields}).consume(r,500), {code:"RECEIPT"});
  }
  await assert.rejects(client().consume(r,499), {code:"FEE"});
});

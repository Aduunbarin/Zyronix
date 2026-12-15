import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { Address, Keypair, Networks, SorobanDataBuilder, StrKey, scValToNative, scvSortedMap, xdr } from "@stellar/stellar-sdk";
import { DelegationClient, scopeValue, grantId, decodeGrant } from "../../../dist/sdk/typescript/src/delegation.js";
import { BLS_FR } from "../../../dist/sdk/typescript/src/bls.js";

const vector = JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/delegation-v1.json", import.meta.url)));
const decode = h => xdr.ScVal.fromXDR(h, "hex");
const hex = b => Buffer.from(b).toString("hex");
const field = n => n.toString(16).padStart(64, "0");
const binding = scValToNative(decode(vector.binding_xdr));
const raw = scValToNative(decode(vector.scope_xdr));
const scope = {...raw, passport:hex(raw.passport), action:hex(raw.action), nonce:hex(raw.nonce), model:field(raw.model), benchmark:field(raw.benchmark)};
const trust = {target:scValToNative(decode(vector.target_xdr)),registry:binding.registry,issuer:binding.issuer,policy:hex(binding.policy),
  targetWasm:"11".repeat(32), registryWasm:"22".repeat(32), issuerWasm:"33".repeat(32)};
const source=Keypair.random().publicKey();
const account=Keypair.random().publicKey();
const other=StrKey.encodeContract(Buffer.alloc(32,99));
const digest="aa".repeat(32);
const map = entries => scvSortedMap(Object.entries(entries).map(([k,val])=>new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val})));
const record = (s=scopeValue(scope), issued=100, flags={})=>map({
  scope:s,issued_at:xdr.ScVal.scvU32(issued),consumed:flags.consumed??xdr.ScVal.scvBool(false),revoked:xdr.ScVal.scvBool(false)
});
const invoke=op=>op.body.value.hostFunction.value;

test("compiled Soroban grant ID and scope XDR reproduce in TypeScript",async()=>{
  assert.equal(scopeValue(scope).toXDR("hex"),vector.scope_xdr);
  assert.equal(await grantId(trust,scope),vector.grant);
  for(const pin of [{...trust,target:other},{...trust,registry:other},{...trust,issuer:other},{...trust,policy:digest}]){
    assert.notEqual(await grantId(pin,scope),vector.grant);
  }
  for(const change of [{subject:account},{controller:account},{passport:digest},{action:digest},{nonce:digest},{model:"00".repeat(32)},{benchmark:"00".repeat(32)},{expires_at:110}]){
    assert.notEqual(await grantId(trust,{...scope,...change}),vector.grant);
  }
});

test("unsigned operations are fixed to the review target and ABI",()=>{
  const client=new DelegationClient(trust,source);
  const grant=invoke(client.grant(scope));
  assert.equal(Address.fromScAddress(grant.contractAddress).toString(),trust.target);
  assert.equal(grant.functionName.toString(),"grant");
  assert.equal(grant.args[0].toXDR("hex"),vector.scope_xdr);
  const submit=invoke(client.submit(vector.grant,scope.subject,scope.action));
  assert.equal(submit.functionName.toString(),"submit");
  assert.deepEqual(submit.args.map(scValToNative),[Uint8Array.from(Buffer.from(vector.grant,"hex")),scope.subject,raw.action]);
  assert.equal(invoke(client.revoke(vector.grant,scope.controller)).functionName.toString(),"revoke");
  for(const change of [{action:"00".repeat(32)},{nonce:"00".repeat(32)},{model:BLS_FR.toString(16)},{expires_at:0},{passport:digest.toUpperCase()},{controller:"bad"}]){
    assert.throws(()=>client.grant({...scope,...change}));
  }
  assert.throws(()=>new DelegationClient({...trust,target:trust.registry},source),/Distinct/);
});

test("strict nested grant XDR and lifetime decoding",()=>{
  assert.deepEqual(decodeGrant(record()),{scope,issued_at:100,consumed:false,revoked:false});
  assert.equal(decodeGrant(xdr.ScVal.scvVoid()),null);
  assert.throws(()=>decodeGrant(record(scopeValue(scope),scope.expires_at)),/lifetime/);
  assert.throws(()=>decodeGrant(record(scopeValue(scope),100,{consumed:xdr.ScVal.scvU32(0)})),/field/);
  const malformed=scopeValue(scope);
  const bad=xdr.ScVal.scvMap(malformed.value.map(entry=>entry.key.sym.toString()==="expires_at"?
    new xdr.ScMapEntry({key:entry.key,val:xdr.ScVal.scvI32(scope.expires_at)}):entry));
  assert.throws(()=>decodeGrant(record(bad)),/field/);
});

function fixture(options={}){
  const calls=[];
  return {calls,getNetwork:async()=>({passphrase:options.network??Networks.TESTNET}),
    getLedgerEntries:async key=>{
      const k=key.value;
      const address=Address.fromScAddress(k.contract).toString();
      const expected=address===trust.target?trust.targetWasm:address===trust.registry?trust.registryWasm:trust.issuerWasm;
      const value=new xdr.ContractDataEntry({ext:xdr.ExtensionPoint.v0(),contract:k.contract,key:k.key,durability:k.durability,
        val:xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({executable:xdr.ContractExecutable.contractExecutableWasm(Buffer.from(options.badWasm===address?digest:expected,"hex")),storage:null}))});
      return {latestLedger:100,entries:[{key,liveUntilLedgerSeq:options.archived===address?99:200,val:xdr.LedgerEntryData.contractData(value)}]};
    },
    simulateTransaction:async tx=>{
      const fn=tx.operations[0].func.invokeContract;
      const contract=Address.fromScAddress(fn.contractAddress).toString(),method=fn.functionName.toString();
      calls.push([contract,method]);
      let retval;
      if(method==="binding" && contract===trust.registry) retval=map({issuer:Address.fromString(trust.issuer).toScVal(),policy:xdr.ScVal.scvBytes(Buffer.from(trust.policy,"hex"))});
      else if(method==="binding") retval=options.badBinding?map({issuer:Address.fromString(other).toScVal(),policy:xdr.ScVal.scvBytes(Buffer.from(trust.policy,"hex")),registry:Address.fromString(trust.registry).toScVal()}):decode(vector.binding_xdr);
      else if(method==="get") retval=options.absent?xdr.ScVal.scvVoid():record(options.badRecord?scopeValue({...scope,nonce:digest}):scopeValue(scope));
      else assert.fail("Unexpected simulation");
      const {resources,resourceFee}=new SorobanDataBuilder().build();
      return {transactionData:new SorobanDataBuilder(new xdr.SorobanTransactionData({resources,resourceFee,
        ext:xdr.SorobanTransactionDataExt.resourceExt(new xdr.SorobanResourcesExtV0({archivedSorobanEntries:options.restore&&method==="get"?[0]:[]}))})),result:{retval,auth:[]}};
    },sendTransaction:()=>assert.fail("SDK does not submit")};
}

test("historical reads pin all three contracts, binding, record ID and reject archival",async()=>{
  const api=fixture(),client=new DelegationClient(trust,source,api);
  assert.deepEqual(await client.get(vector.grant),{scope,issued_at:100,consumed:false,revoked:false});
  assert.deepEqual(api.calls,[[trust.registry,"binding"],[trust.target,"binding"],[trust.target,"get"]]);
  assert.equal(await new DelegationClient(trust,source,fixture({absent:true})).get(vector.grant),null);
  for(const options of [{network:Networks.PUBLIC},{badWasm:trust.target},{badWasm:trust.registry},{badWasm:trust.issuer},{archived:trust.target},{badBinding:true},{badRecord:true},{restore:true}]){
    await assert.rejects(new DelegationClient(trust,source,fixture(options)).get(vector.grant));
  }
});

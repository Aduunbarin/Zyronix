import { test } from "node:test";
import assert from "node:assert/strict";
import { Address, Keypair, Networks, SorobanDataBuilder, StrKey, nativeToScVal, scValToNative, scvSortedMap, xdr } from "@stellar/stellar-sdk";
import { PassportClient, passportId, decodePassport } from "../../../dist/sdk/typescript/src/passport.js";
import { BLS_FR } from "../../../dist/sdk/typescript/src/bls.js";
const account = n => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(n)).publicKey();
const contract = n => StrKey.encodeContract(new Uint8Array(32).fill(n));
const bytes = s => Uint8Array.from(Buffer.from(s,"hex"));
const hash = n => n.repeat(64);
const expected = {subject:account(1),controller:account(2),model:hash("1"),benchmark:hash("2")};
const trust = {registry:contract(3),registryWasm:hash("a"),issuer:contract(4),issuerWasm:hash("b"),policy:hash("c")};
const certificate=hash("d"),profile=hash("e");
const passport=await passportId(trust.registry,expected.subject,certificate);
const record={...expected,certificate,profile,issued_at:100,expires_at:120,revoked:false};
const nativeRecord={...record,certificate:bytes(certificate),profile:bytes(profile),model:BigInt("0x"+expected.model),benchmark:BigInt("0x"+expected.benchmark)};
const invoke = op => op.body.invokeHostFunctionOp.hostFunction.invokeContract;
const map = entries => scvSortedMap(Object.entries(entries).map(([k,val])=>new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val})));
const encoded = (r=nativeRecord) => map({
 subject:nativeToScVal(r.subject,{type:"address"}),controller:nativeToScVal(r.controller,{type:"address"}),
 certificate:xdr.ScVal.scvBytes(r.certificate),profile:xdr.ScVal.scvBytes(r.profile),
 model:nativeToScVal(r.model,{type:"u256"}),benchmark:nativeToScVal(r.benchmark,{type:"u256"}),
 issued_at:xdr.ScVal.scvU32(r.issued_at),expires_at:xdr.ScVal.scvU32(r.expires_at),revoked:xdr.ScVal.scvBool(r.revoked)
});
function fixture(options={}) {
 const calls=[];
 const api={
  calls,
  getNetwork:async()=>({passphrase:options.network??Networks.TESTNET}),
  getLedgerEntries:async key=>{
   const requested=key.value;
   const address=requested.contract;
   const isRegistry=address.toXDR("base64")===Address.fromString(trust.registry).toScAddress().toXDR("base64");
   const data = new xdr.ContractDataEntry({
    ext: xdr.ExtensionPoint.v0(),
    contract: options.wrongLedgerContract ? Address.fromString(contract(5)).toScAddress() : requested.contract,
    key: options.wrongLedgerKey ? xdr.ScVal.scvSymbol("other") : requested.key,
    durability: options.wrongDurability ? xdr.ContractDataDurability.temporary : requested.durability,
    val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
     executable: xdr.ContractExecutable.contractExecutableWasm(bytes(options.wrongWasm ? hash("f") : isRegistry ? trust.registryWasm : trust.issuerWasm)),
     storage: null,
    })),
   });
   return {latestLedger: options.latestLedger ?? 110, entries: options.missing ? [] : [{
    key, liveUntilLedgerSeq: options.liveUntilLedgerSeq ?? (options.archived ? 109 : 150),
    val: xdr.LedgerEntryData.contractData(data),
   }]};
  },
  async simulateTransaction(tx){
   const method=tx.operations[0].func.invokeContract.functionName.toString();
   calls.push(method);
   let retval;
   if(method==="binding") retval=options.bindingResult??map({issuer:nativeToScVal(options.wrongIssuer?contract(5):trust.issuer,{type:"address"}),policy:xdr.ScVal.scvBytes(bytes(options.wrongPolicy?hash("f"):trust.policy))});
   else if(method==="get") retval=options.getResult??(options.absent?xdr.ScVal.scvVoid():encoded(options.record??nativeRecord));
   else if(method==="authorized") retval=options.invalidBoolean?xdr.ScVal.scvU32(1):xdr.ScVal.scvBool(options.permitted??true);
   else assert.fail("Unexpected simulation: "+method);
   const {resources,resourceFee}=new SorobanDataBuilder().build();
   return {transactionData:new SorobanDataBuilder(new xdr.SorobanTransactionData({
    resources,resourceFee,ext:xdr.SorobanTransactionDataExt.resourceExt(new xdr.SorobanResourcesExtV0({archivedSorobanEntries:options.restoreMethod===method?[0]:[]}))
   })),result:{retval,auth:[]}};
  },
  sendTransaction:()=>assert.fail("SDK never submits"),
 };
 return api;
}
test("passport ID binds registry, subject and certificate; unsigned builders preserve ABI order",async()=>{
 assert.match(passport,/^[0-9a-f]{64}$/);
 assert.notEqual(passport,await passportId(contract(5),expected.subject,certificate));
 assert.notEqual(passport,await passportId(trust.registry,expected.controller,certificate));
 assert.notEqual(passport,await passportId(trust.registry,expected.subject,profile));
 const client=new PassportClient(trust,expected.subject);
 const issue=invoke(client.issue(expected,certificate,120));
 assert.equal(issue.functionName.toString(),"issue");
 assert.deepEqual(issue.args.map(scValToNative),[expected.subject,expected.controller,bytes(certificate),BigInt("0x"+expected.model),BigInt("0x"+expected.benchmark),120]);
 assert.deepEqual(invoke(client.revoke(passport,expected.controller)).args.map(scValToNative),[bytes(passport),expected.controller]);
 assert.throws(()=>client.issue({...expected,model:BLS_FR.toString(16)},certificate,120),/Noncanonical/);
 assert.throws(()=>client.issue({...expected,model:expected.model+"\n"},certificate,120),/canonical/);
 assert.throws(()=>client.issue(expected,certificate,0),/positive ledger/);
 assert.throws(()=>client.issue(expected,"AA".repeat(32),120),/canonical/);
 assert.throws(()=>new PassportClient({...trust,registry:trust.issuer},expected.subject),/distinct/);
});
test("passport decoding refuses malformed records and noncanonical scalars",()=>{
 assert.deepEqual(decodePassport(nativeRecord),record);
 for(const v of [{...nativeRecord,revoked:"false"},{...nativeRecord,expires_at:100},{...nativeRecord,model:BLS_FR},{...nativeRecord,certificate:new Uint8Array(31)},{...nativeRecord,subject:"invalid"}]) assert.throws(()=>decodePassport(v));
});
test("live checks pin registry, issuer and policy before authorization",async()=>{
 const api=fixture(),client=new PassportClient(trust,expected.subject,api);
 assert.deepEqual(await client.get(passport),record);
 assert.equal(await client.authorized(passport,expected),true);
 assert.deepEqual(api.calls,["binding","get","binding","get","authorized"]);
 for(const options of [{network:Networks.PUBLIC},{missing:true},{archived:true},{wrongWasm:true},{wrongIssuer:true},{wrongPolicy:true},{restoreMethod:"binding"},{restoreMethod:"get"},{restoreMethod:"authorized"},{invalidBoolean:true},{record:{...nativeRecord,certificate:bytes(profile)}}]){
  const bad=new PassportClient(trust,expected.subject,fixture(options));
  await assert.rejects(bad.authorized(passport,expected));
 }
});
test("revocation, wrong expected identity and live denial fail closed",async()=>{
 for(const [options,identity] of [[{permitted:false},expected],[{record:{...nativeRecord,revoked:true}},expected],[{}, {...expected,controller:account(5)}],[{}, {...expected,model:hash("3")}]]){
  const api=fixture(options),client=new PassportClient(trust,expected.subject,api);
  assert.equal(await client.authorized(passport,identity),false);
  if(options.permitted!==false)assert.ok(!api.calls.includes("authorized"));
 }
});

test("passport reads reject malformed XDR that decodes to superficially valid native values", async () => {
 const good = encoded();
 const replace = (field, val) => xdr.ScVal.scvMap(good.value.map(entry =>
  entry.key.sym.toString() === field ? new xdr.ScMapEntry({key: entry.key, val}) : entry));
 for (const getResult of [
  replace("subject", xdr.ScVal.scvString(expected.subject)),
  replace("issued_at", xdr.ScVal.scvI32(record.issued_at)),
  replace("model", nativeToScVal(nativeRecord.model, {type: "i256"})),
  xdr.ScVal.scvMap([...good.value, good.value[0]]),
 ]) {
  const client = new PassportClient(trust, expected.subject, fixture({getResult}));
  await assert.rejects(client.authorized(passport, expected), /Invalid passport response/);
 }
 const bindingResult = map({issuer: xdr.ScVal.scvString(trust.issuer), policy: xdr.ScVal.scvBytes(bytes(trust.policy))});
 await assert.rejects(
  new PassportClient(trust, expected.subject, fixture({bindingResult})).assertBinding(),
  /Invalid passport response/,
 );
});

test("passport pins reject incoherent contract data and invalid ledger lifetimes", async () => {
 for (const options of [
  {wrongLedgerContract: true}, {wrongLedgerKey: true}, {wrongDurability: true},
  {latestLedger: 0}, {latestLedger: 0x100000000}, {liveUntilLedgerSeq: 0},
  {liveUntilLedgerSeq: 150.5}, {liveUntilLedgerSeq: 0x100000000},
 ]) {
  const client = new PassportClient(trust, expected.subject, fixture(options));
  await assert.rejects(client.authorized(passport, expected), /WASM unavailable, archived or mismatched/);
 }
});

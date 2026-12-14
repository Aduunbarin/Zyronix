import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import {
  Account, Address, Contract, Keypair, Networks, StrKey, TransactionBuilder, SorobanDataBuilder,
  buildAuthorizationEntryPreimage, scValToNative, xdr,
} from "@stellar/stellar-sdk";
import { signRecordedRoles, sendWithRoles } from "../../../experiments/bls12-381/passport-auth.mjs";

const payer=Keypair.random(), subject=Keypair.random(), controller=Keypair.random(), owner=Keypair.random();
const roles=[subject,controller,owner];
const contract=new Contract(StrKey.encodeContract(Buffer.alloc(32,8)));
const op=contract.call("issue",Address.fromString(subject.publicKey()).toScVal());
const invocation=op.body.value.hostFunction.value;
const root=(call=invocation,subInvocations=[])=>new xdr.SorobanAuthorizedInvocation({
  function:xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call),subInvocations,
});
function entry(key,nonce,rootInvocation=root(),source=false) {
  return new xdr.SorobanAuthorizationEntry({
    credentials:source ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount() :
      xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
        address:Address.fromString(key.publicKey()).toScAddress(),nonce:BigInt(nonce),
        signatureExpirationLedger:0,signature:xdr.ScVal.scvVoid(),
      })),
    rootInvocation,
  });
}
const recorded=()=>roles.map((role,i)=>entry(role,i+1));
const draft=()=>new TransactionBuilder(new Account(payer.publicKey(),"42"),{
  fee:"100",networkPassphrase:Networks.TESTNET,
}).addOperation(op).setTimeout(180).build();

test("distinct roles receive genuine signatures bound to the invocation, network and expiry",async()=>{
  const input=recorded();
  const signed=await signRecordedRoles(op,input,payer,roles,100);
  assert.deepEqual(signed.map(x=>x.address),roles.map(x=>x.publicKey()));
  for(const [i,{entry:e}] of signed.entries()) {
    const v=e.credentials.value;
    assert.equal(v.signatureExpirationLedger,200);
    const [signature]=scValToNative(v.signature);
    const payload=createHash("sha256").update(buildAuthorizationEntryPreimage(e,200,Networks.TESTNET).toXDR()).digest();
    assert(roles[i].verify(payload,signature.signature));
    const different=createHash("sha256").update(buildAuthorizationEntryPreimage(e,200,Networks.PUBLIC).toXDR()).digest();
    assert(!roles[i].verify(different,signature.signature));
    assert.equal(input[i].credentials.value.signature.type,"scvVoid");
  }
  const sourceEntries=await signRecordedRoles(op,[entry(payer,0,root(),true)],payer,[payer],100);
  assert.equal(sourceEntries[0].entry.credentials.type,"sorobanCredentialsSourceAccount");
});

test("unexpected role, missing/duplicate role, nested invocation and expiry are refused before signing",async()=>{
  const list=recorded();
  for(const invalid of [
    list.slice(1),
    [list[0],list[0],list[2]],
    [list[0],list[1],entry(Keypair.random(),3)],
    [list[0],list[1],entry(owner,3,root(new xdr.InvokeContractArgs({...invocation,functionName:"other"})))],
    [list[0],list[1],entry(owner,3,root(invocation,[root()]))],
  ]) await assert.rejects(signRecordedRoles(op,invalid,payer,roles,100),/Unexpected|duplicate/);
  await assert.rejects(signRecordedRoles(op,list,payer,roles,0xffffffff),/ledger/);
});

test("role transaction enforces each omitted signature and submits only the complete signed envelope",async()=>{
  const calls=[];
  const retval=xdr.ScVal.scvBytes(Buffer.alloc(32,7));
  const ok=auth=>({_parsed:true,latestLedger:100,minResourceFee:"400",
    transactionData:new SorobanDataBuilder().setResourceFee(400),result:{retval,auth}});
  const server={
    getNetwork:async()=>({passphrase:Networks.TESTNET}),
    simulateTransaction:async(tx,_leeway,mode)=>{
      calls.push({mode,auth:tx.operations[0].auth?.length??0});
      if(mode==="record")return ok(recorded());
      if(tx.operations[0].auth.length<3)return {_parsed:true,latestLedger:100,error:"HostError: Error(Auth, InvalidAction)"};
      return ok([]);
    },
    sendTransaction:async tx=>{
      assert.equal(tx.operations[0].auth.length,3);
      assert.equal(tx.signatures.length,1);
      assert.equal(tx.source,payer.publicKey());
      calls.push({mode:"submit",auth:3});
      return {status:"PENDING",hash:"ab".repeat(32)};
    },
    pollTransaction:async()=>({status:"SUCCESS",ledger:101,returnValue:retval,resultXdr:{feeCharged:450n}}),
  };
  const receipt={transactions:{}};
  assert.equal(await sendWithRoles({server,payer,draft:draft(),operation:op,roles,omitRoles:true,
    name:"synthetic",receipt,save(){}}),retval);
  assert.deepEqual(calls,[{mode:"record",auth:0},...Array(3).fill({mode:"enforce",auth:2}),
    {mode:"enforce",auth:3},{mode:"submit",auth:3}]);
  assert.equal(Object.keys(receipt.denials).length,3);
  assert.equal(receipt.transactions.synthetic.charged_fee_stroops,"450");
});

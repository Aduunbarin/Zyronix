// Synthetic Testnet lifecycle with five distinct ephemeral accounts:
// administrator/payer, benchmark owner, subject, controller, model owner.
import assert from "node:assert/strict";
import { randomBytes, createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { Address, Contract, Operation, rpc, scValToNative, nativeToScVal, xdr, scvSortedMap } from "@stellar/stellar-sdk";
import { PassportClient, passportId } from "../../dist/sdk/typescript/src/passport.js";

const hex = b => Buffer.from(b).toString("hex");
const bytes = h => xdr.ScVal.scvBytes(Buffer.from(h,"hex"));
const addr = a => Address.fromString(a).toScVal();
const field = h => nativeToScVal(BigInt("0x"+h),{type:"u256"});
const struct = o => scvSortedMap(Object.entries(o).map(([k,v]) => new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val:v})));
const proofValue = p => struct({a:bytes(p.a),b:bytes(p.b),c:bytes(p.c)});
const valueHex = v => hex(scValToNative(v));

export async function exercisePassport({ server, source, roles, receipt, commitments, issuer, send, sendMulti, simulate, read, prove, save, work, passportWasm, delegationWasm, recovery = false }) {
  const subject=roles.subject.publicKey(), controller=roles.controller.publicKey(), owner=roles.modelOwner.publicKey();
  const benchmarkOwner=roles.benchmarkOwner.publicKey();
  assert.equal(new Set([source,subject,controller,owner,benchmarkOwner]).size,5);
  const { model_commitment:model, benchmark_commitment:benchmark }=commitments;
  const expected={subject,controller,model,benchmark};
  receipt.roles={payer:source,benchmark_owner:benchmarkOwner,subject,controller,model_owner:owner};
  receipt.denials={};
  receipt.issuer=receipt.contract;
  receipt.issuer_wasm_sha256=receipt.wasm_sha256;
  receipt.issuer_wasm_bytes=receipt.wasm_bytes;
  receipt.model=model; receipt.benchmark=benchmark;
  const profile=await read(issuer,"profile",bytes(receipt.profile));
  assert.equal(profile.model_owner,owner);
  assert.equal(profile.benchmark_owner,benchmarkOwner);
  assert.equal(profile.model_commitment,BigInt("0x"+model));
  assert.equal(profile.benchmark_commitment,BigInt("0x"+benchmark));

  receipt.policy=valueHex(await send("publish_policy",issuer.call("publish_policy",struct({
    profile:bytes(receipt.profile),minimum:xdr.ScVal.scvU32(12),max_age_ledgers:xdr.ScVal.scvU32(5000),
  }))));
  save();
  const registryHash=createHash("sha256").update(passportWasm).digest();
  assert.equal(valueHex(await send("passport_upload",Operation.uploadContractWasm({wasm:passportWasm}))),hex(registryHash));
  const registry=scValToNative(await send("passport_deploy",Operation.createCustomContract({
    wasmHash:registryHash,address:Address.fromString(source),constructorArgs:[addr(receipt.issuer),bytes(receipt.policy)],
  })));
  receipt.registry=registry;
  receipt.registry_wasm_sha256=hex(registryHash);
  receipt.registry_wasm_bytes=passportWasm.length;
  const trust={registry,registryWasm:hex(registryHash),issuer:receipt.issuer,issuerWasm:receipt.issuer_wasm_sha256,policy:receipt.policy};
  const client=new PassportClient(trust,source,server);
  await client.assertBinding();
  const registryContract=new Contract(registry);
  save();

  async function deny(name,op,pattern) {
    const result=await simulate(op,"record");
    assert(rpc.Api.isSimulationError(result),name+" unexpectedly accepted");
    assert.match(result.error,pattern);
    receipt.denials[name]={simulation_ledger:result.latestLedger,error:result.error.split("\n")[0]};
    save();
  }

  async function certificate(name) {
    const nonce=hex(randomBytes(32));
    const context=(await read(issuer,"context",bytes(receipt.profile),addr(subject),bytes(nonce))).toString(16).padStart(64,"0");
    const vector=prove(context);
    // These two files are public proof packages; witness/setup files are never exported.
    writeFileSync(resolve(work,"vector-"+name+".json"),JSON.stringify(vector,null,2)+"\n",{mode:0o600});
    const e=vector.evaluation;
    const op=issuer.call("certify",bytes(receipt.profile),addr(subject),xdr.ScVal.scvU32(12),
      field(e.evidence),bytes(nonce),proofValue(e.proof));
    const id=valueHex(await sendMulti("certify_"+name,op,[roles.subject]));
    const stored=await read(issuer,"certificate",bytes(id));
    assert.equal(stored.subject,subject);assert.equal(hex(stored.profile),receipt.profile);
    assert.equal(stored.metric,12);assert.equal(stored.revoked,false);
    return {id,nonce,issued_at:stored.issued_at};
  }

  async function issue(name,cert,negativeRoles) {
    const expiry=(await server.getLatestLedger()).sequence+1000;
    assert(expiry-1<=cert.issued_at+5000);
    const pid=await passportId(registry,subject,cert.id);
    assert.equal(await client.get(pid),null);
    if(negativeRoles) {
      await deny("invalid_expiry",client.issue(expected,cert.id,1),/Error\(Contract, #4\)/);
      const otherModel=model==="00".repeat(32)?"00".repeat(31)+"01":"00".repeat(32);
      await deny("wrong_model",client.issue({...expected,model:otherModel},cert.id,expiry),/Error\(Contract, #2\)/);
    }
    const issued=valueHex(await sendMulti("passport_issue_"+name,client.issue(expected,cert.id,expiry),
      [roles.subject,roles.controller,roles.modelOwner],negativeRoles));
    assert.equal(issued,pid);
    const record=await client.get(pid);
    assert(record);assert.deepEqual(record,{...expected,certificate:cert.id,profile:receipt.profile,
      issued_at:receipt.transactions["passport_issue_"+name].ledger,expires_at:expiry,revoked:false});
    assert.equal(await client.authorized(pid,expected),true);
    // Direct ABI check confirms the contract itself, not only SDK prefiltering.
    const live=async (subjectArg,controllerArg,modelArg,benchmarkArg) => read(registryContract,"authorized",
      bytes(pid),addr(subjectArg),addr(controllerArg),field(modelArg),field(benchmarkArg));
    assert.equal(await live(subject,controller,model,benchmark),true);
    assert.equal(await live(subject,source,model,benchmark),false);
    assert.equal(await live(source,controller,model,benchmark),false);
    if(negativeRoles) await deny("duplicate_passport",client.issue(expected,cert.id,expiry),/Error\(Contract, #3\)/);
    return {id:pid,certificate:cert.id,nonce:cert.nonce,record,authorized_before:true};
  }

  const delegation = delegationWasm && await (await import("./delegation-testnet.mjs")).deployDelegation({
    delegationWasm, trust, expected, server, source, receipt, send, sendMulti, read, deny, save, roles,
  });
  const first=await issue("first",await certificate("first"),true);
  receipt.first=first;save();
  if (delegation && !recovery) await delegation.consume(first);
  const passportGrant = delegation && await delegation.grant("passport", first);
  await deny("unrelated_revoker",client.revoke(first.id,source),/Error\(Contract, #2\)/);
  await sendMulti("passport_revoke",client.revoke(first.id,controller),[roles.controller]);
  assert.deepEqual(await client.get(first.id),{...first.record,revoked:true});
  assert.equal(await client.authorized(first.id,expected),false);
  if (delegation) await delegation.denied("passport_revoked", passportGrant);
  receipt.first.revoked_record=await client.get(first.id);
  receipt.first.authorized_after_revocation=false;
  save();

  const second=await issue("second",await certificate("second"),false);
  assert.notEqual(second.id,first.id);
  receipt.second=second;save();
  const certificateGrant = delegation && await delegation.grant("certificate", second);
  await send("issuer_revoke",issuer.call("revoke",bytes(second.certificate)));
  assert.deepEqual(await client.get(second.id),second.record); // local passport flag unchanged
  assert.equal(await client.authorized(second.id,expected),false);
  receipt.second.authorized_after_issuer_revocation=false;
  receipt.second.record_after_issuer_revocation=await client.get(second.id);
  if (delegation) {
    assert.equal((await read(issuer,"certificate",bytes(second.certificate))).revoked,true);
    await delegation.denied("certificate_revoked", certificateGrant);
    const third = await issue("third",await certificate("third"),false);
    receipt.third = third;
    if (recovery) {
      assert.equal(receipt.network, "local-testnet-emulation");
      // Keep the passport behind consumed, withdrawn and expired grants otherwise valid.
      await delegation.consume(third);
      await delegation.grant("control", third);
    } else {
      const profileGrant = await delegation.grant("profile", third);
      assert.equal(await read(issuer,"profile_active",bytes(receipt.profile)),true);
      await send("disable_profile",issuer.call("disable",bytes(receipt.profile)));
      assert.equal(await read(issuer,"profile_active",bytes(receipt.profile)),false);
      assert.equal((await read(issuer,"certificate",bytes(third.certificate))).revoked,false);
      assert.deepEqual(await client.get(third.id),third.record);
      assert.equal(await client.authorized(third.id,expected),false);
      third.authorized_after_disable = false;
      await delegation.denied("profile_disabled", profileGrant);
    }
  }
  // Receipt selector for the registry's persistent first passport, not the issuer.
  receipt.contract=registry;
  receipt.wasm_sha256=hex(registryHash);receipt.wasm_bytes=passportWasm.length;
  receipt.passport=first.id;receipt.certificate=first.certificate;
  save();
}

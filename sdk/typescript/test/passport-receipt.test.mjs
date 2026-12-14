import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { Address, Networks, StrKey, xdr } from "@stellar/stellar-sdk";
import { admissionValue, policyValue, blsVerifyArgs } from "../../../dist/sdk/typescript/src/bls.js";
import { passportId } from "../../../dist/sdk/typescript/src/passport.js";

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const r = read("../../../docs/deployments/agent-passport-testnet.json");
const vectors = ["first", "second"].map(name => read(`../../../tools/verify/fixtures/bls-passport-testnet/${name}.json`));
const sha = b => createHash("sha256").update(b).digest("hex");
const id = h => xdr.ScVal.scvBytes(Buffer.from(h,"hex"));
const addr = a => Address.fromString(a).toScVal();
const tuple = (tag,...args) => sha(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(tag),...args]).toXDR());
const expectedRelation = "atlas16-bls12-381-threshold-v1";

test("recorded passport Testnet fixture independently reconstructs admission, policy, contexts and IDs", async () => {
  assert.equal(r.completed,true); assert.equal(r.network,"testnet");
  assert.equal(r.scope,"synthetic_development_setup"); assert.equal(r.exercise,"agent_passport_v1");
  assert.equal(r.relation,expectedRelation);
  const { payer, benchmark_owner, model_owner, subject, controller } = r.roles;
  assert.equal(new Set(Object.values(r.roles)).size,5);
  assert.ok(Object.values(r.roles).every(a=>StrKey.isValidEd25519PublicKey(a)));
  assert.ok(StrKey.isValidContract(r.registry) && StrKey.isValidContract(r.issuer));
  assert.notEqual(r.registry,r.issuer);
  assert.equal(r.contract,r.registry); assert.equal(r.wasm_sha256,r.registry_wasm_sha256);
  assert.equal(r.source,payer);
  assert.equal(r.profile,tuple("ZPROFV2",admissionValue({
    relation:expectedRelation,model_owner,benchmark_owner,model_commitment:r.model,
    benchmark_commitment:r.benchmark,circuit_digest:r.circuit_digest,setup_digest:r.setup_digest,key:vectors[0].key,
  })));
  assert.equal(r.policy,tuple("ZPOLV2",policyValue({profile:r.profile,minimum:12,max_age_ledgers:5000})));
  for(const [i,name] of ["first","second"].entries()){
    const v=vectors[i], p=r[name];
    blsVerifyArgs(v,expectedRelation); // structural preflight only; CI independently verifies proof math
    assert.equal(sha(JSON.stringify(v.key)),r.setup_digest);
    assert.equal(v.evaluation.minimum_correct,12);
    assert.equal(v.evaluation.model_commitment,r.model);
    assert.equal(v.evaluation.benchmark_commitment,r.benchmark);
    const context=tuple("ZYRONIX2",id(sha(Networks.TESTNET)),addr(r.issuer),id(r.profile),addr(subject),id(p.nonce));
    assert.equal(v.evaluation.context,"00"+context.slice(2));
    assert.equal(p.certificate,tuple("ZCERTV2",id(r.profile),addr(subject),id(p.nonce)));
    assert.equal(p.id,await passportId(r.registry,subject,p.certificate));
    assert.deepEqual(p.record,{subject,controller,certificate:p.certificate,profile:r.profile,model:r.model,benchmark:r.benchmark,
      issued_at:r.transactions["passport_issue_"+name].ledger,expires_at:p.record.expires_at,revoked:false});
    assert.ok(p.record.expires_at>p.record.issued_at);
    assert.ok(p.record.expires_at-1<=r.transactions["certify_"+name].ledger+5000);
    assert.equal(p.authorized_before,true);
  }
  assert.notEqual(r.first.id,r.second.id);
  assert.notEqual(r.first.nonce,r.second.nonce);
  assert.notEqual(r.first.certificate,r.second.certificate);
  assert.equal(r.passport,r.first.id); assert.equal(r.certificate,r.first.certificate);
  assert.deepEqual(r.first.revoked_record,{...r.first.record,revoked:true});
  assert.equal(r.first.authorized_after_revocation,false);
  assert.deepEqual(r.second.record_after_issuer_revocation,r.second.record);
  assert.equal(r.second.authorized_after_issuer_revocation,false);
});

test("historical receipt records exact roles, seven simulated denials and fee-bounded ordered transactions",()=>{
  const {payer,subject,controller,model_owner,benchmark_owner}=r.roles;
  const steps=["upload","deploy","admit","publish_policy","passport_upload","passport_deploy","certify_first","passport_issue_first",
    "passport_revoke","certify_second","passport_issue_second","issuer_revoke"];
  assert.deepEqual(Object.keys(r.transactions),steps);
  const hashes=new Set(); let last=0;
  for(const name of steps){
    const t=r.transactions[name];
    assert.match(t.hash,/^[a-f0-9]{64}$/);assert(!hashes.has(t.hash));hashes.add(t.hash);
    assert.ok(Number.isInteger(t.ledger)&&t.ledger>=last);last=t.ledger;
    assert.ok(Number.isSafeInteger(t.simulated_instructions)&&t.simulated_instructions>0);
    assert.match(t.max_fee_stroops,/^[1-9][0-9]*$/);
    assert.match(t.charged_fee_stroops,/^[1-9][0-9]*$/);
    assert.ok(BigInt(t.charged_fee_stroops)<=BigInt(t.max_fee_stroops));
    assert.ok(BigInt(t.max_fee_stroops)<=(name.includes("upload")?5000000000n:500000000n));
  }
  const roles={admit:[payer,model_owner,benchmark_owner],certify_first:[subject],certify_second:[subject],
    passport_issue_first:[subject,controller,model_owner],passport_issue_second:[subject,controller,model_owner],passport_revoke:[controller]};
  for(const [name,expected] of Object.entries(roles)){
    assert.deepEqual([...r.transactions[name].authorizers].sort(),[...expected].sort());
  }
  assert.equal(Object.keys(r.denials).length,7);
  for(const role of [subject,controller,model_owner]){
    const d=r.denials["missing_"+role];
    assert.equal(d.role_address,role);assert.match(d.error,/Error\(Auth,/);
    assert.ok(d.simulation_ledger<=r.transactions.passport_issue_first.ledger);
  }
  for(const [name,code] of [["invalid_expiry",4],["wrong_model",2],["duplicate_passport",3],["unrelated_revoker",2]]){
    assert.equal(r.denials[name].error,`HostError: Error(Contract, #${code})`);
  }
  // This validates consistency of historical public artifacts, not current chain state or authorization.
});

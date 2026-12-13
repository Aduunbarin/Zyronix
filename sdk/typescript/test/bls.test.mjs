import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {scValToNative} from "@stellar/stellar-sdk";
import {BlsClient,blsVerifyArgs,blsCertifyArgs} from "../../../dist/sdk/typescript/src/bls.js";
const p=JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/bls-atlas16/vector.json",import.meta.url)));
const r=JSON.parse(readFileSync(new URL("../../../docs/deployments/bls-testnet.json",import.meta.url)));
const relation="atlas16-bls12-381-threshold-v1";
test("genuine BLS fixture encodes correct uncompressed widths and input order",()=>{
 const [key,proof,inputs]=blsVerifyArgs(p,relation);
 const k=scValToNative(key),q=scValToNative(proof),i=scValToNative(inputs);
 assert.equal(k.alpha.length,96);assert.equal(k.beta.length,192);assert.equal(k.ic.length,6);
 assert.equal(q.a.length,96);assert.equal(q.b.length,192);assert.equal(q.c.length,96);
 assert.deepEqual(i,[p.evaluation.model_commitment,p.evaluation.benchmark_commitment,p.evaluation.context,"c",p.evaluation.evidence].map(x=>BigInt("0x"+x)));
});
test("reject wrong relation and malformed coordinates",()=>{
 assert.throws(()=>blsVerifyArgs(p,"bls-reference-exact-v1"));
 const altered=structuredClone(p);altered.evaluation.proof.a="00".repeat(96);
 assert.throws(()=>blsVerifyArgs(altered,relation));
});
test("certification operation matches v2 ABI and does not sign",()=>{
 const args=blsCertifyArgs(r.profile,r.source,r.nonce,p,relation);
 assert.equal(args.length,6);assert.equal(scValToNative(args[2]),12);
 const c=new BlsClient(r.contract,r.source);
 assert.ok(c.blsCertify(r.profile,r.source,r.nonce,p,relation));
 assert.equal(typeof c.certify,"undefined");
});
test("wrong network and missing live data cannot authorize",async()=>{
 const c=new BlsClient(r.contract,r.source,{getNetwork:async()=>({passphrase:"wrong"})});
 await assert.rejects(c.assertIssuer(r.wasm_sha256),/not Stellar Testnet/);
});

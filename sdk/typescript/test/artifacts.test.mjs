import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspectPublicProof } from "../../../dist/sdk/typescript/src/artifacts.js";
const cases = JSON.parse(readFileSync(new URL("../../../circuits/fixtures/public-artifact-cases.json",import.meta.url)));
const h = n => n.toString(16).padStart(64,"0");
function sample(c) {
  const g1="01".repeat(2*c.width), g2="01".repeat(4*c.width);
  return {curve:c.curve,relation:c.relation,key:{alpha:g1,beta:g2,gamma:g2,delta:g2,ic:Array(6).fill(g1)},
    evaluation:{model_commitment:h(1),benchmark_commitment:h(2),context:h(3),[c.metric]:c.rows,evidence:h(5),proof:{a:g1,b:g2,c:g1}}};
}
test("all four explicit relations",()=>{
  for(const c of cases) assert.deepEqual(inspectPublicProof(sample(c),c.relation),{scope:"encoding_only",curve:c.curve,relation:c.relation,benchmarkRows:c.rows,metric:c.metric,publicInputs:[1,2,3,c.rows,5].map(h)});
});
test("schema and relation",()=>{
  const p=sample(cases[0]);assert.throws(()=>inspectPublicProof(p,cases[1].relation));assert.throws(()=>inspectPublicProof(p,"unknown"));
  p.evaluation.minimum_correct=4;assert.throws(()=>inspectPublicProof(p,p.relation));
});
test("metric bounds",()=>{
  for(const c of cases) for(const v of [true,-1,c.rows+1,1.5]){const p=sample(c);p.evaluation[c.metric]=v;assert.throws(()=>inspectPublicProof(p,c.relation));}
  const p=sample(cases[3]);p.evaluation.minimum_correct=0;assert.throws(()=>inspectPublicProof(p,p.relation));
});
test("canonical fields",()=>{
  let p=sample(cases[0]);p.evaluation.context="30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";assert.throws(()=>inspectPublicProof(p,p.relation));
  p=sample(cases[2]);p.key.alpha="1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"+"01".repeat(48);assert.throws(()=>inspectPublicProof(p,p.relation));
});
test("width and shape",()=>{
  const c=cases[2];for(const s of ["00".repeat(96),"40"+"00".repeat(95),"01".repeat(64),"AB".repeat(96),"0".repeat(191)+"\n"]){const p=sample(c);p.evaluation.proof.a=s;assert.throws(()=>inspectPublicProof(p,c.relation));}
  const p=sample(c);p.key.ic.pop();assert.throws(()=>inspectPublicProof(p,p.relation));
});
test("existing BN254 public vectors",()=>{
  for(const [i,folder] of ["fixtures","fixtures/atlas16"].entries()){
    const c=cases[i], base=new URL("../../../tools/verify/"+folder+"/",import.meta.url);
    const key=JSON.parse(readFileSync(new URL("vk.json",base))),evaluation=JSON.parse(readFileSync(new URL("evaluation.json",base)));
    const result=inspectPublicProof({curve:c.curve,relation:c.relation,key,evaluation},c.relation);
    assert.equal(result.publicInputs[3],h(evaluation[c.metric]));
  }
});

test("genuine BLS Testnet vector", () => {
  const p=JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/bls-atlas16/vector.json",import.meta.url)));
  const result=inspectPublicProof(p,"atlas16-bls12-381-threshold-v1");
  assert.equal(result.scope,"encoding_only");
  assert.equal(result.publicInputs[3],h(12));
});

test("shared negative mutations of genuine public BLS vector", () => {
  const mutations = JSON.parse(readFileSync(new URL("../../../circuits/fixtures/public-artifact-rejections.json", import.meta.url)));
  const original = JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/bls-atlas16/vector.json", import.meta.url)));
  for (const c of mutations) {
    const p = structuredClone(original);
    const parent = c.path.slice(0, -1).reduce((v, key) => v[key], p);
    const key = c.path.at(-1);
    if (c.remove) delete parent[key]; else parent[key] = c.value;
    assert.throws(() => inspectPublicProof(p, "atlas16-bls12-381-threshold-v1"), undefined, c.name);
  }
});

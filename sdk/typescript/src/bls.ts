/** Explicit experimental BLS V2 interface. Never use BN254 encoders for BLS. */
import { Address, Networks, nativeToScVal, rpc, scValToNative, scvSortedMap, StrKey, xdr } from "@stellar/stellar-sdk";
import { ZyronixClient, TESTNET_RPC, hex, id, address } from "./index.js";
import { inspectPublicProof } from "./artifacts.js";
import type { Proof, VerifyingKey } from "./index.js";
export type BlsRelation = "bls-reference-exact-v1" | "atlas16-bls12-381-threshold-v1";
export const BLS_FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const BLS_FP = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
function bytes(s: string, n: number): Uint8Array {
  if (typeof s !== "string" || s.length !== n*2 || /[^0-9a-f]/.test(s)) throw new Error("Noncanonical fixed-width hex");
  return Uint8Array.from(s.match(/../g)!, p => parseInt(p,16));
}
function field(s: string): xdr.ScVal {
  bytes(s,32); const v=BigInt("0x"+s);
  if (v>=BLS_FR) throw new Error("Noncanonical BLS scalar");
  return nativeToScVal(v,{type:"u256"});
}
function fieldHex(v: unknown): string {
  if (typeof v!=="bigint" || v<0n || v>=BLS_FR) throw new Error("Invalid BLS scalar response");
  return v.toString(16).padStart(64,"0");
}
function bool(v: unknown): boolean {
  if (typeof v!=="boolean") throw new Error("Invalid boolean response");
  return v;
}
function uint(v: unknown): number {
  if (typeof v!=="number" || !Number.isInteger(v) || v<0 || v>0xffffffff) throw new Error("Invalid u32");
  return v;
}
function isPositiveLedger(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v > 0 && v <= 0xffffffff;
}
function point(s:string,n:number):xdr.ScVal {
  const b=bytes(s,n);
  if (!b.some(v=>v!==0)) throw new Error("Zero BLS point");
  for(let i=0;i<s.length;i+=96) if(BigInt("0x"+s.slice(i,i+96))>=BLS_FP) throw new Error("Noncanonical BLS coordinate");
  return xdr.ScVal.scvBytes(b);
}
function map(o:Record<string,xdr.ScVal>):xdr.ScVal {
  return scvSortedMap(Object.entries(o).map(([k,v])=>new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val:v})));
}
export function blsKeyValue(k:VerifyingKey):xdr.ScVal {
  if (!Array.isArray(k.ic)||k.ic.length!==6) throw new Error("Expected six IC points");
  return map({alpha:point(k.alpha,96),beta:point(k.beta,192),gamma:point(k.gamma,192),delta:point(k.delta,192),ic:xdr.ScVal.scvVec(k.ic.map(v=>point(v,96)))});
}
export function blsProofValue(p:Proof):xdr.ScVal {return map({a:point(p.a,96),b:point(p.b,192),c:point(p.c,96)});}
export interface BlsPackage {
  curve:"bls12-381";relation:BlsRelation;key:VerifyingKey;
  evaluation:{model_commitment:string;benchmark_commitment:string;context:string;evidence:string;score?:number;minimum_correct?:number;proof:Proof};
}
export function blsVerifyArgs(p:BlsPackage,expected:BlsRelation) {
  if (expected!=="bls-reference-exact-v1"&&expected!=="atlas16-bls12-381-threshold-v1") throw new Error("Unsupported BLS relation");
  const checked=inspectPublicProof(p,expected);
  return [blsKeyValue(p.key),blsProofValue(p.evaluation.proof),xdr.ScVal.scvVec(checked.publicInputs.map(field))] as const;
}
export function blsCertifyArgs(profile:string,subject:string,nonce:string,p:BlsPackage,expected:BlsRelation) {
  blsVerifyArgs(p,expected);
  const metric=expected==="bls-reference-exact-v1"?p.evaluation.score:p.evaluation.minimum_correct;
  return [id(profile),address(subject),xdr.ScVal.scvU32(uint(metric)),field(p.evaluation.evidence),id(nonce),blsProofValue(p.evaluation.proof)] as const;
}
export interface BlsAdmission {
  relation:BlsRelation;model_owner:string;benchmark_owner:string;model_commitment:string;benchmark_commitment:string;
  circuit_digest:string;setup_digest:string;key:VerifyingKey;
}
export interface BlsPolicy {profile:string;minimum:number;max_age_ledgers:number}
export interface ChallengeWindows {curator:string;round_salt:string;commit_end:number;reveal_end:number;submit_end:number}
export interface ChallengeConfig extends ChallengeWindows {seal:string}
function nonzero(s:string):xdr.ScVal {
  if(!bytes(s,32).some(v=>v!==0))throw new Error("Expected nonzero 32-byte value");
  return id(s);
}
function sym(s:string){return xdr.ScVal.scvSymbol(s);}
function u32(v:number){return xdr.ScVal.scvU32(uint(v));}
function windows(c:ChallengeWindows){
  const a=uint(c.commit_end),b=uint(c.reveal_end),d=uint(c.submit_end);
  if(a===0||a>=b||b>=d)throw new Error("Invalid challenge windows");
  return [u32(a),u32(b),u32(d)] as const;
}
export async function challengeSeal(issuer:string,c:ChallengeWindows,benchmark:string,opening:string):Promise<string> {
  if(!StrKey.isValidContract(issuer))throw new Error("Invalid challenge issuer");
  const network=hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(Networks.TESTNET))));
  const tuple=xdr.ScVal.scvVec([sym("ZSEALV2"),id(network),address(issuer),address(c.curator),
    nonzero(c.round_salt),...windows(c),field(benchmark),nonzero(opening)]);
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",Uint8Array.from(tuple.toXDR()))));
}
export function challengeConfigValue(c:ChallengeConfig){
  const [commit_end,reveal_end,submit_end]=windows(c);
  return map({curator:address(c.curator),round_salt:nonzero(c.round_salt),seal:nonzero(c.seal),commit_end,reveal_end,submit_end});
}
export function admissionValue(p:BlsAdmission){
  if(p.relation!=="bls-reference-exact-v1"&&p.relation!=="atlas16-bls12-381-threshold-v1")throw new Error("Unsupported admitted relation");
  return map({relation:xdr.ScVal.scvVec([sym(p.relation==="bls-reference-exact-v1"?"ReferenceExact":"AtlasThreshold")]),
    model_owner:address(p.model_owner),benchmark_owner:address(p.benchmark_owner),model_commitment:field(p.model_commitment),
    benchmark_commitment:field(p.benchmark_commitment),circuit_digest:nonzero(p.circuit_digest),setup_digest:nonzero(p.setup_digest),key:blsKeyValue(p.key)});
}
export function policyValue(p:BlsPolicy){
  if(uint(p.minimum)>16||uint(p.max_age_ledgers)===0)throw new Error("Invalid policy bounds");
  return map({profile:id(p.profile),minimum:u32(p.minimum),max_age_ledgers:u32(p.max_age_ledgers)});
}
export class BlsClient {
  private readonly transport: ZyronixClient;
  constructor(contract:string,source:string,readonly server=new rpc.Server(TESTNET_RPC)) {
    if(!StrKey.isValidContract(contract)||!StrKey.isValidEd25519PublicKey(source)) throw new Error("Invalid BLS contract or simulation account");
    this.transport=new ZyronixClient(contract,source,server,Networks.TESTNET);
  }
  get contract(){return this.transport.contract;}
  private read(method:string,...args:xdr.ScVal[]){return this.transport.read(method,...args);}
  async assertTestnet() {
    if((await this.server.getNetwork()).passphrase!==Networks.TESTNET) throw new Error("RPC is not Stellar Testnet");
  }
  async assertIssuer(expectedHash:string) {
    bytes(expectedHash,32);await this.assertTestnet();
    const key=xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract:Address.fromString(this.contract.contractId()).toScAddress(),key:xdr.ScVal.scvLedgerKeyContractInstance(),durability:xdr.ContractDataDurability.persistent
    }));
    const {entries,latestLedger}=await this.server.getLedgerEntries(key);
    const [entry] = entries;
    const data = entry?.val.type === "contractData" ? entry.val.value : null;
    const executable = data?.val.type === "scvContractInstance" ? data.val.instance.executable : null;
    const expectedKey = key.toXDR("base64");
    if (entries.length !== 1 || !data || entry.key.toXDR("base64") !== expectedKey ||
        xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData(data)).toXDR("base64") !== expectedKey ||
        executable?.type !== "contractExecutableWasm" || hex(executable.wasmHash.value) !== expectedHash ||
        !isPositiveLedger(latestLedger) || !isPositiveLedger(entry.liveUntilLedgerSeq) || entry.liveUntilLedgerSeq < latestLedger) {
      throw new Error("Pinned BLS issuer WASM unavailable, archived or mismatched");
    }
  }
  async verifyPublic(p:BlsPackage,expected:BlsRelation):Promise<boolean>{
    return bool(scValToNative(await this.read(expected==="bls-reference-exact-v1"?"verify_ref":"verify_atlas",...blsVerifyArgs(p,expected))));
  }
  async blsContext(profile:string,subject:string,nonce:string){return fieldHex(scValToNative(await this.read("context",id(profile),address(subject),id(nonce))));}
  async blsCertificate(certificate:string) {
    const v=scValToNative(await this.read("certificate",id(certificate)));
    if(v==null)return null;
    if(!Array.isArray(v.relation)||v.relation.length!==1||!["ReferenceExact","AtlasThreshold"].includes(v.relation[0]))throw new Error("Unknown certificate relation");
    if(!StrKey.isValidEd25519PublicKey(v.subject)&&!StrKey.isValidContract(v.subject))throw new Error("Invalid certificate subject");
    const metric=uint(v.metric);if(metric>(v.relation[0]==="ReferenceExact"?4:16)||(v.relation[0]==="AtlasThreshold"&&metric===0))throw new Error("Invalid metric");
    return {profile:hex(v.profile),subject:v.subject,relation:v.relation[0] as "ReferenceExact"|"AtlasThreshold",metric,evidence:fieldHex(v.evidence),nonce:hex(v.nonce),issued_at:uint(v.issued_at),revoked:bool(v.revoked)};
  }
  async blsPolicy(policy:string){
    const v=scValToNative(await this.read("policy",id(policy)));
    return v==null?null:{profile:hex(v.profile),minimum:uint(v.minimum),max_age_ledgers:uint(v.max_age_ledgers)};
  }
  async blsSatisfies(policy:string,certificate:string,subject:string){return bool(scValToNative(await this.read("satisfies",id(policy),id(certificate),address(subject))));}
  async profileActive(profile:string){return bool(scValToNative(await this.read("profile_active",id(profile))));}
  async challenge(round:string){return scValToNative(await this.read("challenge_get",id(round)))??null;}
  async challengeModel(round:string,subject:string){
    const v=scValToNative(await this.read("challenge_model",id(round),address(subject)));return v==null?null:fieldHex(v);
  }
  async challengeNonce(round:string,subject:string){return hex(scValToNative(await this.read("challenge_nonce",id(round),address(subject))));}
  async challengeResult(round:string,subject:string){return scValToNative(await this.read("challenge_result",id(round),address(subject)))??null;}
  async admission(profile:string){
    const v=scValToNative(await this.read("profile",id(profile)));if(v==null)return null;
    return {relation:v.relation,model_owner:v.model_owner,benchmark_owner:v.benchmark_owner,model_commitment:fieldHex(v.model_commitment),
      benchmark_commitment:fieldHex(v.benchmark_commitment),circuit_digest:hex(v.circuit_digest),setup_digest:hex(v.setup_digest),
      key:{alpha:hex(v.key.alpha),beta:hex(v.key.beta),gamma:hex(v.key.gamma),delta:hex(v.key.delta),ic:v.key.ic.map(hex)}};
  }
  admit(p:BlsAdmission){return this.contract.call("admit",admissionValue(p));}
  publishPolicy(p:BlsPolicy){return this.contract.call("publish_policy",policyValue(p));}
  challengeCreate(c:ChallengeConfig){return this.contract.call("challenge_create",challengeConfigValue(c));}
  challengeCommit(round:string,subject:string,model:string){return this.contract.call("challenge_commit",id(round),address(subject),field(model));}
  challengeReveal(round:string,benchmark:string,opening:string){return this.contract.call("challenge_reveal",id(round),field(benchmark),nonzero(opening));}
  challengeCancel(round:string){return this.contract.call("challenge_cancel",id(round));}
  challengeFinish(round:string){return this.contract.call("challenge_finish",id(round));}
  challengeSubmit(round:string,profile:string,subject:string,p:BlsPackage){
    blsVerifyArgs(p,"atlas16-bls12-381-threshold-v1");
    return this.contract.call("challenge_submit",id(round),id(profile),address(subject),u32(uint(p.evaluation.minimum_correct)),field(p.evaluation.evidence),blsProofValue(p.evaluation.proof));
  }
  // These are unsigned operations. Callers must independently bind the proof to the admitted profile and context, simulate and obtain required authorization.
  blsCertify(profile:string,subject:string,nonce:string,p:BlsPackage,expected:BlsRelation){
    return this.contract.call("certify",...blsCertifyArgs(profile,subject,nonce,p,expected));
  }
  blsRevoke(certificate:string){return this.contract.call("revoke",id(certificate));}
  blsDisable(profile:string){return this.contract.call("disable",id(profile));}
}

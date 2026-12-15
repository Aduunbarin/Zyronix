/** Single-use review delegation V1. Unsigned builders and historical inspection only. */
import { Networks, nativeToScVal, rpc, scValToNative, scvSortedMap, StrKey, xdr } from "@stellar/stellar-sdk";
import { ZyronixClient, TESTNET_RPC, address, hex, id } from "./index.js";
import { BlsClient, BLS_FR } from "./bls.js";
import { PassportClient, type PassportExpectation, type PassportTrust } from "./passport.js";

export interface DelegationTrust extends PassportTrust {
  target: string;
  targetWasm: string;
}
export interface ReviewScope extends PassportExpectation {
  passport: string;
  action: string;
  nonce: string;
  expires_at: number;
}
export interface ReviewGrant {
  scope: ReviewScope;
  issued_at: number;
  consumed: boolean;
  revoked: boolean;
}

function hash(value: unknown, nonzero = false): string {
  if (typeof value !== "string" || value.length !== 64 || /[^0-9a-f]/.test(value) ||
      (nonzero && value === "0".repeat(64))) throw new Error("Invalid canonical digest");
  return value;
}
function identity(value: unknown, contractOnly = false): string {
  if (typeof value !== "string" || !(StrKey.isValidContract(value) ||
      (!contractOnly && StrKey.isValidEd25519PublicKey(value)))) throw new Error("Invalid Stellar address");
  return value;
}
function ledger(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0 || value > 0xffffffff) {
    throw new Error("Invalid positive ledger");
  }
  return value;
}
function scalar(value: string) {
  const n = BigInt("0x" + hash(value));
  if (n >= BLS_FR) throw new Error("Noncanonical BLS scalar");
  return nativeToScVal(n, { type: "u256" });
}
function scalarHex(value: unknown): string {
  if (typeof value !== "bigint" || value < 0n || value >= BLS_FR) throw new Error("Invalid BLS scalar response");
  return value.toString(16).padStart(64, "0");
}
function digest(value: unknown, nonzero = false): string {
  if (!(value instanceof Uint8Array) || value.length !== 32) throw new Error("Invalid digest response");
  return hash(hex(value), nonzero);
}
function map(fields: Record<string, xdr.ScVal>) {
  return scvSortedMap(Object.entries(fields).map(([key, val]) => new xdr.ScMapEntry({
    key: xdr.ScVal.scvSymbol(key), val,
  })));
}
function fields(value: xdr.ScVal, shape: Record<string, xdr.ScVal["type"]>): Record<string, xdr.ScVal> {
  if (value.type !== "scvMap" || value.value?.length !== Object.keys(shape).length) throw new Error("Invalid delegation response structure");
  const out: Record<string, xdr.ScVal> = Object.create(null);
  for (const {key, val} of value.value) {
    const name = key.type === "scvSymbol" ? key.sym.asStringOrBytes() : null;
    if (typeof name !== "string" || !Object.hasOwn(shape, name) || Object.hasOwn(out, name) ||
        shape[name] !== val.type) throw new Error("Invalid delegation response field");
    out[name] = val;
  }
  return out;
}
function bindingValue(trust: DelegationTrust) {
  const target = identity(trust.target, true), registry = identity(trust.registry, true), issuer = identity(trust.issuer, true);
  if (new Set([target, registry, issuer]).size !== 3) throw new Error("Distinct delegation contracts required");
  return map({registry: address(registry), issuer: address(issuer), policy: id(hash(trust.policy))});
}
export function scopeValue(scope: ReviewScope) {
  return map({
    passport: id(hash(scope.passport)), subject: address(identity(scope.subject)),
    controller: address(identity(scope.controller)), model: scalar(scope.model), benchmark: scalar(scope.benchmark),
    action: id(hash(scope.action, true)), nonce: id(hash(scope.nonce, true)), expires_at: xdr.ScVal.scvU32(ledger(scope.expires_at)),
  });
}
export async function grantId(trust: DelegationTrust, scope: ReviewScope): Promise<string> {
  const network = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(Networks.TESTNET)));
  const tuple = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("ZDELV1"), id(hex(network)), address(identity(trust.target, true)),
    xdr.ScVal.scvSymbol("submit"), bindingValue(trust), scopeValue(scope)]);
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(tuple.toXDR()))));
}
function decodeScope(value: xdr.ScVal): ReviewScope {
  fields(value, {passport:"scvBytes",subject:"scvAddress",controller:"scvAddress",model:"scvU256",
    benchmark:"scvU256",action:"scvBytes",nonce:"scvBytes",expires_at:"scvU32"});
  const v = scValToNative(value);
  return {passport:digest(v.passport),subject:identity(v.subject),controller:identity(v.controller),
    model:scalarHex(v.model),benchmark:scalarHex(v.benchmark),action:digest(v.action,true),nonce:digest(v.nonce,true),expires_at:ledger(v.expires_at)};
}
export function decodeGrant(value: xdr.ScVal): ReviewGrant | null {
  if (value.type === "scvVoid") return null;
  const v = fields(value, {scope:"scvMap",issued_at:"scvU32",consumed:"scvBool",revoked:"scvBool"});
  const scope = decodeScope(v.scope), issued_at = ledger(scValToNative(v.issued_at));
  if (issued_at >= scope.expires_at) throw new Error("Invalid grant lifetime");
  const consumed = scValToNative(v.consumed), revoked = scValToNative(v.revoked);
  if (typeof consumed !== "boolean" || typeof revoked !== "boolean") throw new Error("Invalid grant flags");
  return {scope, issued_at, consumed, revoked};
}

/** Independent trust pins, exact Testnet, no signing or arbitrary call builder. */
export class DelegationClient {
  readonly trust: Readonly<DelegationTrust>;
  private readonly transport: ZyronixClient;
  private readonly passport: PassportClient;
  constructor(trust: DelegationTrust, source: string, readonly server = new rpc.Server(TESTNET_RPC)) {
    bindingValue(trust);
    this.passport = new PassportClient(trust, source, server);
    this.trust = Object.freeze({...this.passport.trust, target:identity(trust.target,true), targetWasm:hash(trust.targetWasm)});
    this.transport = new ZyronixClient(this.trust.target, source, server, Networks.TESTNET);
  }
  async assertBinding() {
    await new BlsClient(this.trust.target, this.transport.source, this.server).assertIssuer(this.trust.targetWasm);
    await this.passport.assertBinding();
    const binding = await this.transport.read("binding");
    fields(binding, {registry:"scvAddress",issuer:"scvAddress",policy:"scvBytes"});
    if (binding.toXDR("base64") !== bindingValue(this.trust).toXDR("base64")) throw new Error("Pinned delegation binding mismatch");
  }
  /** Historical inspection, not an authorization verdict. */
  async get(grant: string): Promise<ReviewGrant | null> {
    hash(grant);
    await this.assertBinding();
    const value = decodeGrant(await this.transport.read("get", id(grant)));
    if (value && await grantId(this.trust, value.scope) !== grant) throw new Error("Grant ID mismatch");
    return value;
  }
  grant(scope: ReviewScope): xdr.Operation {
    return this.transport.contract.call("grant", scopeValue(scope));
  }
  submit(grant: string, subject: string, action: string): xdr.Operation {
    return this.transport.contract.call("submit", id(hash(grant)), address(identity(subject)), id(hash(action,true)));
  }
  revoke(grant: string, actor: string): xdr.Operation {
    return this.transport.contract.call("revoke", id(hash(grant)), address(identity(actor)));
  }
}

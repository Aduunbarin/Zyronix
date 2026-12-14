/** Experimental Core V2 passport ABI. No signing, submission, or delegated authority. */
import { Networks, nativeToScVal, rpc, scValToNative, StrKey, xdr } from "@stellar/stellar-sdk";
import { ZyronixClient, TESTNET_RPC, address, hex, id } from "./index.js";
import { BLS_FR, BlsClient } from "./bls.js";

function canonical(value: string): string {
  if (typeof value !== "string" || value.length !== 64 || /[^0-9a-f]/.test(value)) {
    throw new Error("Expected canonical 32-byte hex");
  }
  return value;
}
function digest(value: unknown): string {
  if (!(value instanceof Uint8Array) || value.length !== 32) throw new Error("Invalid 32-byte response");
  return hex(value);
}
function contract(value: string): string {
  if (typeof value !== "string" || !StrKey.isValidContract(value)) throw new Error("Invalid contract address");
  return value;
}
function identity(value: string): string {
  if (typeof value !== "string" || (!StrKey.isValidContract(value) && !StrKey.isValidEd25519PublicKey(value))) throw new Error("Invalid Stellar identity");
  return value;
}
function commitment(value: string): xdr.ScVal {
  const n = BigInt("0x" + canonical(value));
  if (n >= BLS_FR) throw new Error("Noncanonical BLS scalar");
  return nativeToScVal(n, { type: "u256" });
}
function commitmentHex(value: unknown): string {
  if (typeof value !== "bigint" || value < 0n || value >= BLS_FR) throw new Error("Invalid BLS scalar response");
  return value.toString(16).padStart(64, "0");
}
function ledger(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0 || value > 0xffffffff) throw new Error("Invalid positive ledger");
  return value;
}
export interface PassportExpectation {
  subject: string;
  controller: string;
  model: string;
  benchmark: string;
}
export interface PassportRecord extends PassportExpectation {
  certificate: string;
  profile: string;
  issued_at: number;
  expires_at: number;
  revoked: boolean;
}
export interface PassportTrust {
  registry: string;
  registryWasm: string;
  issuer: string;
  issuerWasm: string;
  policy: string;
}
const bindingFields = { issuer: "scvAddress", policy: "scvBytes" } as const;
const recordFields = {
  subject: "scvAddress", controller: "scvAddress", certificate: "scvBytes", profile: "scvBytes",
  model: "scvU256", benchmark: "scvU256", issued_at: "scvU32", expires_at: "scvU32", revoked: "scvBool",
} as const;

function readStruct(value: xdr.ScVal, fields: Record<string, xdr.ScVal["type"]>): Record<string, unknown> {
  if (value.type !== "scvMap" || value.value?.length !== Object.keys(fields).length) {
    throw new Error("Invalid passport response structure");
  }
  const seen = new Set<string>();
  for (const { key, val } of value.value) {
    const name = key.type === "scvSymbol" ? key.sym.asStringOrBytes() : null;
    if (typeof name !== "string" || !Object.hasOwn(fields, name) || seen.has(name) || fields[name] !== val.type) {
      throw new Error("Invalid passport response field");
    }
    seen.add(name);
  }
  return scValToNative(value);
}

function expectedArgs(e: PassportExpectation) {
  return [address(identity(e.subject)), address(identity(e.controller)), commitment(e.model), commitment(e.benchmark)] as const;
}
export async function passportId(registry: string, subject: string, certificate: string): Promise<string> {
  const network = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(Networks.TESTNET)));
  const tuple = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("ZPASSV1"), id(hex(network)), address(contract(registry)),
    address(identity(subject)), id(canonical(certificate)),
  ]);
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(tuple.toXDR()))));
}
export function decodePassport(value: unknown): PassportRecord | null {
  if (value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid passport response");
  const v = value as Record<string, unknown>;
  if (typeof v.subject !== "string" || typeof v.controller !== "string" || typeof v.revoked !== "boolean") throw new Error("Invalid passport response");
  const issued_at = ledger(v.issued_at), expires_at = ledger(v.expires_at);
  if (expires_at <= issued_at) throw new Error("Invalid passport lifetime");
  return { subject: identity(v.subject), controller: identity(v.controller),
    certificate: digest(v.certificate), profile: digest(v.profile),
    model: commitmentHex(v.model), benchmark: commitmentHex(v.benchmark), issued_at, expires_at, revoked: v.revoked };
}
/** All trust pins must originate independently of the inspected credential or RPC response. */
export class PassportClient {
  readonly trust: Readonly<PassportTrust>;
  private readonly transport: ZyronixClient;
  constructor(trust: PassportTrust, source: string, readonly server = new rpc.Server(TESTNET_RPC)) {
    this.trust = Object.freeze({
      registry: contract(trust.registry), registryWasm: canonical(trust.registryWasm),
      issuer: contract(trust.issuer), issuerWasm: canonical(trust.issuerWasm), policy: canonical(trust.policy),
    });
    if (this.trust.registry === this.trust.issuer) throw new Error("Passport registry and issuer must be distinct");
    if (!StrKey.isValidEd25519PublicKey(source)) throw new Error("Invalid simulation account");
    this.transport = new ZyronixClient(this.trust.registry, source, server, Networks.TESTNET);
  }
  async assertBinding(): Promise<void> {
    // Both checks require exact Testnet, a live instance and a pinned WASM digest.
    const t = this.trust;
    await new BlsClient(t.registry, this.transport.source, this.server).assertIssuer(t.registryWasm);
    await new BlsClient(t.issuer, this.transport.source, this.server).assertIssuer(t.issuerWasm);
    const v = readStruct(await this.transport.read("binding"), bindingFields);
    if (v.issuer !== t.issuer || digest(v.policy) !== t.policy) throw new Error("Pinned passport binding mismatch");
  }
  /** Read-only record; this result does not establish authorization. */
  async get(passport: string): Promise<PassportRecord | null> {
    canonical(passport);
    await this.assertBinding();
    const result = await this.transport.read("get", id(passport));
    if (result.type === "scvVoid") return null;
    const v = decodePassport(readStruct(result, recordFields));
    if (v && await passportId(this.trust.registry, v.subject, v.certificate) !== passport) throw new Error("Passport ID mismatch");
    return v;
  }
  /** Positive only for a pinned live simulation. Errors or false must deny.
   * This is not an atomic authorization or evidence of runtime inference. */
  async authorized(passport: string, expected: PassportExpectation): Promise<boolean> {
    const args = expectedArgs(expected);
    const p = await this.get(passport);
    if (!p || p.revoked || p.subject !== expected.subject || p.controller !== expected.controller
      || p.model !== expected.model || p.benchmark !== expected.benchmark) return false;
    const result = await this.transport.read("authorized", id(passport), ...args);
    if (result.type !== "scvBool") throw new Error("Invalid authorization response");
    return result.value;
  }
  /** Unsigned operation: simulate separately and obtain subject, controller and model-owner authorization. */
  issue(expected: PassportExpectation, certificate: string, expiresAt: number): xdr.Operation {
    const [subject, controller, model, benchmark] = expectedArgs(expected);
    return this.transport.contract.call("issue", subject, controller, id(canonical(certificate)),
      model, benchmark, xdr.ScVal.scvU32(ledger(expiresAt)));
  }
  /** Unsigned operation: either subject or controller must authorize. */
  revoke(passport: string, actor: string): xdr.Operation {
    return this.transport.contract.call("revoke", id(canonical(passport)), address(identity(actor)));
  }
}

/** Atomic verified review V1. Unsigned builder, expected consent and historical inspection only. */
import { Networks, nativeToScVal, rpc, scValToNative, scvSortedMap, StrKey, xdr } from "@stellar/stellar-sdk";
import { ZyronixClient, TESTNET_RPC, address, hex, id } from "./index.js";
import { BLS_FR, BlsClient } from "./bls.js";
import { DelegationClient } from "./delegation.js";

export interface ReviewPin { address: string; wasm: string }
/** The application's immutable trust decision, including the evaluation-to-inference mapping. */
export interface ReviewConfig {
  verifier: ReviewPin;
  delegation: ReviewPin;
  registry: ReviewPin;
  issuer: ReviewPin;
  policy: string;
  controller: string;
  evaluation_model: string;
  benchmark: string;
  inference_model: string;
  profile: string;
}
export interface ReviewRequest {
  subject: string;
  passport: string;
  content: string;
  request_id: string;
  input: string;
}
export interface ReviewAcceptance {
  request: ReviewRequest;
  inference: string;
  grant: string;
  accepted_at: number;
}
/** Every value must come from the relying application, never from the inspected contract. */
export interface ReviewTrust { application: string; applicationWasm: string; config: ReviewConfig }

function hash(value: unknown, nonzero = false): string {
  if (typeof value !== "string" || value.length !== 64 || /[^0-9a-f]/.test(value) ||
      (nonzero && value === "0".repeat(64))) throw new Error("Invalid canonical digest");
  return value;
}
function contract(value: unknown): string {
  if (typeof value !== "string" || !StrKey.isValidContract(value)) throw new Error("Invalid contract address");
  return value;
}
function identity(value: unknown): string {
  if (typeof value !== "string" || !(StrKey.isValidContract(value) || StrKey.isValidEd25519PublicKey(value))) {
    throw new Error("Invalid Stellar address");
  }
  return value;
}
function scalar(value: unknown) {
  const n = BigInt("0x" + hash(value));
  if (n >= BLS_FR) throw new Error("Noncanonical BLS scalar");
  return nativeToScVal(n, { type: "u256" });
}
function map(values: Record<string, xdr.ScVal>) {
  return scvSortedMap(Object.entries(values).map(([key, val]) =>
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val })));
}
function exact(value: unknown, names: string): Record<string, unknown> {
  const keys = names.split(" ");
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== keys.length ||
      !keys.every(key => Object.hasOwn(value, key))) throw new Error("Unexpected review fields");
  return value as Record<string, unknown>;
}
function fields(value: xdr.ScVal, shape: Record<string, xdr.ScVal["type"]>): Record<string, xdr.ScVal> {
  const names = Object.keys(shape).sort();
  if (value.type !== "scvMap" || value.value?.length !== names.length) throw new Error("Invalid acceptance structure");
  // Contract structs are canonical sorted maps, so order also excludes duplicates.
  return Object.fromEntries(value.value.map(({ key, val }, i) => {
    if (key.type !== "scvSymbol" || key.sym.asStringOrBytes() !== names[i] || val.type !== shape[names[i]]) {
      throw new Error("Invalid acceptance field");
    }
    return [names[i], val];
  }));
}
const digest = (value: xdr.ScVal) => hash(hex(scValToNative(value)));

export function reviewConfigValue(config: ReviewConfig): xdr.ScVal {
  const c = exact(config, "verifier delegation registry issuer policy controller evaluation_model benchmark inference_model profile");
  const pins = ["verifier", "delegation", "registry", "issuer"].map(name => {
    const pin = exact(c[name], "address wasm");
    return [name, contract(pin.address), hash(pin.wasm, true)] as const;
  });
  if (new Set(pins.map(([, target]) => target)).size !== pins.length) throw new Error("Distinct pinned contracts required");
  return map({
    ...Object.fromEntries(pins.map(([name, target, wasm]) => [name, map({ address: address(target), wasm: id(wasm) })])),
    policy: id(hash(c.policy, true)), controller: address(identity(c.controller)),
    evaluation_model: scalar(c.evaluation_model), benchmark: scalar(c.benchmark),
    inference_model: scalar(c.inference_model), profile: id(hash(c.profile, true)),
  });
}
export function reviewRequestValue(request: ReviewRequest): xdr.ScVal {
  const r = exact(request, "subject passport content request_id input");
  return map({
    subject: address(identity(r.subject)), passport: id(hash(r.passport, true)), content: id(hash(r.content, true)),
    request_id: id(hash(r.request_id, true)), input: scalar(r.input),
  });
}

/** SHA-256 of the SCVal XDR tuple (ZREV1, network, application, execute, Config, Request).
 * Derive this before asking for a grant or an inference; both must name it. */
export async function reviewAction(trust: ReviewTrust, request: ReviewRequest): Promise<string> {
  const sha = async (data: Uint8Array) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(data))));
  const tuple = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("ZREV1"), id(await sha(new TextEncoder().encode(Networks.TESTNET))),
    address(contract(trust.application)), xdr.ScVal.scvSymbol("execute"),
    reviewConfigValue(trust.config), reviewRequestValue(request),
  ]);
  return sha(tuple.toXDR());
}

export function decodeAcceptance(value: xdr.ScVal): ReviewAcceptance | null {
  if (value.type === "scvVoid") return null;
  const v = fields(value, { request: "scvMap", inference: "scvBytes", grant: "scvBytes", accepted_at: "scvU32" });
  const r = fields(v.request, { subject: "scvAddress", passport: "scvBytes", content: "scvBytes",
    request_id: "scvBytes", input: "scvU256" });
  const accepted_at = scValToNative(v.accepted_at);
  if (!Number.isInteger(accepted_at) || accepted_at <= 0) throw new Error("Invalid acceptance ledger");
  const request = {
    subject: identity(scValToNative(r.subject)), passport: digest(r.passport), content: digest(r.content),
    request_id: digest(r.request_id), input: scValToNative(r.input).toString(16).padStart(64, "0"),
  };
  reviewRequestValue(request);
  return { request, inference: digest(v.inference), grant: digest(v.grant), accepted_at };
}

/** Independent pins, exact Testnet, no signing or submission. */
export class ReviewClient {
  readonly trust: Readonly<ReviewTrust>;
  private readonly transport: ZyronixClient;

  constructor(trust: ReviewTrust, source: string, readonly server = new rpc.Server(TESTNET_RPC)) {
    this.trust = Object.freeze(structuredClone(trust));
    const { application, applicationWasm, config } = this.trust;
    reviewConfigValue(config);
    hash(applicationWasm, true);
    if ([config.verifier, config.delegation, config.registry, config.issuer].some(pin => pin.address === contract(application))) {
      throw new Error("The application must be distinct from its dependencies");
    }
    this.transport = new ZyronixClient(application, source, server, Networks.TESTNET);
  }

  /** Check all five executables, both dependency bindings and the stored configuration. */
  async assertBinding(): Promise<void> {
    const { application, applicationWasm, config: c } = this.trust;
    const source = this.transport.source;
    await new BlsClient(application, source, this.server).assertIssuer(applicationWasm);
    await new BlsClient(c.verifier.address, source, this.server).assertIssuer(c.verifier.wasm);
    await new DelegationClient({ target: c.delegation.address, targetWasm: c.delegation.wasm,
      registry: c.registry.address, registryWasm: c.registry.wasm, issuer: c.issuer.address,
      issuerWasm: c.issuer.wasm, policy: c.policy }, source, this.server).assertBinding();
    const stored = await this.transport.read("config");
    if (stored.toXDR("base64") !== reviewConfigValue(c).toXDR("base64")) throw new Error("Pinned review configuration mismatch");
  }

  /** The locally derived action, cross-checked against the pinned application. */
  async action(request: ReviewRequest): Promise<string> {
    const expected = await reviewAction(this.trust, request);
    await this.assertBinding();
    const actual = await this.transport.read("action", reviewRequestValue(request));
    if (actual.type !== "scvBytes" || digest(actual) !== expected) throw new Error("Review action mismatch");
    return expected;
  }

  /** Historical application acceptance. Null means none was recorded; neither is live authorization. */
  async receipt(request: ReviewRequest): Promise<ReviewAcceptance | null> {
    const action = await this.action(request);
    const value = decodeAcceptance(await this.transport.read("receipt", id(action)));
    if (value && reviewRequestValue(value.request).toXDR("base64") !== reviewRequestValue(request).toXDR("base64")) {
      throw new Error("Acceptance disagrees with the expected request");
    }
    return value;
  }

  /** Unsigned. Simulate separately, then compare the consent tree with `consent` before signing. */
  execute(request: ReviewRequest, inference: string, grant: string): xdr.Operation {
    return this.transport.contract.call("execute", reviewRequestValue(request), id(hash(inference, true)), id(hash(grant, true)));
  }

  /** The only invocation tree the subject should authorize for `execute`. */
  async consent(request: ReviewRequest, inference: string, grant: string): Promise<xdr.SorobanAuthorizedInvocation> {
    const action = id(await reviewAction(this.trust, request));
    const node = (operation: xdr.Operation, subInvocations: xdr.SorobanAuthorizedInvocation[]) => {
      const { body } = operation;
      if (body.type !== "invokeHostFunction" || body.value.hostFunction.type !== "hostFunctionTypeInvokeContract") {
        throw new Error("Expected a contract invocation");
      }
      return new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(body.value.hostFunction.value),
        subInvocations,
      });
    };
    const child = (target: string, method: string, reference: string) => {
      const call = new ZyronixClient(target, this.transport.source, this.server, Networks.TESTNET).contract
        .call(method, id(reference), address(request.subject), action);
      return node(call, []);
    };
    const { verifier, delegation } = this.trust.config;
    return node(this.execute(request, inference, grant), [
      child(verifier.address, "consume", inference), child(delegation.address, "submit", grant),
    ]);
  }
}

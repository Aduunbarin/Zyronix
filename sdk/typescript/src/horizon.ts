/** Experimental Testnet Horizon2. No signing, submission or arbitrary dispatch. */
import {
  Account, Contract, Networks, nativeToScVal, rpc, scValToNative, StrKey, xdr,
} from "@stellar/stellar-sdk";
import {
  address, buildOperation, hex, id, requiresRestoration, TESTNET_RPC,
  type VerifyingKey, type Proof,
} from "./index.js";
import { BLS_FR, BlsClient, blsKeyValue, blsProofValue } from "./bls.js";

export const HORIZON_RELATION = "horizon2-bls12-381-inference-v1";

export interface HorizonTrust {
  network: string;
  verifier: string;
  verifierWasm: string;
  profile: string;
  keyDigest: string;
  model: string;
}
export interface HorizonRequest {
  subject: string;
  nonce: string;
  action: string;
  input: string;
  expiresAt: number;
}
export interface HorizonReceipt extends HorizonRequest {
  profile: string;
  model: string;
  output: 0 | 1;
  issuedAt: number;
  consumed: boolean;
}

type ErrorCode = "INVALID" | "PIN" | "REQUEST" | "DEADLINE" | "RESTORE" |
  "SIMULATION" | "AUTH" | "FEE" | "RECEIPT" | "DENIED";

export class HorizonError extends Error {
  constructor(readonly code: ErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "HorizonError";
  }
}

function check(condition: unknown, code: ErrorCode, message: string): asserts condition {
  if (!condition) throw new HorizonError(code, message);
}

function digest(value: unknown, allowZero = false): string {
  check(typeof value === "string" && value.length === 64 && !/[^0-9a-f]/.test(value) &&
    (allowZero || value !== "0".repeat(64)), "INVALID", "Expected a canonical 32-byte digest");
  return value;
}

function field(value: unknown, allowZero = false) {
  const n = BigInt("0x" + digest(value, allowZero));
  check(n < BLS_FR, "INVALID", "Invalid BLS scalar");
  return nativeToScVal(n, {type: "u256"});
}

function ledger(n: number) {
  check(Number.isInteger(n) && n > 0 && n <= 0xffffffff, "DEADLINE", "Invalid ledger");
  return n;
}

function subject(s: string) {
  check(typeof s === "string" && StrKey.isValidEd25519PublicKey(s) &&
    StrKey.decodeEd25519PublicKey(s).some(Boolean), "INVALID", "Expected a subject account");
}

function trusted(t: HorizonTrust) {
  check(t.network === Networks.TESTNET && typeof t.verifier === "string" &&
    StrKey.isValidContract(t.verifier) && StrKey.decodeContract(t.verifier).some(Boolean),
    "PIN", "Expected Testnet and a verifier contract");
  digest(t.verifierWasm);
  digest(t.profile);
  digest(t.keyDigest);
  field(t.model);
}

function validate(r: HorizonRequest) {
  subject(r.subject);
  digest(r.action);
  field(r.input);
  check(parseInt(digest(r.nonce).slice(0, 8), 16) === ledger(r.expiresAt) &&
    r.nonce.slice(8) !== "0".repeat(56), "DEADLINE", "Invalid nonce entropy or expiry");
}

export function horizonNonce(expiresAt: number): string {
  const nonce = new Uint8Array(32);
  new DataView(nonce.buffer).setUint32(0, ledger(expiresAt), false);
  crypto.getRandomValues(nonce.subarray(4));
  check(nonce.subarray(4).some(Boolean), "INVALID", "Missing nonce entropy");
  return hex(nonce);
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const raw = (s: string) => Uint8Array.from(s.match(/../g)!, pair => parseInt(pair, 16));
async function sha(...parts: Uint8Array[]) {
  const input = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    input.set(part, offset);
    offset += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
}

/** Nine raw 32-byte fields in Horizon2 v1 order. No StrKey or hex text in the digest. */
export async function horizonContext(trust: HorizonTrust, request: HorizonRequest): Promise<string> {
  const t = {...trust}, r = {...request};
  trusted(t);
  validate(r);
  const bytes = await sha(utf8("ZYRONIX/HORIZON2/V1/REQUEST\0"), await sha(utf8(t.network)),
    StrKey.decodeContract(t.verifier), raw(t.profile), StrKey.decodeEd25519PublicKey(r.subject),
    raw(r.nonce), raw(r.action), raw(t.keyDigest), raw(t.model), raw(r.input));
  bytes[0] = 0;
  return hex(bytes);
}

/** This ID is scoped to the verifier, and alone does not bind the action or input. */
export async function horizonReceiptId(profile: string, request: HorizonRequest): Promise<string> {
  validate(request);
  const tuple = xdr.ScVal.scvVec([xdr.ScVal.scvBytes(utf8("ZYRONIX/HORIZON2/V1/RECEIPT")),
    id(digest(profile)), address(request.subject), id(request.nonce)]);
  return hex(await sha(tuple.toXDR()));
}

function exact(value: unknown, names: string): asserts value is Record<string, unknown> {
  const keys = names.split(" ");
  check(value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)),
    "INVALID", "Unexpected Horizon proof fields");
}

export async function horizonKeyDigest(key: VerifyingKey) {
  exact(key, "alpha beta gamma delta ic");
  try {
    blsKeyValue(key);
    return hex(await sha(utf8("ZYRONIX/HORIZON2/V1/VK\0"),
      ...[key.alpha, key.beta, key.gamma, key.delta, ...key.ic].map(raw)));
  } catch (cause) {
    throw new HorizonError("INVALID", "Malformed Horizon key", {cause});
  }
}

/** Structural preflight. Only the verifier checks the proof equation and live policy. */
async function parseProof(value: unknown, t: HorizonTrust, r: HorizonRequest) {
  exact(value, "curve relation key inference");
  check(value.curve === "bls12-381" && value.relation === HORIZON_RELATION, "INVALID", "Wrong relation");
  const v = value.inference;
  exact(v, "model_commitment input_commitment context output evidence proof");
  exact(v.proof, "a b c");
  check(v.output === 0 || v.output === 1, "INVALID", "Expected a binary decision");
  check(v.input_commitment === r.input && v.model_commitment === t.model, "REQUEST", "Commitment mismatch");
  const output = xdr.ScVal.scvU32(v.output), evidence = field(v.evidence, true), context = v.context;
  let proof: xdr.ScVal;
  try {
    proof = blsProofValue(v.proof as unknown as Proof);
  } catch (cause) {
    throw new HorizonError("INVALID", "Malformed Horizon proof", {cause});
  }
  check(await horizonKeyDigest(value.key as VerifyingKey) === t.keyDigest, "PIN", "Verification key mismatch");
  check(await horizonContext(t, r) === context, "REQUEST", "Proof context mismatch");
  return [output, evidence, proof] as const;
}

function requestArgs(t: HorizonTrust, r: HorizonRequest) {
  return [id(t.profile), address(r.subject), id(r.nonce), id(r.action), field(r.input)];
}

export async function horizonRecordOperation(trust: HorizonTrust, request: HorizonRequest, vector: unknown) {
  const t = {...trust}, r = {...request};
  trusted(t);
  validate(r);
  const claim = await parseProof(vector, t, r);
  return new Contract(t.verifier).call("record", ...requestArgs(t, r), ...claim);
}

const receiptShape = {
  action: "scvBytes", consumed: "scvBool", expires_at: "scvU32", input_commitment: "scvU256",
  issued_at: "scvU32", model_commitment: "scvU256", nonce: "scvBytes", output: "scvU32",
  profile: "scvBytes", subject: "scvAddress",
} as const;

/** Decode only the exact contract struct. Canonical map order also excludes duplicate fields. */
export function decodeHorizonReceipt(value: xdr.ScVal): HorizonReceipt | null {
  if (value.type === "scvVoid") return null;
  const shape = Object.entries(receiptShape);
  check(value.type === "scvMap" && value.value?.length === shape.length &&
    value.value.every(({key, val}, i) => key.type === "scvSymbol" &&
      key.sym.asStringOrBytes() === shape[i][0] && val.type === shape[i][1]),
    "RECEIPT", "Malformed receipt fields");
  const v = scValToNative(value);
  check((v.output === 0 || v.output === 1) && (!v.consumed || v.output === 1) &&
    ledger(v.issued_at) < ledger(v.expires_at), "RECEIPT", "Inconsistent receipt");
  const r = {
    subject: v.subject, nonce: hex(v.nonce), action: hex(v.action), input: v.input_commitment.toString(16).padStart(64,"0"),
    expiresAt: v.expires_at, profile: digest(hex(v.profile)), model: v.model_commitment.toString(16).padStart(64,"0"),
    issuedAt: v.issued_at, output: v.output, consumed: v.consumed,
  };
  validate(r);
  field(r.model);
  return r;
}

/** Only the subject may be the transaction source. All builders return unsigned transactions. */
export class HorizonClient {
  readonly trust: Readonly<HorizonTrust>;
  private readonly verifier: Contract;

  constructor(trust: HorizonTrust, readonly source: string, readonly server = new rpc.Server(TESTNET_RPC)) {
    this.trust = Object.freeze({...trust});
    trusted(this.trust);
    subject(source);
    this.verifier = new Contract(this.trust.verifier);
  }

  private async simulate(operation: xdr.Operation, write: boolean) {
    const account = write ? await this.server.getAccount(this.source) : new Account(this.source, "0");
    check(account.accountId() === this.source, "AUTH", "Unexpected source account");
    const draft = buildOperation(account, operation, this.trust.network);
    const sim = await this.server.simulateTransaction(draft, undefined, "record");
    if (rpc.Api.isSimulationError(sim)) throw new HorizonError("SIMULATION", sim.error);
    check(!requiresRestoration(sim), "RESTORE", "Restore archived entries first");
    const result = sim.result;
    check(result && Array.isArray(result.auth), "SIMULATION", "Missing simulation result");
    const entry = result.auth[0], fn = entry?.rootInvocation.function;
    const body = operation.body;
    check(write ? result.auth.length === 1 && entry.credentials.type === "sorobanCredentialsSourceAccount" &&
      !entry.rootInvocation.subInvocations.length && fn.type === "sorobanAuthorizedFunctionTypeContractFn" &&
      body.type === "invokeHostFunction" && body.value.hostFunction.type === "hostFunctionTypeInvokeContract" &&
      fn.value.toXDR("base64") === body.value.hostFunction.value.toXDR("base64")
      : result.auth.length === 0, "AUTH", "Unexpected authorization tree");
    return {draft, sim, value: result.retval, at: ledger(sim.latestLedger)};
  }

  private async bind(r: HorizonRequest) {
    const expected = await horizonContext(this.trust, r);
    try {
      await new BlsClient(this.trust.verifier, this.source, this.server).assertIssuer(this.trust.verifierWasm);
    } catch (cause) {
      throw new HorizonError("PIN", "Testnet verifier unavailable or mismatched", {cause});
    }
    // The immutable profile commits to the key and model. Recompute C independently.
    const {value, at} = await this.simulate(this.verifier.call("request_context", ...requestArgs(this.trust, r)), false);
    check(value.type === "scvU256" && scValToNative(value) === BigInt("0x" + expected),
      "PIN", "On-chain request context mismatch");
    return at;
  }

  /** Historical state only, including output zero, consumed and expired receipts. */
  async receipt(request: HorizonRequest): Promise<HorizonReceipt | null> {
    const r = {...request};
    await this.bind(r);
    const ref = await horizonReceiptId(this.trust.profile, r);
    const {value, at} = await this.simulate(this.verifier.call("receipt", id(ref)), false);
    const result = decodeHorizonReceipt(value);
    if (!result) return null;
    check(result.profile === this.trust.profile && result.model === this.trust.model &&
      result.subject === r.subject && result.nonce === r.nonce && result.action === r.action &&
      result.input === r.input && result.issuedAt <= at, "RECEIPT", "Receipt disagrees with expected request");
    return result;
  }

  private async prepare(r: HorizonRequest, op: xdr.Operation, maxFee: number, expected: xdr.ScVal) {
    const {draft, sim, value, at} = await this.simulate(op, true);
    check(at < r.expiresAt, "DEADLINE", "Request expired");
    check(value.toXDR("base64") === expected.toXDR("base64"), "SIMULATION", "Unexpected response");
    const transaction = rpc.assembleTransaction(draft, sim).build();
    const fee = Number(transaction.fee);
    check(Number.isSafeInteger(maxFee) && Number.isSafeInteger(fee) && fee > 0 && fee <= maxFee,
      "FEE", "Prepared fee exceeds the allowed stroops");
    return transaction;
  }

  async record(request: HorizonRequest, vector: unknown, maxFee: number) {
    const r = {...request};
    check(r.subject === this.source, "AUTH", "Source must be the subject");
    const op = await horizonRecordOperation(this.trust, r, vector);
    check(await this.bind(r) < r.expiresAt, "DEADLINE", "Request expired");
    return this.prepare(r, op, maxFee, id(await horizonReceiptId(this.trust.profile, r)));
  }

  async consume(request: HorizonRequest, maxFee: number) {
    const r = {...request};
    check(r.subject === this.source, "AUTH", "Source must be the subject");
    const receipt = await this.receipt(r);
    check(receipt && receipt.output === 1 && !receipt.consumed, "DENIED", "No unconsumed positive receipt");
    const ref = await horizonReceiptId(this.trust.profile, r);
    const op = this.verifier.call("consume", id(ref), address(r.subject), id(r.action));
    return this.prepare(r, op, maxFee, xdr.ScVal.scvVoid());
  }
}

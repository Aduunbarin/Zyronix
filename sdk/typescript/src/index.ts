import {
  Account, Address, BASE_FEE, Contract, Networks, TransactionBuilder, nativeToScVal,
  rpc, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import type { Keypair, Transaction } from "@stellar/stellar-sdk";

export const TESTNET_RPC = "https://soroban-testnet.stellar.org";
export const FR_MODULUS = BigInt("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");

export interface Proof { a: string; b: string; c: string }
export interface VerifyingKey {
  alpha: string;
  beta: string;
  gamma: string;
  delta: string;
  ic: string[];
}
export interface Evaluation {
  model_commitment: string;
  benchmark_commitment: string;
  context: string;
  score: number;
  evidence: string;
  proof: Proof;
}
export interface Certificate {
  profile: string;
  subject: string;
  score: number;
  evidence: string;
  nonce: string;
  issued_at: number;
  revoked: boolean;
}
export interface Policy {
  profile: string;
  min_score: number;
  max_age_ledgers: number;
  active: boolean;
}
export interface AdminNomination { successor: string; id: number; expires_at: number }
export interface Artifact { owner: string; commitment: string }
export interface Profile { model: string; benchmark: string; circuit: string; key: VerifyingKey }

function hexArray(value: string, width: number): Uint8Array {
  if (typeof value !== "string" || value.length !== width * 2 || !/^[0-9a-f]+$/i.test(value)) {
    throw new Error(`Expected ${width} bytes of hexadecimal`);
  }
  return Uint8Array.from(value.match(/../g)!, (byte) => Number.parseInt(byte, 16));
}

export function hex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
export const id = (value: string) => xdr.ScVal.scvBytes(hexArray(value, 32));
const point = (value: string, width: number) => xdr.ScVal.scvBytes(hexArray(value, width));
export const address = (value: string) => Address.fromString(value).toScVal();

export function scalar(value: string): xdr.ScVal {
  const bytes = hexArray(value, 32);
  const number = BigInt(`0x${hex(bytes)}`);
  if (number >= FR_MODULUS) throw new Error("Non-canonical BN254 Fr value");
  return nativeToScVal(number, { type: "u256" });
}

export function fieldHex(value: bigint): string {
  if (value < 0n || value >= FR_MODULUS) throw new Error("Non-canonical BN254 Fr value");
  return value.toString(16).padStart(64, "0");
}

function u32(value: number): xdr.ScVal {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error("Expected a u32");
  }
  return xdr.ScVal.scvU32(value);
}

function struct(fields: Record<string, xdr.ScVal>): xdr.ScVal {
  return scvSortedMap(Object.entries(fields).map(([name, val]) => new xdr.ScMapEntry({
    key: xdr.ScVal.scvSymbol(name), val,
  })));
}

function decodePolicy(value: { profile: Uint8Array; min_score: number; max_age_ledgers: number; active: boolean } | null | undefined): Policy | null {
  return value == null ? null : {
    profile: hex(value.profile), min_score: value.min_score,
    max_age_ledgers: value.max_age_ledgers, active: value.active,
  };
}

export function proofValue(proof: Proof): xdr.ScVal {
  return struct({ a: point(proof.a, 64), b: point(proof.b, 128), c: point(proof.c, 64) });
}

export function keyValue(key: VerifyingKey): xdr.ScVal {
  if (key.ic.length !== 6) throw new Error("Expected six verification-key coefficients");
  return struct({
    alpha: point(key.alpha, 64),
    beta: point(key.beta, 128),
    gamma: point(key.gamma, 128),
    delta: point(key.delta, 128),
    ic: xdr.ScVal.scvVec(key.ic.map((entry) => point(entry, 64))),
  });
}

export function buildOperation(account: Account, operation: xdr.Operation, passphrase: string): Transaction {
  return new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: passphrase })
    .addOperation(operation).setTimeout(180).build();
}

export function requiresRestoration(simulation: rpc.Api.SimulateTransactionSuccessResponse): boolean {
  if (rpc.Api.isSimulationRestore(simulation)) return true;
  const extension = simulation.transactionData.build().ext;
  return extension.type === "resourceExt" && extension.resourceExt.archivedSorobanEntries.length > 0;
}

export async function submit(
  server: rpc.Server, operation: xdr.Operation, signer: Keypair, passphrase: string,
) {
  const account = await server.getAccount(signer.publicKey());
  const draft = buildOperation(account, operation, passphrase);
  const simulation = await server.simulateTransaction(draft);
  if (rpc.Api.isSimulationError(simulation)) throw new Error(simulation.error);
  if (requiresRestoration(simulation)) throw new Error("Restore archived ledger entries before submitting");
  const prepared = rpc.assembleTransaction(draft, simulation).build();
  // This helper signs only as the transaction source. Use the returned operation builders for multi-party auth.
  if (simulation.result?.auth.some((entry) => entry.credentials.type !== "sorobanCredentialsSourceAccount")) {
    throw new Error("This operation requires additional Soroban authorization");
  }
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR" || sent.status === "TRY_AGAIN_LATER") {
    throw new Error(`Transaction submission returned ${sent.status} ${sent.errorResult?.toXDR("base64") ?? ""}`);
  }
  const result = await server.pollTransaction(sent.hash, { attempts: 24 });
  if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Transaction ${sent.hash} returned ${result.status}`);
  }
  return {
    hash: sent.hash,
    ledger: result.ledger,
    value: result.returnValue,
    instructions: Number(simulation.transactionData.build().resources.instructions),
  };
}

export class ZyronixClient {
  readonly contract: Contract;

  constructor(
    contractId: string,
    readonly source: string,
    readonly server = new rpc.Server(TESTNET_RPC),
    readonly passphrase: string = Networks.TESTNET,
  ) {
    this.contract = new Contract(contractId);
  }

  async read(method: string, ...args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const account = new Account(this.source, "0");
    const draft = buildOperation(account, this.contract.call(method, ...args), this.passphrase);
    const simulation = await this.server.simulateTransaction(draft);
    if (rpc.Api.isSimulationError(simulation)) throw new Error(simulation.error);
    if (requiresRestoration(simulation)) throw new Error("Ledger entries require restoration");
    if (!simulation.result) throw new Error("Stellar RPC did not return a simulation result");
    return simulation.result.retval;
  }

  async context(profile: string, subject: string, nonce: string): Promise<string> {
    return fieldHex(scValToNative(await this.read("context", id(profile), address(subject), id(nonce))));
  }

  async certificate(certificate: string): Promise<Certificate | null> {
    const value = scValToNative(await this.read("certificate", id(certificate)));
    return value == null ? null : {
      profile: hex(value.profile),
      subject: value.subject,
      score: value.score,
      evidence: fieldHex(value.evidence),
      nonce: hex(value.nonce),
      issued_at: value.issued_at,
      revoked: value.revoked,
    };
  }

  async policy(policyId: string): Promise<Policy | null> {
    return decodePolicy(scValToNative(await this.read("policy", id(policyId))));
  }

  async policyHead(policyId: string): Promise<number | null> {
    return scValToNative(await this.read("policy_head", id(policyId))) ?? null;
  }

  async policyVersion(policyId: string, version: number): Promise<Policy | null> {
    return decodePolicy(scValToNative(await this.read("policy_version", id(policyId), u32(version))));
  }

  async admin(): Promise<string> {
    return scValToNative(await this.read("admin"));
  }

  async pendingAdmin(): Promise<AdminNomination | null> {
    return scValToNative(await this.read("pending_admin")) ?? null;
  }

  async artifact(kind: "model" | "benchmark", artifactId: string): Promise<Artifact | null> {
    const value = scValToNative(await this.read(kind, id(artifactId)));
    return value == null ? null : { owner: value.owner, commitment: fieldHex(value.commitment) };
  }

  async profile(profileId: string): Promise<Profile | null> {
    const value = scValToNative(await this.read("profile", id(profileId)));
    return value == null ? null : {
      model: hex(value.model),
      benchmark: hex(value.benchmark),
      circuit: hex(value.circuit),
      key: {
        alpha: hex(value.key.alpha), beta: hex(value.key.beta),
        gamma: hex(value.key.gamma), delta: hex(value.key.delta),
        ic: value.key.ic.map(hex),
      },
    };
  }

  async profileActive(profileId: string): Promise<boolean> {
    return scValToNative(await this.read("profile_active", id(profileId)));
  }

  async satisfies(policy: string, certificate: string, subject: string): Promise<boolean> {
    return scValToNative(await this.read("satisfies", id(policy), id(certificate), address(subject)));
  }

  async satisfiesVersion(policy: string, version: number, certificate: string, subject: string): Promise<boolean> {
    return scValToNative(await this.read("satisfies_version", id(policy), u32(version), id(certificate), address(subject)));
  }

  registerArtifact(kind: "model" | "benchmark", artifact: Artifact): xdr.Operation {
    return this.contract.call(`register_${kind}`, struct({
      owner: address(artifact.owner), commitment: scalar(artifact.commitment),
    }));
  }

  registerProfile(profileId: string, profile: Profile): xdr.Operation {
    return this.contract.call("register_profile", id(profileId), struct({
      model: id(profile.model), benchmark: id(profile.benchmark), circuit: id(profile.circuit),
      key: keyValue(profile.key),
    }));
  }

  setPolicy(policyId: string, policy: Policy): xdr.Operation {
    if (typeof policy.active !== "boolean") throw new Error("Policy active must be a boolean");
    return this.contract.call("set_policy", id(policyId), struct({
      profile: id(policy.profile), min_score: u32(policy.min_score),
      max_age_ledgers: u32(policy.max_age_ledgers), active: xdr.ScVal.scvBool(policy.active),
    }));
  }

  nominateAdmin(successor: string, expiresAt: number): xdr.Operation {
    return this.contract.call("nominate_admin", address(successor), u32(expiresAt));
  }

  acceptAdmin(nominationId: number): xdr.Operation {
    return this.contract.call("accept_admin", u32(nominationId));
  }

  cancelAdmin(nominationId: number): xdr.Operation {
    return this.contract.call("cancel_admin", u32(nominationId));
  }

  certify(profile: string, subject: string, nonce: string, evaluation: Evaluation): xdr.Operation {
    return this.contract.call("certify", id(profile), address(subject), u32(evaluation.score),
      scalar(evaluation.evidence), id(nonce), proofValue(evaluation.proof));
  }

  revoke(certificate: string): xdr.Operation {
    return this.contract.call("revoke", id(certificate));
  }

  disableProfile(profile: string): xdr.Operation {
    return this.contract.call("disable_profile", id(profile));
  }
}

export { inspectPublicProof } from "./artifacts.js";
export type { PublicRelation } from "./artifacts.js";

export * from "./horizon.js";

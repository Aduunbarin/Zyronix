import { Networks, StrKey, rpc, xdr } from "@stellar/stellar-sdk";
import { TESTNET_RPC, address, buildOperation, hex, id, requiresRestoration } from "../sdk/typescript/src/index.js";
import { BlsClient, admissionValue, blsVerifyArgs, challengeConfigValue, challengeSeal, policyValue } from "../sdk/typescript/src/bls.js";
import type { BlsPackage, BlsRelation } from "../sdk/typescript/src/bls.js";
import { load, positive } from "./inference.js";
import { recordedAuthorizers } from "./passport.js";

export const coreUsage = `zyronix core-v2
Offline
  core-v2 seal TRUST WINDOWS BENCHMARK_COMMITMENT OPENING_FILE
Read
  core-v2 profile TRUST PROFILE
  core-v2 context TRUST PROFILE SUBJECT NONCE
  core-v2 certificate TRUST CERTIFICATE
  core-v2 policy TRUST POLICY
  core-v2 check TRUST POLICY CERTIFICATE SUBJECT
  core-v2 challenge TRUST ROUND [SUBJECT]
Prepare unsigned XDR
  core-v2 admit TRUST ADMISSION MAX_FEE_STROOPS
  core-v2 disable TRUST PROFILE MAX_FEE_STROOPS
  core-v2 publish-policy TRUST POLICY_JSON MAX_FEE_STROOPS
  core-v2 certify TRUST PROFILE SUBJECT NONCE VECTOR MAX_FEE_STROOPS
  core-v2 revoke TRUST CERTIFICATE MAX_FEE_STROOPS
  core-v2 challenge-create TRUST CONFIG MAX_FEE_STROOPS
  core-v2 challenge-commit TRUST ROUND SUBJECT MODEL_COMMITMENT MAX_FEE_STROOPS
  core-v2 challenge-reveal TRUST ROUND BENCHMARK_COMMITMENT OPENING_FILE MAX_FEE_STROOPS
  core-v2 challenge-cancel TRUST ROUND MAX_FEE_STROOPS
  core-v2 challenge-finish TRUST ROUND MAX_FEE_STROOPS
  core-v2 challenge-submit TRUST ROUND PROFILE SUBJECT VECTOR MAX_FEE_STROOPS
TRUST is JSON with network, issuer and issuerWasm. Choose these independently of any proof.
OPENING_FILE is JSON with one opening field. Keep it private until the reveal.
Stellar Testnet only. Set ZYRONIX_SOURCE_ACCOUNT to a public account. No signing key is read
and nothing is submitted. Every listed authorizer must approve before submission.`;

type Server = rpc.Server;
interface Trust { network: string; issuer: string; issuerWasm: string }
/** Authorizers known in advance, plus how many unknown ones (the administrator) the contract adds. */
interface Plan { operation: xdr.Operation; signers: string[]; others: number; returns: "id" | "void" | "phase"; expected?: string }

const arity = new Map([
  ["seal", 5], ["profile", 3], ["context", 5], ["certificate", 3], ["policy", 3], ["check", 5],
  ["admit", 4], ["disable", 4], ["publish-policy", 4], ["certify", 7], ["revoke", 4],
  ["challenge-create", 4], ["challenge-commit", 6], ["challenge-reveal", 6],
  ["challenge-cancel", 4], ["challenge-finish", 4], ["challenge-submit", 7],
]);
const relations: Record<string, BlsRelation> = {
  ReferenceExact: "bls-reference-exact-v1", AtlasThreshold: "atlas16-bls12-381-threshold-v1",
};

function connect(trust: Trust, server?: Server) {
  const source = process.env.ZYRONIX_SOURCE_ACCOUNT;
  if (!source || !StrKey.isValidEd25519PublicKey(source)) {
    throw new Error("Set ZYRONIX_SOURCE_ACCOUNT to a public Stellar account");
  }
  const endpoint = new URL(process.env.ZYRONIX_RPC_URL ?? TESTNET_RPC);
  const allowHttp = endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
  if (endpoint.username || endpoint.password || (endpoint.protocol !== "https:" && !allowHttp)) {
    throw new Error("Use HTTPS RPC or HTTP on a loopback address without URL credentials");
  }
  return { source, client: new BlsClient(trust.issuer, source, server ?? new rpc.Server(endpoint.toString(), { allowHttp })) };
}

/** The contract derives each record ID this way, so a returned ID or record can be checked locally. */
async function contentId(domain: string, ...values: xdr.ScVal[]) {
  const preimage = Uint8Array.from(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(domain), ...values]).toXDR());
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", preimage)));
}

function opening(path: string): string {
  return load(path, "opening").opening;
}

async function admitted(client: BlsClient, profile: string) {
  const record = await client.admission(profile);
  if (!record) throw new Error("Profile is not admitted by the pinned issuer");
  const relation = Array.isArray(record.relation) && record.relation.length === 1 ? relations[record.relation[0]] : undefined;
  if (!relation) throw new Error("Unknown admitted relation");
  // The profile ID is a digest of the whole admission, so RPC cannot substitute a key.
  const admission = { ...record, relation };
  if (await contentId("ZPROFV2", admissionValue(admission)) !== profile) throw new Error("Admission does not match the profile ID");
  return admission;
}

/** The proof must be for this admitted key, these commitments and this subject and nonce. */
async function bound(client: BlsClient, profile: string, subject: string, nonce: string, path: string) {
  const proof: BlsPackage = load(path);
  const admission = await admitted(client, profile);
  if (!await client.profileActive(profile)) throw new Error("Profile is disabled");
  blsVerifyArgs(proof, admission.relation);
  const { evaluation, key } = proof;
  const same = (["alpha", "beta", "gamma", "delta"] as const).every(name => key[name] === admission.key[name]) &&
    key.ic.length === admission.key.ic.length && key.ic.every((point, i) => point === admission.key.ic[i]);
  if (!same) throw new Error("Proof uses a different verification key");
  if (evaluation.model_commitment !== admission.model_commitment || evaluation.benchmark_commitment !== admission.benchmark_commitment) {
    throw new Error("Proof commitments differ from the admitted profile");
  }
  if (evaluation.context !== await client.blsContext(profile, subject, nonce)) {
    throw new Error("Proof is bound to a different subject, nonce, profile or issuer");
  }
  return { proof, relation: admission.relation };
}

async function challengeRound(client: BlsClient, round: string) {
  const record = await client.challenge(round);
  if (!record) return null;
  const { config, ...state } = record;
  const checked = { ...config, seal: hex(config.seal), round_salt: hex(config.round_salt) };
  if (await contentId("ZROUNDV2", challengeConfigValue(checked)) !== round) throw new Error("Challenge does not match its ID");
  return { config: checked, ...state };
}

async function plan(client: BlsClient, command: string, args: string[]): Promise<Plan> {
  const [first, second, third, fourth] = args;
  switch (command) {
    case "admit": {
      const admission = load(first);
      const value = admissionValue(admission);
      return { operation: client.admit(admission), signers: [admission.model_owner, admission.benchmark_owner],
        others: 1, returns: "id", expected: await contentId("ZPROFV2", value) };
    }
    case "publish-policy": {
      const policy = load(first, "profile minimum max_age_ledgers");
      if (!await client.profileActive(policy.profile)) throw new Error("Profile is missing or disabled");
      return { operation: client.publishPolicy(policy), signers: [], others: 1, returns: "id",
        expected: await contentId("ZPOLV2", policyValue(policy)) };
    }
    case "disable": return { operation: client.blsDisable(first), signers: [], others: 1, returns: "void" };
    case "revoke": return { operation: client.blsRevoke(first), signers: [], others: 1, returns: "void" };
    case "certify": {
      const { proof, relation } = await bound(client, first, second, third, fourth);
      return { operation: client.blsCertify(first, second, third, proof, relation), signers: [second], others: 0, returns: "id",
        expected: await contentId("ZCERTV2", id(first), address(second), id(third)) };
    }
    case "challenge-create": {
      const config = load(first, "curator seal round_salt commit_end reveal_end submit_end");
      return { operation: client.challengeCreate(config), signers: [config.curator], others: 0, returns: "id",
        expected: await contentId("ZROUNDV2", challengeConfigValue(config)) };
    }
    case "challenge-commit":
      return { operation: client.challengeCommit(first, second, third), signers: [second], others: 0, returns: "void" };
    case "challenge-submit": {
      const nonce = await client.challengeNonce(first, third);
      const { proof, relation } = await bound(client, second, third, nonce, fourth);
      if (relation !== relations.AtlasThreshold) throw new Error("Challenges accept Atlas16 profiles only");
      return { operation: client.challengeSubmit(first, second, third, proof), signers: [third], others: 0, returns: "id",
        expected: await contentId("ZCERTV2", id(second), address(third), id(nonce)) };
    }
  }
  const round = await challengeRound(client, first);
  if (!round) throw new Error("Challenge not found");
  const { seal, ...windows } = round.config;
  const { curator } = windows;
  if (command === "challenge-cancel") return { operation: client.challengeCancel(first), signers: [curator], others: 0, returns: "void" };
  if (command === "challenge-finish") return { operation: client.challengeFinish(first), signers: [], others: 0, returns: "phase" };
  if (command === "challenge-reveal") {
    const secret = opening(third);
    if (await challengeSeal(client.contract.contractId(), windows, second, secret) !== seal) {
      throw new Error("Benchmark and opening do not match the sealed challenge");
    }
    return { operation: client.challengeReveal(first, second, secret), signers: [curator], others: 0, returns: "void" };
  }
  throw new Error(coreUsage);
}

async function prepare(client: BlsClient, source: string, trust: Trust, command: string, work: Plan, maxFee: number) {
  const { operation, signers, others, returns, expected } = work;
  const account = await client.server.getAccount(source);
  if (account.accountId() !== source) throw new Error("Unexpected source account");
  const draft = buildOperation(account, operation, Networks.TESTNET);
  const simulation = await client.server.simulateTransaction(draft, undefined, "record");
  if (rpc.Api.isSimulationError(simulation)) throw new Error(`Simulation failed: ${simulation.error}`);
  if (requiresRestoration(simulation)) throw new Error("Restore archived ledger entries first");
  if (!simulation.result) throw new Error("Missing simulation result");
  const { retval, auth } = simulation.result;
  const authorizers = [...new Set(recordedAuthorizers(auth, operation, source))];
  const known = new Set(signers);
  if ([...known].some(signer => !authorizers.includes(signer)) ||
      authorizers.filter(address => !known.has(address)).length > others || authorizers.length < others) {
    throw new Error("Simulation returned unexpected authorizers");
  }
  let result: string | undefined;
  if (returns === "id") {
    if (retval.type !== "scvBytes" || retval.value.value.length !== 32) throw new Error("Unexpected simulation result");
    result = hex(retval.value.value);
    if (expected && result !== expected) throw new Error("Simulated ID differs from the locally derived ID");
  } else if (retval.type !== (returns === "void" ? "scvVoid" : "scvVec")) throw new Error("Unexpected simulation result");
  const transaction = rpc.assembleTransaction(draft, simulation).build();
  const fee = Number(transaction.fee);
  if (!Number.isSafeInteger(fee) || fee < 1 || fee > maxFee) {
    throw new Error(`Estimated fee ${transaction.fee} stroops exceeds the limit of ${maxFee}`);
  }
  return { operation: command, network: trust.network, issuer: trust.issuer, ...(result && { id: result }), source,
    authorizers, separateAuthorizations: authorizers.filter(address => address !== source),
    authorizationEntries: auth.length,
    feeStroops: fee, simulationLedger: simulation.latestLedger, unsignedXdr: transaction.toXDR(), submitted: false };
}

function plain(value: unknown): unknown {
  if (value instanceof Uint8Array) return hex(value);
  if (typeof value === "bigint") return value.toString(16).padStart(64, "0");
  if (Array.isArray(value)) return value.map(plain);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plain(v)]));
  return value ?? null;
}

export async function runCore(args: string[], server?: Server): Promise<Record<string, unknown>> {
  const [command, pins, ...rest] = args;
  const challenge = command === "challenge" && (args.length === 3 || args.length === 4);
  if (!challenge && arity.get(command) !== args.length) throw new Error(coreUsage);
  if ((process.env.ZYRONIX_NETWORK_PASSPHRASE ?? Networks.TESTNET) !== Networks.TESTNET) {
    throw new Error("Core V2 requires Stellar Testnet");
  }
  const trust: Trust = load(pins, "network issuer issuerWasm");
  if (trust.network !== Networks.TESTNET || !StrKey.isValidContract(trust.issuer) || !/^[0-9a-f]{64}$/.test(trust.issuerWasm)) {
    throw new Error("Expected Testnet, an issuer contract and a lowercase WASM hash");
  }
  const [first, second, third] = rest;
  if (command === "seal") {
    const windows = load(first, "curator round_salt commit_end reveal_end submit_end");
    return { issuer: trust.issuer, seal: await challengeSeal(trust.issuer, windows, second, opening(third)) };
  }
  const write = !challenge && !["profile", "context", "certificate", "policy", "check"].includes(command);
  const maxFee = write ? positive(rest[rest.length - 1]) : 0;
  const { source, client } = connect(trust, server);
  await client.assertIssuer(trust.issuerWasm);
  if (write) return prepare(client, source, trust, command, await plan(client, command, rest), maxFee);
  const from = { network: trust.network, issuer: trust.issuer };
  switch (command) {
    case "profile": return { ...from, profile: first, admission: await admitted(client, first), active: await client.profileActive(first),
      setupReview: "not established by admission" };
    case "context": return { ...from, context: await client.blsContext(first, second, third) };
    case "certificate": return { ...from, certificate: first, record: await client.blsCertificate(first), policyEvaluated: false };
    case "policy": {
      const policy = await client.blsPolicy(first);
      if (policy && await contentId("ZPOLV2", policyValue(policy)) !== first) throw new Error("Policy does not match its ID");
      return { ...from, policy: first, record: policy };
    }
    case "check": return { ...from, satisfied: await client.blsSatisfies(first, second, third) };
    default: return { ...from, round: first, challenge: plain(await challengeRound(client, first)), ...(second && {
      model: await client.challengeModel(first, second), nonce: await client.challengeNonce(first, second),
      result: plain(await client.challengeResult(first, second)) }) };
  }
}

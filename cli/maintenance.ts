import { readFileSync } from "node:fs";
import {
  Account, Address, BASE_FEE, Keypair, Networks, Operation, SorobanDataBuilder,
  StrKey, TransactionBuilder, rpc, xdr,
} from "@stellar/stellar-sdk";
import { hex, id, TESTNET_RPC } from "../sdk/typescript/src/index.js";

export const maintenanceUsage = `zyronix maintenance
  maintenance check RECEIPT
  maintenance renew RECEIPT EXTEND_TO MAX_FEE_STROOPS [--submit]
  maintenance restore RECEIPT MAX_FEE_STROOPS [--rent-buffer STROOPS] [--submit]
Writes default to simulation. Set ZYRONIX_SOURCE_ACCOUNT for simulation or ZYRONIX_SOURCE_SECRET to sign.
Set ZYRONIX_RPC_URL and ZYRONIX_NETWORK_PASSPHRASE for a loopback Standalone deployment.`;

const artifactKeys = {
  model: "Model",
  benchmark: "Benchmark",
  profile: "Profile",
  policy: "Policy",
  certificate: "Certificate",
} as const;
const u32Max = 0xffff_ffff;

interface ChallengeStorage {
  round: string;
  replayRound: string;
  subject: string;
  profile: string;
  certificate: string;
}

interface Receipt {
  contract: string;
  wasm_sha256: string;
  network?: "testnet" | "local" | "standalone";
  artifacts: Partial<Record<keyof typeof artifactKeys, string>>;
  policyHead: boolean;
  policyVersions: number[];
  challenge?: ChallengeStorage;
  passport?: string;
}

interface LedgerItem {
  name: string;
  key: xdr.LedgerKey;
}

interface EntryStatus {
  name: string;
  key_xdr: string;
  status: "live" | "unavailable";
  live_until_ledger: number | null;
  ledgers_remaining: number | null;
}

type MaintenanceRpc = Pick<rpc.Server,
  "getNetwork" | "getLedgerEntries" | "getAccount" | "simulateTransaction" | "sendTransaction" | "pollTransaction">;

export function parseMaintenanceReceipt(input: unknown): Receipt {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new Error("Expected a deployment receipt object");
  }
  const fields = input as Record<string, unknown>;
  const contract = fields.contract;
  if (typeof contract !== "string" || !StrKey.isValidContract(contract)) {
    throw new Error("Receipt contract must be a Stellar contract address");
  }
  if (fields.network !== undefined && fields.network !== "testnet" &&
    fields.network !== "local" && fields.network !== "standalone") {
    throw new Error("Receipt network must be testnet, local, or standalone");
  }
  if (fields.exercise === "private_benchmark_challenge") {
    if (fields.network !== "testnet" || fields.completed !== true) {
      throw new Error("Challenge storage requires a completed Core V2 Testnet receipt");
    }
    if (typeof fields.source !== "string" || !StrKey.isValidEd25519PublicKey(fields.source)) {
      throw new Error("Challenge receipt source must be a Stellar account");
    }
    const round = hexField(fields.round, "round");
    const replayRound = hexField(fields.replay_round, "replay_round");
    if (round === replayRound) throw new Error("Challenge receipt must identify two distinct rounds");
    return {
      contract, network: "testnet", wasm_sha256: hexField(fields.wasm_sha256, "wasm_sha256"),
      artifacts: {}, policyHead: false, policyVersions: [],
      challenge: {
        round, replayRound, subject: fields.source,
        profile: hexField(fields.profile, "profile"),
        certificate: hexField(fields.certificate, "certificate"),
      },
    };
  }

  if (fields.exercise === "agent_passport_v1") {
    if (fields.network !== "testnet" || fields.completed !== true) {
      throw new Error("Passport storage requires a completed Testnet exercise");
    }
    // Registry-only footprint. The issuer's certificate/profile/policy are
    // separate contract entries, never guessed from the registry selector.
    return {
      contract, network: "testnet", wasm_sha256: hexField(fields.wasm_sha256, "wasm_sha256"),
      artifacts: {}, policyHead: false, policyVersions: [],
      passport: hexField(fields.passport, "passport"),
    };
  }

  if (fields.exercise !== undefined) throw new Error("Unsupported deployment exercise");

  const artifacts: Receipt["artifacts"] = {};
  for (const name of Object.keys(artifactKeys) as (keyof typeof artifactKeys)[]) {
    if (fields[name] !== undefined) artifacts[name] = hexField(fields[name], name);
  }

  if (fields.policy_head !== undefined && typeof fields.policy_head !== "boolean") {
    throw new Error("Receipt policy_head must be boolean");
  }
  const policyHead = fields.policy_head === true;
  const versions = fields.policy_versions ?? [];
  if (!Array.isArray(versions) || versions.some((version) => !isPositiveU32(version))) {
    throw new Error("Receipt policy_versions must contain positive u32 version numbers");
  }
  const policyVersions = [...new Set<number>(versions)].sort((a, b) => a - b);
  if ((policyHead || policyVersions.length > 0) && !artifacts.policy) {
    throw new Error("Receipt policy is required with policy_head or policy_versions");
  }

  const receipt: Receipt = {
    contract,
    wasm_sha256: hexField(fields.wasm_sha256, "wasm_sha256"),
    network: fields.network,
    artifacts,
    policyHead,
    policyVersions,
  };
  // The RPC rejects getLedgerEntries requests larger than 200 keys.
  if (2 + Object.keys(artifacts).length + Number(policyHead) + policyVersions.length > 200) {
    throw new Error("Split the receipt into batches of at most 200 ledger keys");
  }
  return receipt;
}

function hexField(value: unknown, name: string): string {
  if (typeof value !== "string" || !/^[a-fA-F0-9]{64}$/.test(value)) {
    throw new Error(`Receipt ${name} must be 32-byte hexadecimal`);
  }
  return value.toLowerCase();
}

function isPositiveU32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= u32Max;
}

function positiveU32(input: string, label: string): number {
  const parsed = Number(input);
  if (!/^[1-9][0-9]*$/.test(input) || !isPositiveU32(parsed)) {
    throw new Error(`${label} must be a positive u32 decimal integer`);
  }
  return parsed;
}

export function maintenanceKeys(receipt: Receipt): LedgerItem[] {
  const contract = Address.fromString(receipt.contract).toScAddress();
  const data = (key: xdr.ScVal) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract, key, durability: xdr.ContractDataDurability.persistent,
  }));
  const tagged = (symbol: string, ...values: xdr.ScVal[]) =>
    data(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(symbol), ...values]));
  const keys: LedgerItem[] = [
    { name: "wasm", key: xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({
      hash: Buffer.from(receipt.wasm_sha256, "hex"),
    })) },
    { name: "instance", key: data(xdr.ScVal.scvLedgerKeyContractInstance()) },
  ];
  if (receipt.passport) {
    keys.push({ name: "passport", key: tagged("Passport", id(receipt.passport)) });
    return keys;
  }
  if (receipt.challenge) {
    const { round, replayRound, subject, profile, certificate } = receipt.challenge;
    const account = Address.fromString(subject).toScVal();
    keys.push(
      { name: "profile", key: tagged("Profile", id(profile)) },
      { name: "certificate", key: tagged("Certificate", id(certificate)) },
      { name: "round", key: tagged("Round", id(round)) },
      { name: "model_commitment", key: tagged("Model", id(round), account) },
      { name: "submission", key: tagged("Result", id(round), account) },
      { name: "replay_round", key: tagged("Round", id(replayRound)) },
      { name: "replay_model_commitment", key: tagged("Model", id(replayRound), account) },
    );
    return keys;
  }
  for (const name of Object.keys(artifactKeys) as (keyof typeof artifactKeys)[]) {
    const value = receipt.artifacts[name];
    if (value) keys.push({ name, key: tagged(artifactKeys[name], id(value)) });
  }
  if (receipt.artifacts.policy) {
    const policy = id(receipt.artifacts.policy);
    if (receipt.policyHead) keys.push({ name: "policy_head", key: tagged("PolicyHead", policy) });
    for (const version of receipt.policyVersions) {
      keys.push({ name: `policy_version_${version}`, key: tagged("PolicyVersion", policy, xdr.ScVal.scvU32(version)) });
    }
  }
  return keys;
}

export async function inspectMaintenance(server: Pick<MaintenanceRpc, "getLedgerEntries">, receipt: Receipt) {
  const keys = maintenanceKeys(receipt);
  const ledger = await server.getLedgerEntries(...keys.map(({ key }) => key));
  if (!isPositiveU32(ledger.latestLedger)) throw new Error("RPC returned an invalid ledger number");
  const requestedKeys = new Set(keys.map(({ key }) => key.toXDR("base64")));
  const entries = new Map(ledger.entries.map((entry) => [entry.key.toXDR("base64"), entry]));
  if (entries.size !== ledger.entries.length || [...entries.keys()].some(key => !requestedKeys.has(key))) {
    throw new Error("RPC returned duplicate or unrelated ledger entries");
  }
  let executablePinned = false;
  const statuses: EntryStatus[] = keys.map(({ name, key }) => {
    const key_xdr = key.toXDR("base64");
    const entry = entries.get(key_xdr);
    if (entry && name === "instance") {
      const value = entry.val.type === "contractData" ? entry.val.value.val : undefined;
      const executable = value?.type === "scvContractInstance" ? value.instance.executable : undefined;
      if (executable?.type !== "contractExecutableWasm" || hex(executable.wasmHash.value) !== receipt.wasm_sha256) {
        throw new Error("Contract executable differs from the receipt WASM hash");
      }
      executablePinned = true;
    }
    const ttl = entry?.liveUntilLedgerSeq ?? null;
    // RPC can return the archived payload with a zero TTL sentinel.
    if (ttl !== null && ttl !== 0 && !isPositiveU32(ttl)) throw new Error("RPC returned an invalid entry TTL");
    return {
      name, key_xdr,
      status: entry && (ttl === null ? !(receipt.challenge || receipt.passport) : ttl >= ledger.latestLedger) ? "live" : "unavailable",
      live_until_ledger: ttl,
      ledgers_remaining: ttl === null ? null : Math.max(0, ttl - ledger.latestLedger),
    };
  });
  return {
    contract: receipt.contract, latest_ledger: ledger.latestLedger, entries: statuses,
    ...((receipt.challenge || receipt.passport) ? { executable_pinned: executablePinned } : {}),
  };
}

function assertFootprint(actual: readonly xdr.LedgerKey[], requested: string[]) {
  const keys = actual.map((key) => key.toXDR("base64")).sort();
  if (keys.length !== requested.length || keys.some((key, index) => key !== requested[index])) {
    throw new Error("RPC simulation changed the requested storage footprint");
  }
}

export async function maintain(
  server: MaintenanceRpc,
  receipt: Receipt,
  passphrase: string,
  options: { action: "renew" | "restore"; extendTo?: number; maxFee: number; rentBuffer?: number; source: string; signer?: Keypair },
) {
  const network = await server.getNetwork();
  if (network.passphrase !== passphrase || ((receipt.challenge || receipt.passport) && passphrase !== Networks.TESTNET)) {
    throw new Error("RPC network passphrase does not match the receipt");
  }
  if (Number(network.protocolVersion) < 25 || !Number.isInteger(Number(network.protocolVersion))) {
    throw new Error("Storage maintenance requires protocol 25 or later");
  }
  if (options.signer) {
    if (passphrase !== Networks.TESTNET && passphrase !== Networks.STANDALONE) {
      throw new Error("Storage maintenance submission requires Testnet or Standalone");
    }
    if (options.signer.publicKey() !== options.source) {
      throw new Error("Signing key does not match the transaction source");
    }
  }
  if (!isPositiveU32(options.maxFee)) throw new Error("Maximum fee must be a positive u32");
  if (options.rentBuffer !== undefined && (options.action !== "restore" || !isPositiveU32(options.rentBuffer))) {
    throw new Error("A positive rent buffer is supported only for restoration");
  }
  const before = await inspectMaintenance(server, receipt);
  if (receipt.challenge && !before.executable_pinned) {
    throw new Error("Cannot verify the challenge issuer executable against the deployment receipt");
  }
  if (receipt.passport && !before.executable_pinned) {
    throw new Error("Cannot verify the passport registry executable against the deployment receipt");
  }
  const unavailable = before.entries.filter((entry) => entry.status === "unavailable");
  const { action, extendTo, maxFee, rentBuffer, source, signer } = options;
  let candidates: EntryStatus[];
  let operation: xdr.Operation;
  if (action === "renew") {
    if (!isPositiveU32(extendTo)) throw new Error("Extend-to must be a positive u32");
    if (unavailable.length) {
      throw new Error(`Run maintenance restore for unavailable entries before renewing: ${unavailable.map(({ name }) => name).join(", ")}`);
    }
    if (before.entries.some((entry) => entry.ledgers_remaining === null)) {
      throw new Error("RPC omitted live-entry TTLs");
    }
    candidates = before.entries.filter((entry) => entry.ledgers_remaining! < extendTo);
    operation = Operation.extendFootprintTtl({ extendTo });
  } else {
    candidates = unavailable;
    operation = Operation.restoreFootprint();
  }
  if (candidates.length === 0) return { action, status: "no-op", before };

  const requested = candidates.map((entry) => entry.key_xdr).sort();
  const keys = requested.map((key) => xdr.LedgerKey.fromXDR(key, "base64"));
  const footprint = new SorobanDataBuilder()
    .setFootprint(action === "renew" ? keys : [], action === "restore" ? keys : []);
  const sourceAccount: Account = await server.getAccount(source);
  const draft = new TransactionBuilder(sourceAccount, { fee: BASE_FEE, networkPassphrase: passphrase })
    .setSorobanData(footprint.build()).addOperation(operation).setTimeout(120).build();
  const simulation = await server.simulateTransaction(draft);
  if (rpc.Api.isSimulationError(simulation)) throw new Error(`Storage simulation failed: ${simulation.error}`);
  if (rpc.Api.isSimulationRestore(simulation)) {
    throw new Error("Unexpected restore preamble for storage maintenance");
  }
  const data = simulation.transactionData.build();
  assertFootprint(data.resources.footprint.readOnly, action === "renew" ? requested : []);
  assertFootprint(data.resources.footprint.readWrite, action === "restore" ? requested : []);
  const assembled = rpc.assembleTransaction(draft, simulation);
  if (rentBuffer !== undefined) {
    const buffered = new SorobanDataBuilder(data).setResourceFee(data.resourceFee + BigInt(rentBuffer)).build();
    assembled.setSorobanData(buffered);
  }
  const transaction = assembled.build();
  const estimatedFee = Number(transaction.fee);
  if (!isPositiveU32(estimatedFee) || estimatedFee > maxFee) {
    throw new Error(`Estimated fee ${transaction.fee} stroops exceeds cap or range (cap ${maxFee})`);
  }
  const estimate = {
    fee_stroops: estimatedFee,
    resource_fee_stroops: (data.resourceFee + BigInt(rentBuffer ?? 0)).toString(),
    ...(rentBuffer === undefined ? {} : { rent_buffer_stroops: rentBuffer }),
    instructions: data.resources.instructions,
    disk_read_bytes: data.resources.diskReadBytes,
    write_bytes: data.resources.writeBytes,
  };
  const names = candidates.map(({ name }) => name);
  if (!signer) return { action, status: "simulated", entries: names, estimate, before };

  transaction.sign(signer);
  const sent = await server.sendTransaction(transaction);
  if (sent.status === "ERROR" || sent.status === "TRY_AGAIN_LATER") {
    throw new Error(`Storage transaction ${sent.hash} submission returned ${sent.status}`);
  }
  const result = await server.pollTransaction(sent.hash, { attempts: 24 });
  if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    const failure = result.status === rpc.Api.GetTransactionStatus.FAILED ? result.resultXdr.result : undefined;
    const operation = failure?.type === "txFailed" ? failure.results[0] : undefined;
    const details = operation?.type === "opInner" && operation.tr.type === "restoreFootprint"
      ? operation.tr.restoreFootprintResult.type : failure?.type;
    throw new Error(`Storage transaction ${sent.hash} returned ${result.status}${details ? ` (${details})` : ""}`);
  }
  const after = await inspectMaintenance(server, receipt);
  const unresolved = after.entries.filter(({ name, status, live_until_ledger }) => names.includes(name) &&
    (status !== "live" || (action === "renew" && extendTo !== undefined &&
      (live_until_ledger ?? 0) < result.ledger + extendTo)));
  return {
    action, status: unresolved.length === 0 ? "confirmed" : "confirmed_with_unresolved_entries",
    entries: names, estimate, before, after,
    transaction: {
      hash: sent.hash, ledger: result.ledger, fee_charged_stroops: result.resultXdr.feeCharged.toString(),
    },
    unresolved_entries: unresolved.map(({ name }) => name),
  };
}

export async function runMaintenance(args: string[]) {
  const [action, file, ...flags] = args;
  const submit = flags.at(-1) === "--submit";
  if (submit) flags.pop();
  const rentBuffer = action === "restore" && flags.length === 3 && flags[1] === "--rent-buffer"
    ? positiveU32(flags.pop()!, "Rent buffer") : undefined;
  if (rentBuffer !== undefined) flags.pop();
  if (!file || (action === "check" && (flags.length || submit)) ||
    (action === "renew" && flags.length !== 2) || (action === "restore" && flags.length !== 1) ||
    (action !== "check" && action !== "renew" && action !== "restore")) {
    throw new Error(maintenanceUsage);
  }
  const receipt = parseMaintenanceReceipt(JSON.parse(readFileSync(file, "utf8")));
  const passphrase = process.env.ZYRONIX_NETWORK_PASSPHRASE ??
    (receipt.network === "local" || receipt.network === "standalone" ? Networks.STANDALONE : Networks.TESTNET);
  const url = new URL(process.env.ZYRONIX_RPC_URL ?? TESTNET_RPC);
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if ((receipt.network === "testnet" && passphrase !== Networks.TESTNET) ||
    ((receipt.network === "local" || receipt.network === "standalone") && passphrase !== Networks.STANDALONE)) {
    throw new Error("Receipt network does not match the configured passphrase");
  }
  if (url.username || url.password || (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))) {
    throw new Error("Use HTTPS RPC or HTTP on a loopback address");
  }
  if (submit && passphrase !== Networks.TESTNET && !(passphrase === Networks.STANDALONE && loopback)) {
    throw new Error("Storage maintenance submission is limited to Testnet and loopback Standalone");
  }
  const server = new rpc.Server(url.toString(), { allowHttp: loopback });
  if (action === "check") {
    if ((await server.getNetwork()).passphrase !== passphrase) throw new Error("RPC network passphrase does not match");
    return inspectMaintenance(server, receipt);
  }

  const maxFee = positiveU32(flags.at(-1)!, "Maximum fee");
  const extendTo = action === "renew" ? positiveU32(flags[0], "Extend-to") : undefined;
  const secret = process.env.ZYRONIX_SOURCE_SECRET;
  const keypair = secret ? Keypair.fromSecret(secret) : undefined;
  const source = keypair?.publicKey() ?? process.env.ZYRONIX_SOURCE_ACCOUNT;
  if (!source || !StrKey.isValidEd25519PublicKey(source) || (submit && !keypair)) {
    throw new Error(submit ? "Set ZYRONIX_SOURCE_SECRET to submit" : "Set ZYRONIX_SOURCE_ACCOUNT to simulate");
  }
  return maintain(server, receipt, passphrase, { action, extendTo, maxFee, rentBuffer, source, signer: submit ? keypair : undefined });
}

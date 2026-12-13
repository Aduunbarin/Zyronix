import {
  Address, Keypair, Networks, StrKey, Transaction, TransactionBuilder, rpc, scValToNative, xdr,
} from "@stellar/stellar-sdk";
import { ZyronixClient, buildOperation, hex, requiresRestoration } from "../../sdk/typescript/src/index.js";

export const DOCUMENT_LIMIT = 128 * 1024;
export const KEY_LIMIT = 1024 * 1024;
const MAX_FEE_STROOPS = 10_000_000;
const knownTypes = new Set(["profile", "model", "benchmark", "policy"]);

export function identifier(value, label, bytes = 32) {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-f]+$/i.test(value)) {
    throw new Error(`Enter a valid hexadecimal ${label} (${bytes * 2} characters).`);
  }
  return value.toLowerCase();
}

export function contractAddress(value) {
  if (!StrKey.isValidContract(value)) throw new Error("Enter a valid Stellar contract address.");
  return value;
}

export function subjectAddress(value, accountOnly = false) {
  if (StrKey.isValidEd25519PublicKey(value) || (!accountOnly && StrKey.isValidContract(value))) return value;
  throw new Error(accountOnly ? "Enter a valid Stellar account address for the subject." : "Enter a valid Stellar subject address.");
}

export function recordType(value) {
  if (!knownTypes.has(value)) throw new Error("Select a supported record type.");
  return value;
}

export function policyVersion(value) {
  if (!value) return null;
  const version = Number(value);
  if (!/^[1-9][0-9]*$/.test(value) || !Number.isSafeInteger(version) || version > 0xffff_ffff) {
    throw new Error("Policy version must be a positive integer up to 4294967295.");
  }
  return version;
}

function point(record, name, length) {
  return identifier(record?.[name], name, length);
}

export function readBundle(raw) {
  if (raw?.version !== 1 || !["testnet", "sample"].includes(raw.type)) {
    throw new Error("Choose a Zyronix version 1 proof package.");
  }
  const evaluation = raw.evaluation;
  if (!Number.isInteger(evaluation?.score) || evaluation.score < 0 || evaluation.score > 4) {
    throw new Error("The proof score must be between zero and four.");
  }
  const clean = {
    version: 1, type: raw.type,
    evaluation: {
      model_commitment: point(evaluation, "model_commitment", 32),
      benchmark_commitment: point(evaluation, "benchmark_commitment", 32),
      context: point(evaluation, "context", 32),
      score: evaluation.score, evidence: point(evaluation, "evidence", 32),
      proof: { a: point(evaluation.proof, "a", 64), b: point(evaluation.proof, "b", 128), c: point(evaluation.proof, "c", 64) },
    },
  };
  if (raw.type === "testnet") {
    clean.binding = readBinding(raw.binding);
  } else {
    if (!Array.isArray(raw.key?.ic) || raw.key.ic.length !== 6) throw new Error("The proof requires six key coefficients.");
    clean.key = { alpha: point(raw.key, "alpha", 64), beta: point(raw.key, "beta", 128),
      gamma: point(raw.key, "gamma", 128), delta: point(raw.key, "delta", 128),
      ic: Array.from(raw.key.ic, (value) => identifier(value, "verification key coefficient", 64)) };
  }
  return clean;
}

export function readBinding(raw) {
  return {
    contract: contractAddress(raw?.contract ?? ""),
    profile: identifier(raw?.profile, "profile ID"),
    subject: subjectAddress(raw?.subject ?? "", true),
    nonce: identifier(raw?.nonce, "evaluation nonce"),
  };
}

export function makeProofWorker(request, key) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./proof-worker.js", import.meta.url), { type: "module" });
    const finish = (error, value) => {
      clearTimeout(timeout);
      worker.terminate();
      if (error) reject(new Error(error));
      else resolve(value);
    };
    const timeout = setTimeout(() => finish("The proof took too long. Try again."), 120_000);
    worker.onmessage = ({ data }) => finish(data.error, data.value);
    worker.onerror = () => finish("This browser could not start the local proof engine.");
    worker.onmessageerror = () => finish("The proof engine returned an unreadable result.");
    try {
      worker.postMessage({ request, key }, key ? [key.buffer] : []);
    } catch (error) {
      finish(error.message);
    }
  });
}

export async function assertCompatibleVerifier(client, expectedHash) {
  const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: Address.fromString(client.contract.contractId()).toScAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
  }));
  const { entries, latestLedger } = await client.server.getLedgerEntries(key);
  const entry = entries.find((candidate) => candidate.key.toXDR("base64") === key.toXDR("base64"));
  const value = entry?.val.type === "contractData" ? entry.val.value.val : null;
  const executable = value?.type === "scvContractInstance" ? value.instance.executable : null;
  if (executable?.type !== "contractExecutableWasm" || hex(executable.wasmHash.value) !== expectedHash) {
    throw new Error("The deployed WASM does not match the supported Zyronix verifier.");
  }
  if (!Number.isInteger(entry.liveUntilLedgerSeq) || entry.liveUntilLedgerSeq < latestLedger || entry.liveUntilLedgerSeq < 1) {
    throw new Error("The verifier is archived or its live ledger status is unavailable.");
  }
}

export async function loadProfileBinding(binding, receipt) {
  const client = new ZyronixClient(binding.contract, receipt.source);
  await assertCompatibleVerifier(client, receipt.wasm_sha256);
  const [profile, active, context] = await Promise.all([
    client.profile(binding.profile), client.profileActive(binding.profile),
    client.context(binding.profile, binding.subject, binding.nonce),
  ]);
  if (!profile || !active) throw new Error("The requested evaluation profile is unavailable or disabled.");
  const [model, benchmark] = await Promise.all([
    client.artifact("model", profile.model), client.artifact("benchmark", profile.benchmark),
  ]);
  if (!model || !benchmark) throw new Error("The profile’s model or benchmark record is unavailable.");
  return { context, key: profile.key, model: model.commitment, benchmark: benchmark.commitment };
}

export function assertMatchingEvaluation(evaluation, profile) {
  if (evaluation.context !== profile.context) throw new Error("The proof is bound to a different contract, profile, subject, or nonce.");
  if (evaluation.model_commitment !== profile.model || evaluation.benchmark_commitment !== profile.benchmark) {
    throw new Error("The evaluation does not match the registered model and benchmark commitments.");
  }
}

export function assertMatchingKey(actual, expected) {
  if (["alpha", "beta", "gamma", "delta"].some((name) => actual[name] !== expected[name]) ||
      actual.ic.length !== expected.ic.length || actual.ic.some((point, index) => point !== expected.ic[index])) {
    throw new Error("The proving key does not match the selected profile’s verification key.");
  }
}

export async function prepareCertification(bundle, receipt, source) {
  const { binding, evaluation } = bundle;
  if (source !== binding.subject) throw new Error("The wallet account must match the evaluation subject.");
  const client = new ZyronixClient(binding.contract, source);
  const network = await client.server.getNetwork();
  if (network.passphrase !== Networks.TESTNET) throw new Error("The RPC is not on Stellar Testnet.");
  await assertCompatibleVerifier(client, receipt.wasm_sha256);
  const account = await client.server.getAccount(source);
  const draft = buildOperation(account, client.certify(binding.profile, source, binding.nonce, evaluation), Networks.TESTNET);
  const simulation = await client.server.simulateTransaction(draft);
  if (rpc.Api.isSimulationError(simulation)) throw new Error("Testnet rejected this certification simulation. The proof may have been used or the profile changed.");
  if (requiresRestoration(simulation)) throw new Error("The entries needed to certify require ledger restoration.");
  if (!simulation.result || simulation.result.auth.some((entry) => entry.credentials.type !== "sorobanCredentialsSourceAccount")) {
    throw new Error("This transaction needs additional Soroban authorization.");
  }
  const transaction = rpc.assembleTransaction(draft, simulation).build();
  const fee = Number(transaction.fee);
  if (!Number.isSafeInteger(fee) || fee <= 0 || fee > MAX_FEE_STROOPS) throw new Error("The simulated fee is outside the allowed range of 1 stroop to 1 XLM.");
  return { transaction, client, fee };
}

export function confirmWalletSignature(prepared, signedXdr, subject) {
  const signed = TransactionBuilder.fromXDR(signedXdr, Networks.TESTNET);
  if (!(signed instanceof Transaction) || hex(signed.hash()) !== hex(prepared.hash()) ||
      signed.source !== subject || signed.signatures.length !== 1) {
    throw new Error("The wallet returned a different transaction.");
  }
  const signer = Keypair.fromPublicKey(subject);
  if (!signer.verify(signed.hash(), signed.signatures[0].signature.value)) {
    throw new Error("The wallet signature does not match the evaluation subject.");
  }
  return signed;
}

export function certificateFromResult(result) {
  const value = scValToNative(result.returnValue);
  return value instanceof Uint8Array ? identifier(hex(value), "issued certificate ID") : null;
}

import { readFileSync, statSync } from "node:fs";
import { Networks } from "@stellar/stellar-sdk";
import {
  HorizonClient, horizonContext, horizonNonce, horizonReceiptId, horizonRecordOperation,
  type HorizonRequest, type HorizonTrust,
} from "../sdk/typescript/src/index.js";

export const inferenceUsage = `zyronix inference
  inference request TRUST SUBJECT ACTION INPUT EXPIRES_LEDGER
  inference context TRUST REQUEST
  inference inspect TRUST REQUEST VECTOR
  inference receipt TRUST REQUEST
  inference record TRUST REQUEST VECTOR MAX_FEE_STROOPS
  inference consume TRUST REQUEST MAX_FEE_STROOPS
TRUST, REQUEST and VECTOR are public JSON files. The first three commands are offline.
Live commands use the default Stellar Testnet RPC. The request subject is the source.
Record and consume simulate and return unsigned XDR. No signing credentials are read.`;

export function load(path: string, keys?: string) {
  const stat = statSync(path);
  if (!stat.isFile() || stat.size > 65536) throw Error("Expected a regular JSON file up to 64 KiB");
  const raw = readFileSync(path, "utf8");
  let value;
  try { value = JSON.parse(raw); } catch { throw Error("Invalid public JSON"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Expected a JSON object");
  if (keys) {
    // Trust and request are flat objects of strings and integers, with no colon in any allowed value.
    const names = keys.split(" ");
    if (Object.keys(value).length !== names.length || names.some(key => !Object.hasOwn(value, key)) ||
        raw.split(":").length !== names.length + 1) throw Error("Unexpected or duplicate public fields");
  }
  return value;
}

export function positive(text: string) {
  if (!/^[1-9][0-9]{0,9}$/.test(text) || Number(text) > 0xffffffff) throw Error("Invalid fee or ledger");
  return Number(text);
}

export async function runInference(args: string[]) {
  const [command, pins, file, extra, last, expiry] = args;
  const arity = new Map([["request", 6], ["context", 3], ["inspect", 4],
    ["receipt", 3], ["record", 5], ["consume", 4]]);
  if (arity.get(command) !== args.length) throw Error(inferenceUsage);
  if ((process.env.ZYRONIX_NETWORK_PASSPHRASE ?? Networks.TESTNET) !== Networks.TESTNET) {
    throw Error("Horizon requires Stellar Testnet");
  }
  const trust: HorizonTrust = load(pins, "network verifier verifierWasm profile keyDigest model");
  if (command === "request") {
    const expiresAt = positive(expiry);
    const request = {subject: file, action: extra, input: last, expiresAt, nonce: horizonNonce(expiresAt)};
    await horizonContext(trust, request);
    return request;
  }
  const request: HorizonRequest = load(file, "subject action input expiresAt nonce");
  const context = await horizonContext(trust, request);
  const receiptId = await horizonReceiptId(trust.profile, request);
  const reference = {network: trust.network, verifier: trust.verifier, receiptId, context};
  if (command === "context") return reference;
  if (command === "inspect") {
    const vector = load(extra);
    const op = await horizonRecordOperation(trust, request, vector);
    return {...reference, output: vector.inference.output, proofVerified: false, operationBytes: op.toXDR().length};
  }
  const client = new HorizonClient(trust, request.subject);
  if (command === "receipt") return {...reference, historical: await client.receipt(request), liveAuthorization: "unknown"};
  const tx = command === "record" ? await client.record(request, load(extra), positive(last))
    : await client.consume(request, positive(extra));
  return {...reference, operation: command, source: request.subject, feeStroops: tx.fee,
    unsignedXdr: tx.toXDR(), submitted: false};
}

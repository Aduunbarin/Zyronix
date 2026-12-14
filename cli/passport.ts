import { readFileSync } from "node:fs";
import { Address, Networks, StrKey, rpc, xdr } from "@stellar/stellar-sdk";
import { TESTNET_RPC, buildOperation, hex, requiresRestoration } from "../sdk/typescript/src/index.js";
import { PassportClient, passportId } from "../sdk/typescript/src/passport.js";
import type { PassportTrust } from "../sdk/typescript/src/passport.js";

export const passportUsage = `zyronix passport
  passport id REGISTRY SUBJECT CERTIFICATE
  passport get TRUST_JSON PASSPORT
  passport check TRUST_JSON PASSPORT SUBJECT CONTROLLER MODEL BENCHMARK
  passport issue TRUST_JSON SUBJECT CONTROLLER CERTIFICATE MODEL BENCHMARK EXPIRES_LEDGER MAX_FEE_STROOPS
  passport revoke TRUST_JSON PASSPORT ACTOR MAX_FEE_STROOPS
The id command is offline. Live commands require Stellar Testnet and ZYRONIX_SOURCE_ACCOUNT.
The issue and revoke commands simulate and print unsigned transaction XDR.`;

function positiveU32(input: string, name: string) {
  const value = Number(input);
  if (/\D/.test(input) || !Number.isInteger(value) || value < 1 || value > 0xffffffff) {
    throw new Error(`${name} must be a positive unsigned 32-bit integer`);
  }
  return value;
}

function loadClient(file: string) {
  if ((process.env.ZYRONIX_NETWORK_PASSPHRASE ?? Networks.TESTNET) !== Networks.TESTNET) {
    throw new Error("Passport commands require Stellar Testnet");
  }
  const source = process.env.ZYRONIX_SOURCE_ACCOUNT;
  if (!source || !StrKey.isValidEd25519PublicKey(source)) {
    throw new Error("Set ZYRONIX_SOURCE_ACCOUNT to a public Stellar account");
  }
  const endpoint = new URL(process.env.ZYRONIX_RPC_URL ?? TESTNET_RPC);
  const allowHttp = endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
  if (endpoint.username || endpoint.password || (endpoint.protocol !== "https:" && !allowHttp)) {
    throw new Error("Use HTTPS RPC or HTTP on a loopback address without URL credentials");
  }
  const json = readFileSync(file, "utf8");
  let trust: PassportTrust;
  try {
    trust = JSON.parse(json);
  } catch {
    throw new Error("Invalid JSON in passport trust configuration");
  }
  if (!trust || typeof trust !== "object" || Array.isArray(trust)) {
    throw new Error("Passport trust configuration must be a JSON object");
  }
  return { client: new PassportClient(trust, source, new rpc.Server(endpoint.toString(), { allowHttp })), source };
}

function recordedAuthorizers(
  entries: xdr.SorobanAuthorizationEntry[], operation: xdr.Operation, source: string,
) {
  const body = operation.body;
  if (body.type !== "invokeHostFunction" || body.value.hostFunction.type !== "hostFunctionTypeInvokeContract") {
    throw new Error("Expected a passport contract invocation");
  }
  const call = body.value.hostFunction.value.toXDR("base64");
  return entries.map(({ credentials, rootInvocation }) => {
    const func = rootInvocation.function;
    if (func.type !== "sorobanAuthorizedFunctionTypeContractFn" || func.value.toXDR("base64") !== call ||
        rootInvocation.subInvocations.length !== 0) {
      throw new Error("Simulation returned authorization outside the passport invocation");
    }
    if (credentials.type === "sorobanCredentialsSourceAccount") return source;
    if (credentials.type === "sorobanCredentialsAddress" || credentials.type === "sorobanCredentialsAddressV2") {
      const value = credentials.value;
      if (value.signature.type === "scvVoid" && value.signatureExpirationLedger === 0 &&
          (value.address.type === "scAddressTypeAccount" || value.address.type === "scAddressTypeContract")) {
        return Address.fromScAddress(value.address).toString();
      }
    }
    throw new Error("Simulation returned unexpected Soroban credentials");
  });
}

async function prepare(
  client: PassportClient, source: string, operation: xdr.Operation, passport: string,
  action: "issue" | "revoke", maxFee: number, expectedAuthorizers: string[],
) {
  await client.assertBinding();
  const account = await client.server.getAccount(source);
  const draft = buildOperation(account, operation, Networks.TESTNET);
  const simulation = await client.server.simulateTransaction(draft, undefined, "record");
  if (rpc.Api.isSimulationError(simulation)) throw new Error(`Passport simulation failed: ${simulation.error}`);
  if (requiresRestoration(simulation)) throw new Error("Passport ledger entries require restoration");
  if (!simulation.result) throw new Error("Missing passport simulation result");
  const { retval, auth } = simulation.result;
  if (action === "issue" ? retval.type !== "scvBytes" || hex(retval.value.value) !== passport : retval.type !== "scvVoid") {
    throw new Error("Unexpected passport simulation result");
  }
  const authorizers = [...new Set(recordedAuthorizers(auth, operation, source))];
  const known = new Set(expectedAuthorizers);
  const extra = authorizers.filter((address) => !known.has(address));
  if (expectedAuthorizers.some((address) => !authorizers.includes(address)) || extra.length > (action === "issue" ? 1 : 0)) {
    throw new Error("Simulation returned unexpected passport authorizers");
  }
  const transaction = rpc.assembleTransaction(draft, simulation).build();
  const fee = Number(transaction.fee);
  if (!Number.isInteger(fee) || fee < 1 || fee > maxFee) {
    throw new Error(`Estimated fee ${transaction.fee} stroops exceeds cap or range (cap ${maxFee})`);
  }
  return {
    action, passport, network: "testnet", source, fee_stroops: fee, authorizers,
    transaction_xdr: transaction.toXdr(),
  };
}

export async function runPassport(args: string[]) {
  const [action, first, ...parameters] = args;
  if (action === "id" && parameters.length === 2) {
    return { passport: await passportId(first, parameters[0], parameters[1]) };
  }
  if (action === "get" && parameters.length === 1) {
    const [passport] = parameters;
    const { client } = loadClient(first);
    return { passport, record: await client.get(passport) };
  }
  if (action === "check" && parameters.length === 5) {
    const [passport, subject, controller, model, benchmark] = parameters;
    const { client } = loadClient(first);
    return { passport, authorized: await client.authorized(passport, { subject, controller, model, benchmark }) };
  }
  if (action === "issue" && parameters.length === 7) {
    const [subject, controller, certificate, model, benchmark, expiry, fee] = parameters;
    const { client, source } = loadClient(first);
    const maxFee = positiveU32(fee, "Maximum fee");
    const operation = client.issue({ subject, controller, model, benchmark }, certificate, positiveU32(expiry, "Expiry ledger"));
    const passport = await passportId(client.trust.registry, subject, certificate);
    return prepare(client, source, operation, passport, action, maxFee, [subject, controller]);
  }
  if (action === "revoke" && parameters.length === 3) {
    const [passport, actor, fee] = parameters;
    const { client, source } = loadClient(first);
    return prepare(client, source, client.revoke(passport, actor), passport, action, positiveU32(fee, "Maximum fee"), [actor]);
  }
  throw new Error(passportUsage);
}

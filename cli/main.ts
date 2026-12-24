import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { Address, Keypair, Networks, Operation, StrKey, rpc, scValToNative } from "@stellar/stellar-sdk";
import {
  address, hex, submit, TESTNET_RPC, ZyronixClient,
} from "../sdk/typescript/src/index.js";
import type { Evaluation, Policy, Profile, VerifyingKey } from "../sdk/typescript/src/index.js";
import { coreUsage, runCore } from "./core.js";
import { inferenceUsage, runInference } from "./inference.js";
import { maintenanceUsage, runMaintenance } from "./maintenance.js";
import { passportUsage, runPassport } from "./passport.js";

function file<T>(path: string): T {
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

function print(value: unknown) {
  console.log(JSON.stringify(value, null, 2));
}

const usage = `zyronix CLI
  deploy WASM
  demo WASM PROVER WORK_DIRECTORY [CIRCUIT_SOURCE]
  context CONTRACT PROFILE SUBJECT NONCE
  model CONTRACT MODEL
  benchmark CONTRACT BENCHMARK
  profile CONTRACT PROFILE
  certificate CONTRACT CERTIFICATE
  policy CONTRACT POLICY [VERSION]
  policy-head CONTRACT POLICY
  check CONTRACT POLICY CERTIFICATE SUBJECT [VERSION]
  admin CONTRACT
  register-model CONTRACT COMMITMENT
  register-benchmark CONTRACT COMMITMENT
  register-profile CONTRACT PROFILE PROFILE_JSON
  disable-profile CONTRACT PROFILE
  set-policy CONTRACT POLICY POLICY_JSON
  certify CONTRACT PROFILE NONCE EVALUATION_JSON
  revoke CONTRACT CERTIFICATE
  nominate-admin CONTRACT SUCCESSOR EXPIRES_LEDGER
  accept-admin CONTRACT NOMINATION
  cancel-admin CONTRACT NOMINATION
  maintenance <check|renew|restore> ...
  inference <request|context|inspect|receipt|record|consume> ...
  passport <id|get|check|issue|revoke> ...
  core-v2 <profile|certificate|check|certify|challenge|...> ...
Writes require ZYRONIX_SOURCE_SECRET. Reads require ZYRONIX_SOURCE_ACCOUNT or the secret.
Passport, inference and core-v2 commands use only public inputs and prepare unsigned transactions.
ZYRONIX_RPC_URL and ZYRONIX_NETWORK_PASSPHRASE default to Stellar Testnet.`;

function u32Argument(value: string, name: string): number {
  const number = Number(value);
  if (!/^\d+$/.test(value) || !Number.isInteger(number) || number > 0xffff_ffff) {
    throw new Error(`${name} must be an unsigned 32-bit integer`);
  }
  return number;
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "--help" || command === "help") {
    console.log(usage);
    return;
  }
  if (command === "inference") {
    if (!args.length || (args.length === 1 && ["--help", "-h", "help"].includes(args[0]))) {
      console.log(inferenceUsage);
    } else {
      print(await runInference(args));
    }
    return;
  }
  if (command === "core-v2") {
    if (!args.length || (args.length === 1 && ["--help", "-h", "help"].includes(args[0]))) {
      console.log(coreUsage);
    } else {
      const result = await runCore(args);
      print(result);
      if ("satisfied" in result && !result.satisfied) process.exitCode = 2;
    }
    return;
  }
  if (command === "maintenance") {
    if (args.length === 0 || (args.length === 1 && ["help", "--help", "-h"].includes(args[0]))) {
      console.log(maintenanceUsage);
    } else {
      print(await runMaintenance(args));
    }
    return;
  }
  if (command === "passport") {
    if (args.length === 0 || (args.length === 1 && ["help", "--help", "-h"].includes(args[0]))) {
      console.log(passportUsage);
    } else {
      const result = await runPassport(args);
      print(result);
      if ("authorized" in result && !result.authorized) process.exitCode = 2;
    }
    return;
  }

  const rpcUrl = new URL(process.env.ZYRONIX_RPC_URL ?? TESTNET_RPC);
  const allowHttp = rpcUrl.protocol === "http:"
    && ["localhost", "127.0.0.1", "[::1]"].includes(rpcUrl.hostname);
  const server = new rpc.Server(rpcUrl.toString(), { allowHttp });
  const network = process.env.ZYRONIX_NETWORK_PASSPHRASE ?? Networks.TESTNET;
  const secret = process.env.ZYRONIX_SOURCE_SECRET;
  const signer = secret ? Keypair.fromSecret(secret) : undefined;
  const source = signer?.publicKey() ?? process.env.ZYRONIX_SOURCE_ACCOUNT;
  if (!source || !StrKey.isValidEd25519PublicKey(source)) {
    throw new Error("Set ZYRONIX_SOURCE_ACCOUNT or ZYRONIX_SOURCE_SECRET");
  }
  const signingKey = () => {
    if (!signer) throw new Error("This command requires ZYRONIX_SOURCE_SECRET");
    return signer;
  };

  async function deploy(wasmPath: string, signingKey: Keypair) {
    if (network === Networks.PUBLIC) throw new Error("BN254 demo deployment is disabled on Stellar Mainnet");
    const wasm = readFileSync(wasmPath);
    const hash = createHash("sha256").update(wasm).digest();
    const uploaded = await submit(server, Operation.uploadContractWasm({ wasm }), signingKey, network);
    if (!uploaded.value || hex(scValToNative(uploaded.value)) !== hex(hash)) throw new Error("Uploaded hash mismatch");
    const deployed = await submit(server, Operation.createCustomContract({
      wasmHash: hash, address: Address.fromString(source!), constructorArgs: [address(source!)],
    }), signingKey, network);
    if (!deployed.value) throw new Error("Deployment did not return a contract address");
    return {
      wasm_sha256: hex(hash),
      contract: scValToNative(deployed.value) as string,
      upload: receipt(uploaded),
      deploy: receipt(deployed),
    };
  }

  if (command === "deploy" && args.length === 1) {
    print(await deploy(args[0], signingKey()));
    return;
  }

  if (command === "demo" && (args.length === 3 || args.length === 4)) {
    const standalone = network === Networks.STANDALONE && allowHttp;
    if (network !== Networks.TESTNET && !standalone) {
      throw new Error("The demo workflow requires Stellar Testnet or HTTP loopback Standalone");
    }
    if ((await server.getNetwork()).passphrase !== network) throw new Error("RPC network passphrase does not match");
    const signer = signingKey();
    const [wasm, prover, work, circuitPath = "crates/prover/src/lib.rs"] = args;
    const pk = `${work}/proving-key.secret`;
    const witness = `${work}/witness.secret`;
    const run = (...params: string[]) => execFileSync(prover, params, { encoding: "utf8" });
    const key = JSON.parse(run("setup", pk)) as VerifyingKey;
    run("demo-witness", witness);
    const commitments = JSON.parse(run("commitments", witness));
    const deployment = await deploy(wasm, signer);
    const client = new ZyronixClient(deployment.contract, source, server, network);
    const send = (operation: ReturnType<typeof client.revoke>) => submit(server, operation, signer, network);
    const getId = (result: Awaited<ReturnType<typeof send>>) => {
      if (!result.value) throw new Error("Expected an identifier in transaction result");
      return hex(scValToNative(result.value));
    };
    const model = await send(client.registerArtifact("model", { owner: source, commitment: commitments.model_commitment }));
    const benchmark = await send(client.registerArtifact("benchmark", { owner: source, commitment: commitments.benchmark_commitment }));
    const profileId = randomBytes(32).toString("hex");
    const circuit = createHash("sha256").update(readFileSync(circuitPath)).digest("hex");
    const profile = await send(client.registerProfile(profileId, {
      model: getId(model), benchmark: getId(benchmark), circuit, key,
    }));
    const policyId = randomBytes(32).toString("hex");
    const policy = await send(client.setPolicy(policyId, {
      profile: profileId, min_score: 4, max_age_ledgers: 120_000, active: true,
    }));
    const nonce = randomBytes(32).toString("hex");
    const context = await client.context(profileId, source, nonce);
    const evaluation = JSON.parse(run("prove", pk, witness, context)) as Evaluation;
    if (evaluation.score !== 4) throw new Error("Expected the demo classifier to get all four rows correct");
    try {
      await send(client.certify(profileId, source, nonce, { ...evaluation, score: 3 }));
      throw new Error("Altered score unexpectedly passed");
    } catch (error) {
      if (!(error instanceof Error) || !/Error\(Contract, #6\)/.test(error.message)) throw error;
    }
    const certified = await send(client.certify(profileId, source, nonce, evaluation));
    const certificate = getId(certified);
    const stored = await client.certificate(certificate);
    const satisfied = await client.satisfies(policyId, certificate, source);
    if (!stored || stored.score !== 4 || !satisfied) throw new Error("Testnet certificate or policy check failed");

    print({
      network: standalone ? "standalone" : "testnet", rpc: server.serverURL.toString(), source, ...deployment,
      model: getId(model), benchmark: getId(benchmark), profile: profileId, policy: policyId,
      certificate, circuit, nonce, stored, altered_score_rejected: true, satisfied,
      transactions: {
        model: receipt(model), benchmark: receipt(benchmark), profile: receipt(profile),
        policy: receipt(policy), certify: receipt(certified),
      },
    });
    return;
  }

  const [contract, first, second, third, fourth] = args;
  if (!contract) throw new Error(usage);
  const client = new ZyronixClient(contract, source, server, network);
  const send = (operation: ReturnType<typeof client.revoke>) => submit(server, operation, signingKey(), network);
  if (command === "context" && args.length === 4) print(await client.context(first, second, third));
  else if ((command === "model" || command === "benchmark") && args.length === 2) {
    print(await client.artifact(command, first));
  }
  else if (command === "profile" && args.length === 2) {
    const profile = await client.profile(first);
    print(profile == null ? null : { ...profile, active: await client.profileActive(first) });
  }
  else if (command === "certificate" && args.length === 2) print(await client.certificate(first));
  else if (command === "policy" && args.length === 2) print(await client.policy(first));
  else if (command === "policy" && args.length === 3) print(await client.policyVersion(first, u32Argument(second, "Version")));
  else if (command === "policy-head" && args.length === 2) print(await client.policyHead(first));
  else if (command === "check" && args.length === 4) print({ satisfied: await client.satisfies(first, second, third) });
  else if (command === "check" && args.length === 5) {
    const version = u32Argument(fourth, "Version");
    print({ version, satisfied: await client.satisfiesVersion(first, version, second, third) });
  }
  else if (command === "admin" && args.length === 1) {
    print({ admin: await client.admin(), nomination: await client.pendingAdmin() });
  }
  else if (command === "register-model" && args.length === 2) {
    const result = await send(client.registerArtifact("model", { owner: source, commitment: first }));
    print({ ...receipt(result), model: requiredId(result) });
  }
  else if (command === "register-benchmark" && args.length === 2) {
    const result = await send(client.registerArtifact("benchmark", { owner: source, commitment: first }));
    print({ ...receipt(result), benchmark: requiredId(result) });
  }
  else if (command === "register-profile" && args.length === 3) {
    print(receipt(await send(client.registerProfile(first, file<Profile>(second)))));
  }
  else if (command === "disable-profile" && args.length === 2) {
    print(receipt(await send(client.disableProfile(first))));
  }
  else if (command === "set-policy" && args.length === 3) {
    print(receipt(await send(client.setPolicy(first, file<Policy>(second)))));
  }
  else if (command === "revoke" && args.length === 2) {
    print(receipt(await send(client.revoke(first))));
  }
  else if (command === "nominate-admin" && args.length === 3) {
    const result = await send(client.nominateAdmin(first, u32Argument(second, "Expiry ledger")));
    if (result.value?.type !== "scvU32") throw new Error("Transaction did not return a nomination ID");
    print({ ...receipt(result), nomination: scValToNative(result.value) });
  }
  else if (command === "accept-admin" && args.length === 2) {
    print(receipt(await send(client.acceptAdmin(u32Argument(first, "Nomination")))));
  }
  else if (command === "cancel-admin" && args.length === 2) {
    print(receipt(await send(client.cancelAdmin(u32Argument(first, "Nomination")))));
  }
  else if (command === "certify" && args.length === 4) {
    signingKey();
    const evaluation = file<Evaluation>(third);
    const context = await client.context(first, source, second);
    if (context !== evaluation.context.toLowerCase()) throw new Error("Evaluation context does not match");
    const result = await send(client.certify(first, source, second, evaluation));
    print({ ...receipt(result), certificate: requiredId(result) });
  } else throw new Error(usage);
}

function requiredId(result: Awaited<ReturnType<typeof submit>>) {
  if (result.value?.type !== "scvBytes") throw new Error("Transaction did not return an identifier");
  return hex(scValToNative(result.value));
}

function receipt(result: Awaited<ReturnType<typeof submit>>) {
  return { hash: result.hash, ledger: result.ledger, simulated_instructions: result.instructions };
}

main().catch((error: Error) => {
  console.error(`zyronix: ${error.message}`);
  process.exitCode = 1;
});

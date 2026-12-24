import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import {
  Address, Networks, SorobanDataBuilder, StrKey, TransactionBuilder, nativeToScVal, scValToNative, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import { passportId } from "../../../dist/sdk/typescript/src/passport.js";

const account = (n) => StrKey.encodeEd25519PublicKey(new Uint8Array(32).fill(n));
const contract = (n) => StrKey.encodeContract(new Uint8Array(32).fill(n));
const fromHex = (value) => Buffer.from(value, "hex");
const source = account(1), controller = account(2), owner = account(3);
const trust = {
  registry: contract(4), registryWasm: "04".repeat(32),
  issuer: contract(5), issuerWasm: "05".repeat(32), policy: "06".repeat(32),
};
const certificate = "07".repeat(32), profile = "08".repeat(32);
const model = "11".repeat(32), benchmark = "22".repeat(32);
const passport = await passportId(trust.registry, source, certificate);
const run = promisify(execFile);

async function cli(args, url = "http://127.0.0.1:1", overrides = {}) {
  const env = {
    ...process.env,
    ZYRONIX_SOURCE_ACCOUNT: source,
    ZYRONIX_SOURCE_SECRET: "deliberately-invalid-and-unused",
    ZYRONIX_RPC_URL: url,
    ZYRONIX_NETWORK_PASSPHRASE: Networks.TESTNET,
    ...overrides,
  };
  try {
    const { stdout, stderr } = await run(process.execPath, ["dist/cli/main.js", "passport", ...args], { env, timeout: 10_000 });
    return { status: 0, stdout, stderr };
  } catch (error) {
    if (typeof error.code !== "number") throw error;
    return { status: error.code, stdout: error.stdout, stderr: error.stderr };
  }
}

const address = (value) => Address.fromString(value).toScVal();
const id = (value) => xdr.ScVal.scvBytes(fromHex(value));
const struct = (entries) => scvSortedMap(Object.entries(entries).map(([key, val]) =>
  new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val })));

function ledgerEntry(key, options) {
  const { type, value } = key;
  if (type === "account") {
    assert.equal(StrKey.encodeEd25519PublicKey(value.accountId.ed25519.value), source);
    return xdr.LedgerEntryData.account(new xdr.AccountEntry({
      accountId: value.accountId, balance: 100_000_000n, seqNum: 42n, numSubEntries: 0, inflationDest: null,
      flags: 0, homeDomain: "", thresholds: new Uint8Array(4), signers: [], ext: xdr.AccountEntryExt.v0(),
    }));
  }
  assert.equal(type, "contractData");
  const address = Address.fromScAddress(value.contract).toString();
  assert.ok(address === trust.registry || address === trust.issuer);
  const wasm = address === trust.registry ? trust.registryWasm : trust.issuerWasm;
  return xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
    ...value,
    ext: xdr.ExtensionPoint.v0(),
    val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
      executable: xdr.ContractExecutable.contractExecutableWasm(fromHex(options.badWasm ?? wasm)),
      storage: null,
    })),
  }));
}

function simulate(params, options) {
  const draft = TransactionBuilder.fromXDR(params.transaction, Networks.TESTNET);
  assert.equal(draft.operations.length, 1);
  assert.equal(draft.signatures.length, 0);
  const call = draft.operations[0].func.invokeContract;
  const method = call.functionName.toString();
  assert.equal(Address.fromScAddress(call.contractAddress).toString(), trust.registry);
  const auth = [];
  let retval;
  switch (method) {
    case "binding":
      retval = struct({ issuer: address(trust.issuer), policy: id(trust.policy) });
      break;
    case "get":
      retval = options.missing ? xdr.ScVal.scvVoid() : struct({
        subject: address(source), controller: address(controller), certificate: id(certificate), profile: id(profile),
        model: nativeToScVal(BigInt(`0x${model}`), { type: "u256" }),
        benchmark: nativeToScVal(BigInt(`0x${benchmark}`), { type: "u256" }),
        issued_at: xdr.ScVal.scvU32(100), expires_at: xdr.ScVal.scvU32(125), revoked: xdr.ScVal.scvBool(false),
      });
      break;
    case "authorized":
      retval = xdr.ScVal.scvBool(!options.denied);
      break;
    case "issue":
    case "revoke": {
      assert.equal(params.authMode, "record");
      assert.equal(draft.sequence, "43");
      if (options.simulationError) return { latestLedger: 110, error: "contract denied the operation" };
      const rootInvocation = new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          options.badAuth ? new xdr.InvokeContractArgs({ ...call, functionName: "unrelated" }) : call,
        ),
        subInvocations: [],
      });
      const addresses = method === "issue" ? [source, controller, owner] : [controller];
      for (const [nonce, authorizer] of addresses.entries()) {
        const credentials = authorizer === source ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount()
          : xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
            address: Address.fromString(authorizer).toScAddress(),
            nonce: BigInt(nonce), signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
          }));
        auth.push(new xdr.SorobanAuthorizationEntry({ credentials, rootInvocation }).toXDR("base64"));
      }
      retval = method === "issue" ? id(options.badId ?? passport) : xdr.ScVal.scvVoid();
      break;
    }
    default:
      assert.fail(`Unexpected host invocation ${method}`);
  }
  const data = new SorobanDataBuilder().setResourceFee(400).build();
  const transactionData = options.restore === method ? new xdr.SorobanTransactionData({
    resources: data.resources,
    resourceFee: data.resourceFee,
    ext: xdr.SorobanTransactionDataExt.resourceExt(new xdr.SorobanResourcesExtV0({ archivedSorobanEntries: [0] })),
  }) : data;
  return {
    latestLedger: 110, minResourceFee: "400", transactionData: transactionData.toXDR("base64"),
    results: [{ xdr: retval.toXDR("base64"), auth }],
  };
}

async function fixture(t, options = {}) {
  const methods = [];
  const directory = await mkdtemp(join(process.cwd(), ".passport-cli-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, "trust.json");
  await writeFile(file, JSON.stringify(trust));
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    methods.push(method);
    const respond = (value) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id, ...value }));
    };
    try {
      if (method === "getNetwork") {
        respond({ result: { passphrase: options.network ?? Networks.TESTNET, protocolVersion: 30 } });
      } else if (method === "getLedgerEntries") {
        respond({ result: {
          latestLedger: 110,
          entries: params.keys.map((key) => ({
            key, liveUntilLedgerSeq: 150, lastModifiedLedgerSeq: 100,
            xdr: ledgerEntry(xdr.LedgerKey.fromXDR(key, "base64"), options).toXDR("base64"),
          })),
        } });
      } else if (method === "simulateTransaction") {
        respond({ result: simulate(params, options) });
      } else {
        assert.fail(`Unexpected RPC method ${method}`);
      }
    } catch (error) {
      respond({ error: { code: -32603, message: error.message } });
      t.diagnostic(error.stack);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { file, methods, cli: (action, ...args) => cli([action, file, ...args], url) };
}

test("passport CLI help and ID derivation work without RPC or a source account", async () => {
  const overrides = { ZYRONIX_RPC_URL: "invalid", ZYRONIX_SOURCE_ACCOUNT: "" };
  assert.match((await cli(["--help"], undefined, overrides)).stdout, /passport issue TRUST_JSON/);
  const derived = await cli(["id", trust.registry, source, certificate], undefined, overrides);
  assert.equal(derived.status, 0, derived.stderr);
  assert.deepEqual(JSON.parse(derived.stdout), { passport });
  const malformed = await cli(["id", trust.registry, source, "UPPERCASE"], undefined, overrides);
  assert.equal(malformed.status, 1);
  assert.match(malformed.stderr, /canonical/);
});

test("passport CLI reads records and fails closed on denied or unavailable authorization", async (t) => {
  const options = {};
  const rpc = await fixture(t, options);
  const get = await rpc.cli("get", passport);
  assert.equal(get.status, 0, get.stderr);
  assert.deepEqual(JSON.parse(get.stdout), { passport, record: {
    subject: source, controller, certificate, profile, model, benchmark, issued_at: 100, expires_at: 125, revoked: false,
  } });
  const check = await rpc.cli("check", passport, source, controller, model, benchmark);
  assert.equal(check.status, 0, check.stderr);
  assert.deepEqual(JSON.parse(check.stdout), { passport, authorized: true });
  options.denied = true;
  const denied = await rpc.cli("check", passport, source, controller, model, benchmark);
  assert.equal(denied.status, 2, denied.stderr);
  assert.deepEqual(JSON.parse(denied.stdout), { passport, authorized: false });
  options.restore = "get";
  const archived = await rpc.cli("check", passport, source, controller, model, benchmark);
  assert.equal(archived.status, 1);
  assert.equal(archived.stdout, "");
  assert.match(archived.stderr, /require restoration/);
  assert.ok(!rpc.methods.includes("sendTransaction"));
});

test("passport CLI assembles unsigned Testnet issue and revoke XDR with recorded auth", async (t) => {
  const rpc = await fixture(t);
  const cases = [
    ["issue", [source, controller, certificate, model, benchmark, "125", "500"],
      [source, controller, fromHex(certificate), BigInt(`0x${model}`), BigInt(`0x${benchmark}`), 125], [source, controller, owner]],
    ["revoke", [passport, controller, "500"], [fromHex(passport), controller], [controller]],
  ];
  for (const [action, args, expectedArgs, authorizers] of cases) {
    const result = await rpc.cli(action, ...args);
    assert.equal(result.status, 0, result.stderr);
    const { transaction_xdr, ...summary } = JSON.parse(result.stdout);
    assert.deepEqual(summary, { action, passport, network: "testnet", source, fee_stroops: 500, authorizers });
    const tx = TransactionBuilder.fromXDR(transaction_xdr, Networks.TESTNET);
    assert.equal(tx.sequence, "43");
    assert.equal(tx.fee, "500");
    assert.deepEqual(tx.signatures, []);
    assert.equal(tx.operations.length, 1);
    const [{ auth, func }] = tx.operations;
    assert.equal(auth.length, authorizers.length);
    assert.equal(func.invokeContract.functionName.toString(), action);
    assert.deepEqual(func.invokeContract.args.map(scValToNative), expectedArgs.map((v) => Buffer.isBuffer(v) ? Uint8Array.from(v) : v));
  }
  assert.ok(!rpc.methods.includes("sendTransaction"));
});

test("passport CLI refuses unsuitable network, restoration, excessive fees and unexpected simulation data", async (t) => {
  const options = {};
  const rpc = await fixture(t, options);
  const args = [source, controller, certificate, model, benchmark, "125"];
  const nonTestnet = await cli(["issue", rpc.file, ...args, "500"], undefined, {
    ZYRONIX_NETWORK_PASSPHRASE: Networks.STANDALONE,
  });
  assert.equal(nonTestnet.status, 1);
  assert.match(nonTestnet.stderr, /require Stellar Testnet/);
  const invalidFee = await rpc.cli("issue", ...args, "4294967296");
  assert.equal(invalidFee.status, 1);
  assert.match(invalidFee.stderr, /positive unsigned 32-bit/);
  assert.deepEqual(rpc.methods, []);
  const cases = [
    [{ network: Networks.STANDALONE }, "500", /RPC is not Stellar Testnet/],
    [{ badWasm: "00".repeat(32) }, "500", /WASM unavailable, archived or mismatched/],
    [{ restore: "issue" }, "500", /require restoration/],
    [{ simulationError: true }, "500", /simulation failed/],
    [{ badAuth: true }, "500", /authorization outside the requested invocation/],
    [{ badId: "00".repeat(32) }, "500", /Unexpected passport simulation result/],
    [{}, "499", /Estimated fee 500 stroops exceeds cap/],
  ];
  for (const [changes, fee, message] of cases) {
    Object.assign(options, changes);
    const result = await rpc.cli("issue", ...args, fee);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, message);
    for (const key of Object.keys(changes)) delete options[key];
  }
  assert.ok(!rpc.methods.includes("sendTransaction"));
});

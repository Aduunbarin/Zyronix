// Chromium exercises the built Studio with synthetic RPC responses and real SDK XDR.
import assert from "node:assert/strict";
import { Address, Networks, SorobanDataBuilder, StrKey, TransactionBuilder, nativeToScVal, scvSortedMap, xdr } from "@stellar/stellar-sdk";
import { grantId } from "../../dist/sdk/typescript/src/delegation.js";
import { passportId } from "../../dist/sdk/typescript/src/passport.js";

const account = n => StrKey.encodeEd25519PublicKey(new Uint8Array(32).fill(n));
const contract = n => StrKey.encodeContract(new Uint8Array(32).fill(n));
const hash = n => Buffer.alloc(32, n).toString("hex");
const bytes = h => xdr.ScVal.scvBytes(Buffer.from(h, "hex"));
const address = a => Address.fromString(a).toScVal();
const map = obj => scvSortedMap(Object.entries(obj).map(([k, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val })));
const trust = { registry: contract(1), issuer: contract(2), target: contract(3),
  registryWasm: hash(1), issuerWasm: hash(2), targetWasm: hash(3), policy: hash(4) };
const subject = account(5), controller = account(6), certificate = hash(7);

function entry(key) {
  const v = key.value;
  if (key.type === "account") return xdr.LedgerEntryData.account(new xdr.AccountEntry({
    accountId: v.accountId, balance: 100000000n, seqNum: 42n, numSubEntries: 0, inflationDest: null,
    flags: 0, homeDomain: "", thresholds: new Uint8Array(4), signers: [], ext: xdr.AccountEntryExt.v0(),
  }));
  return xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
    ...v, ext: xdr.ExtensionPoint.v0(), val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
      executable: xdr.ContractExecutable.contractExecutableWasm(v.contract.value.value), storage: null,
    })),
  }));
}

export async function exerciseDelegation(context, origin) {
  const page = await context.newPage();
  const passport = await passportId(trust.registry, subject, certificate);
  let badAuth = false, consumed = true, grant, scope;
  await page.route("https://soroban-testnet.stellar.org/**", async route => {
    const { id, method, params } = route.request().postDataJSON();
    let result;
    if (method === "getNetwork") result = { passphrase: Networks.TESTNET, protocolVersion: 30 };
    else if (method === "getHealth") result = { latestLedger: 115, status: "healthy" };
    else if (method === "getLedgerEntries") result = { latestLedger: 110, entries: params.keys.map(key => ({
      key, liveUntilLedgerSeq: 150, lastModifiedLedgerSeq: 100,
      xdr: entry(xdr.LedgerKey.fromXDR(key, "base64")).toXDR("base64"),
    })) };
    else {
      assert.equal(method, "simulateTransaction");
      const draft = TransactionBuilder.fromXDR(params.transaction, Networks.TESTNET);
      const call = draft.operations[0].func.invokeContract;
      const registry = Address.fromScAddress(call.contractAddress).toString() === trust.registry;
      const auth = [];
      let val;
      switch (call.functionName.toString()) {
        case "binding":
          val = map({ issuer: address(trust.issuer), policy: bytes(trust.policy), ...(registry ? {} : { registry: address(trust.registry) }) });
          break;
        case "get":
          val = registry ? map({ subject: address(subject), controller: address(controller), certificate: bytes(certificate),
            profile: bytes(hash(8)), model: nativeToScVal(1n, { type: "u256" }), benchmark: nativeToScVal(2n, { type: "u256" }),
            issued_at: xdr.ScVal.scvU32(100), expires_at: xdr.ScVal.scvU32(150), revoked: xdr.ScVal.scvBool(false) })
            : map({ scope, issued_at: xdr.ScVal.scvU32(111), revoked: xdr.ScVal.scvBool(false), consumed: xdr.ScVal.scvBool(consumed) });
          break;
        case "receipt":
          val = map({ grant: bytes(grant), accepted_at: xdr.ScVal.scvU32(112) });
          break;
        case "grant": {
          scope = call.args[0];
          const nonce = scope.value.find(e => e.key.sym.toString() === "nonce").val.value;
          grant = await grantId(trust, { passport, controller, subject, model: "1".padStart(64, "0"),
            benchmark: "2".padStart(64, "0"), nonce: Buffer.from(nonce.value).toString("hex"), action: hash(10), expires_at: 130 });
          val = bytes(grant);
          break;
        }
        case "submit":
        case "revoke": {
          assert.equal(call.args[0].toXDR("base64"), bytes(grant).toXDR("base64"));
          val = xdr.ScVal.scvVoid();
          break;
        }
        default: assert.fail("Unexpected contract call");
      }
      if (["grant", "revoke", "submit"].includes(call.functionName.toString())) {
          const rootInvocation = new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
              badAuth ? new xdr.InvokeContractArgs({ ...call, functionName: "unrelated" }) : call),
            subInvocations: [],
          });
          auth.push(new xdr.SorobanAuthorizationEntry({
            credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(), rootInvocation,
          }).toXDR("base64"));
      }
      result = { latestLedger: 110, minResourceFee: "400", transactionData: new SorobanDataBuilder().setResourceFee(400).build().toXDR("base64"),
        results: [{ xdr: val.toXDR("base64"), auth }] };
    }
    await route.fulfill({ json: { jsonrpc: "2.0", id, result } });
  });
  await page.goto(origin + "/#delegation");
  const input = name => page.locator(`#delegate-form [name="${name}"]`);
  await input("task").selectOption("grant");
  for (const [name, value] of Object.entries({ ...trust, source: controller, passport, digest: hash(10), expiry: "130" })) {
    await input(name).fill(value);
  }
  async function prepare(message) {
    await page.click("#delegate-prepare");
    await page.waitForSelector("#delegate-prepare:enabled");
    assert.match(await page.innerText("#delegate-status"), message);
  }
  await prepare(/Simulation passed/);
  const envelope = TransactionBuilder.fromXDR(await page.inputValue("#delegate-xdr"), Networks.TESTNET);
  assert.equal(envelope.signatures.length, 0);
  assert.equal(envelope.fee, "500");
  assert.equal(envelope.source, controller);
  await input("task").selectOption("inspect");
  assert.equal(await page.isVisible("#delegate-confirm"), false);
  await input("grant").fill(grant);
  await prepare(/Historical record/);
  assert.match(await page.innerText("#delegate-facts"), /Accepted at ledger 112/);
  await input("task").selectOption("grant");
  consumed = false;
  await input("task").selectOption("submit");
  await prepare(/differs from the grant/);
  await input("source").fill(subject);
  await prepare(/Simulation passed/);
  await input("task").selectOption("revoke");
  await prepare(/Simulation passed/);
  await input("source").fill(controller);
  await input("task").selectOption("grant");
  await input("cap").fill("499");
  await prepare(/fee exceeds/);
  await input("cap").fill("500");
  badAuth = true;
  await prepare(/Unexpected authorization/);
  assert.equal(await page.isVisible("#delegate-confirm"), false);
  await page.close();
}

// Chromium exercises the built Studio with synthetic RPC responses and real SDK XDR.
import assert from "node:assert/strict";
import { Keypair, hash as sha256, Address, Networks, SorobanDataBuilder, StrKey, TransactionBuilder, nativeToScVal, scvSortedMap, xdr } from "@stellar/stellar-sdk";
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
const controllerKey = Keypair.random(), ownerKey = Keypair.random();
const subject = account(5), controller = controllerKey.publicKey(), owner = ownerKey.publicKey(), certificate = hash(7);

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

// Synthetic Testnet responses for UI tests. Nothing here is a ledger read or a validity check.
// Also used by studio-workflows-smoke.mjs.
export const fixtures = { trust, subject, controller, controllerKey, owner, certificate, hash, account };

export async function mockDelegationRpc(page) {
  const passport = await passportId(trust.registry, subject, certificate);
  const state = { badAuth: false, consumed: true, passportIssue: false, grant: undefined };
  let scope;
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
          val = registry && state.passportIssue ? xdr.ScVal.scvVoid() : registry ? map({ subject: address(subject), controller: address(controller), certificate: bytes(certificate),
            profile: bytes(hash(8)), model: nativeToScVal(1n, { type: "u256" }), benchmark: nativeToScVal(2n, { type: "u256" }),
            issued_at: xdr.ScVal.scvU32(100), expires_at: xdr.ScVal.scvU32(150), revoked: xdr.ScVal.scvBool(false) })
            : map({ scope, issued_at: xdr.ScVal.scvU32(111), revoked: xdr.ScVal.scvBool(false), consumed: xdr.ScVal.scvBool(state.consumed) });
          break;
        case "certificate":
          val = map({ profile: bytes(hash(8)), subject: address(subject), relation: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("AtlasThreshold")]),
            metric: xdr.ScVal.scvU32(12), evidence: nativeToScVal(1n, { type: "u256" }), nonce: bytes(hash(9)),
            issued_at: xdr.ScVal.scvU32(100), revoked: xdr.ScVal.scvBool(false) });
          break;
        case "profile":
          val = map({ relation: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("AtlasThreshold")]), model_owner: address(owner),
            benchmark_owner: address(controller), model_commitment: nativeToScVal(1n, { type: "u256" }),
            benchmark_commitment: nativeToScVal(2n, { type: "u256" }), circuit_digest: bytes(hash(11)), setup_digest: bytes(hash(12)),
            key: map({ alpha: xdr.ScVal.scvBytes(Buffer.alloc(96, 1)), beta: xdr.ScVal.scvBytes(Buffer.alloc(192, 2)),
              gamma: xdr.ScVal.scvBytes(Buffer.alloc(192, 3)), delta: xdr.ScVal.scvBytes(Buffer.alloc(192, 4)),
              ic: xdr.ScVal.scvVec(Array.from({length: 6}, () => xdr.ScVal.scvBytes(Buffer.alloc(96, 5)))) }) });
          break;
        case "policy":
          val = map({ profile: bytes(hash(8)), minimum: xdr.ScVal.scvU32(12), max_age_ledgers: xdr.ScVal.scvU32(50) });
          break;
        case "profile_active":
        case "satisfies":
          val = xdr.ScVal.scvBool(true);
          break;
        case "receipt":
          val = map({ grant: bytes(state.grant), accepted_at: xdr.ScVal.scvU32(112) });
          break;
        case "authorized":
          val = xdr.ScVal.scvBool(false);
          break;
        case "grant": {
          scope = call.args[0];
          const nonce = scope.value.find(e => e.key.sym.toString() === "nonce").val.value;
          state.grant = await grantId(trust, { passport, controller, subject, model: "1".padStart(64, "0"),
            benchmark: "2".padStart(64, "0"), nonce: Buffer.from(nonce.value).toString("hex"), action: hash(10), expires_at: 130 });
          val = bytes(state.grant);
          break;
        }
        case "issue": {
          val = bytes(passport);
          const rootInvocation = new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
              state.badAuth ? new xdr.InvokeContractArgs({ ...call, functionName: "unrelated" }) : call),
            subInvocations: [],
          });
          for (const [nonce, authorizer] of [subject, controller, owner].entries()) {
            const credentials = authorizer === subject ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount()
              : xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
                address: Address.fromString(authorizer).toScAddress(), nonce: BigInt(nonce),
                signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
              }));
            auth.push(new xdr.SorobanAuthorizationEntry({ credentials, rootInvocation }).toXDR("base64"));
          }
          break;
        }
        case "submit":
        case "revoke": {
          // Passport revocation names the passport; delegation calls name the grant.
          assert.equal(call.args[0].toXDR("base64"), bytes(registry ? passport : state.grant).toXDR("base64"));
          val = xdr.ScVal.scvVoid();
          break;
        }
        default: assert.fail("Unexpected contract call");
      }
      if (["grant", "revoke", "submit"].includes(call.functionName.toString())) {
          const rootInvocation = new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
              state.badAuth ? new xdr.InvokeContractArgs({ ...call, functionName: "unrelated" }) : call),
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
  return { passport, state };
}

export async function exerciseDelegation(context, origin) {
  const page = await context.newPage();
  const { passport, state } = await mockDelegationRpc(page);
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
  await input("grant").fill(state.grant);
  await prepare(/Historical record/);
  assert.match(await page.innerText("#delegate-facts"), /Accepted at ledger 112/);
  await input("task").selectOption("grant");
  state.consumed = false;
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
  state.badAuth = true;
  await prepare(/Unexpected authorization/);
  assert.equal(await page.isVisible("#delegate-confirm"), false);
  state.badAuth = false;
  await page.goto(origin + "/#passports");
  const passportInput = name => page.locator(`#passport-form [name="${name}"]`);
  for (const [name, value] of Object.entries({ source: subject, passport,
    registry: trust.registry, registryWasm: trust.registryWasm,
    issuer: trust.issuer, issuerWasm: trust.issuerWasm, policy: trust.policy })) {
    await passportInput(name).fill(value);
  }
  await page.click("#passport-prepare");
  await page.waitForSelector("#passport-prepare:enabled");
  assert.match(await page.innerText("#passport-status"), /Historical passport/);
  assert.match(await page.innerText("#passport-facts"), /Current pinned authorization.*Denied/s);
  assert.equal(await page.isVisible("#passport-confirm"), false);
  await page.screenshot({ path: 'dist/browser-review/passports-desktop.png', fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await page.screenshot({ path: 'dist/browser-review/passports-mobile.png', fullPage: true });
  state.passportIssue = true;
  await passportInput("task").selectOption("issue");
  for (const [name, value] of Object.entries({ certificate, subject, controller,
    model: "1".padStart(64, "0"), benchmark: "2".padStart(64, "0"), expiry: "130" })) {
    await passportInput(name).fill(value);
  }
  await page.click("#passport-prepare");
  await page.waitForSelector("#passport-prepare:enabled");
  assert.match(await page.innerText("#passport-status"), /Unsigned issuance prepared/);
  assert.equal(await page.isVisible("#passport-confirm"), false);
  const issueEnvelope = TransactionBuilder.fromXDR(await page.inputValue("#passport-xdr"), Networks.TESTNET);
  assert.equal(issueEnvelope.source, subject);
  assert.equal(issueEnvelope.signatures.length, 0);
  const json = await page.inputValue("#passport-request");
  const request = JSON.parse(json);
  assert.equal(request.network, Networks.TESTNET);
  assert.equal(request.roles[0].type, "sorobanCredentialsSourceAccount");
  assert.equal(request.deadline, 129);
  assert.match(await page.innerText("#passport-roles"), /Source signs the final envelope/);
  assert.equal(await page.isEnabled("#passport-assemble"), false);
  const paste = async (button, data, expected) => {
    await page.fill("#passport-import", JSON.stringify(data));
    await page.locator("#passport-" + button).press("Enter");
    await page.waitForFunction(() => !document.getElementById("passport-handoff").inert);
    assert.match(await page.innerText("#passport-status"), expected);
  };
  await paste("load", { ...request, network: Networks.PUBLIC }, /differs/);
  await paste("load", { ...request, invocation: "unrelated" }, /differs/);
  await paste("load", { ...request, source: owner }, /differs/);
  await paste("load", { ...request, deadline: 114 }, /expired/);
  await paste("load", request, /Request matches/);
  const response = (index, key) => {
    const { role, address, preimage } = request.roles[index];
    return { version: "zyronix.passport.response.v1",
      request: Buffer.from(sha256(Buffer.from(json))).toString("hex"), role, address,
      signature: Buffer.from(key.sign(sha256(Buffer.from(preimage, "base64")))).toString("base64") };
  };
  const first = response(1, controllerKey);
  await paste("accept", response(1, ownerKey), /signature/i);
  await paste("accept", { ...first, request: hash(0) }, /mismatched/);
  await paste("accept", first, /Verified one/);
  await paste("accept", first, /Duplicate/);
  assert.equal(await page.isEnabled("#passport-assemble"), false);
  await paste("accept", response(2, ownerKey), /Verified one/);
  await page.locator("#passport-assemble").press("Enter");
  await page.waitForFunction(() => !document.getElementById("passport-handoff").inert);
  assert.match(await page.innerText("#passport-status"), /All role entries passed/);
  const final = TransactionBuilder.fromXDR(await page.inputValue("#passport-xdr"), Networks.TESTNET);
  assert.equal(final.signatures.length, 0);
  assert.equal(final.operations[0].auth[0].credentials.type, "sorobanCredentialsSourceAccount");
  for (const entry of final.operations[0].auth.slice(1)) {
    assert.equal(entry.credentials.value.signatureExpirationLedger, request.deadline);
    assert.equal(entry.credentials.value.signature.type, "scvVec");
  }
  assert.equal(await page.isVisible("#passport-confirm"), true);
  for (const width of [360, 390, 768, 1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    if (width === 390 || width === 1280) {
      await page.screenshot({ path: 'dist/browser-review/passport-handoff-' + width + '.png', fullPage: true });
    }
  }
  await passportInput("source").fill(owner);
  assert.equal(await page.isVisible("#passport-confirm"), false);
  assert.equal(await page.inputValue("#passport-request"), "");
  await passportInput("source").fill(subject);
  state.badAuth = true;
  await page.click("#passport-prepare");
  await page.waitForSelector("#passport-prepare:enabled");
  assert.match(await page.innerText("#passport-status"), /Unexpected authorization invocation/);
  await page.close();
}

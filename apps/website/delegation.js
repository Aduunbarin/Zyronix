import { signTransaction } from "@stellar/freighter-api";
import { Networks, rpc, scValToNative } from "@stellar/stellar-sdk";
import { ZyronixClient, address, id, buildOperation, hex, requiresRestoration } from "../../sdk/typescript/src/index.js";
import { DelegationClient, grantId } from "../../sdk/typescript/src/delegation.js";
import { PassportClient } from "../../sdk/typescript/src/passport.js";
import { confirmWalletSignature } from "./studio-client.js";

async function receipt(client, source, grant, record) {
  const { subject, action } = record.scope;
  const reader = new ZyronixClient(client.trust.target, source, client.server);
  const value = await reader.read("receipt", address(subject), id(action));
  if (value.type === "scvVoid" && !record.consumed) return "No submission recorded";
  const [at, key] = value.type === "scvMap" ? value.value : [];
  if (!key || value.value.length !== 2 || at.key.type !== "scvSymbol" || at.key.sym.toString() !== "accepted_at" ||
      at.val.type !== "scvU32" || key.key.type !== "scvSymbol" || key.key.sym.toString() !== "grant" ||
      key.val.type !== "scvBytes") throw Error("Receipt unavailable or malformed. Refresh the grant.");
  const accepted = scValToNative(at.val), ref = hex(scValToNative(key.val));
  const winner = ref === grant ? record : await client.get(ref);
  if (!winner?.consumed || winner.scope.action !== action || winner.scope.subject !== subject ||
      accepted < winner.issued_at || accepted >= winner.scope.expires_at || record.consumed !== (ref === grant)) {
    throw Error("Review receipt disagrees with the grant. Refresh the grant.");
  }
  return `Accepted at ledger ${accepted} under grant ${ref}`;
}

export async function simulateReview(server, source, operation, cap, expectedGrant) {
  const account = await server.getAccount(source);
  if (account.accountId() !== source) throw Error("Unexpected source account.");
  const draft = buildOperation(account, operation, Networks.TESTNET);
  const simulation = await server.simulateTransaction(draft, undefined, "record");
  if (rpc.Api.isSimulationError(simulation)) throw Error("Contract simulation denied. Check the action, expiry and live policy.");
  if (requiresRestoration(simulation)) throw Error("Restore archived records before preparing this transaction.");
  const result = simulation.result;
  const entry = result?.auth[0], fn = entry?.rootInvocation.function;
  if (result?.auth.length !== 1 || entry.credentials.type !== "sorobanCredentialsSourceAccount" ||
      fn.type !== "sorobanAuthorizedFunctionTypeContractFn" || entry.rootInvocation.subInvocations.length ||
      fn.value.toXDR("base64") !== operation.body.value.hostFunction.value.toXDR("base64")) {
    throw Error("Unexpected authorization. Only the displayed source account and exact call are supported.");
  }
  if (expectedGrant ? result.retval.type !== "scvBytes" || hex(scValToNative(result.retval)) !== expectedGrant
                    : result.retval.type !== "scvVoid") throw Error("Unexpected simulated result.");
  const transaction = rpc.assembleTransaction(draft, simulation).build();
  const fee = Number(transaction.fee);
  if (!Number.isSafeInteger(cap) || cap < 1 || cap > 10000000 || !Number.isSafeInteger(fee) || fee < 1 || fee > cap) {
    throw Error("Prepared fee exceeds the allowed limit. Check the maximum in stroops.");
  }
  return transaction;
}

async function load(values) {
  const { source, task, passport, digest, expiry } = values;
  const trust = Object.fromEntries(["target", "targetWasm", "registry", "registryWasm", "issuer", "issuerWasm", "policy"]
    .map(name => [name, values[name]]));
  const client = new DelegationClient(trust, source);
  const { server } = client;
  const facts = [["Network", "Stellar Testnet"], ["Source", source], ["Operation", task],
    ["Review contract", trust.target], ["Review WASM", trust.targetWasm], ["Registry", trust.registry],
    ["Registry WASM", trust.registryWasm], ["Issuer", trust.issuer], ["Issuer WASM", trust.issuerWasm], ["Policy", trust.policy]];
  let operation, grant = values.grant, scope;
  if (task === "passport" || task === "grant") {
    await client.assertBinding();
    const record = await new PassportClient(trust, source, server).get(passport);
    if (!record) throw Error("Passport not found.");
    const { subject, controller, model, benchmark } = record;
    facts.push(["Passport", passport], ["Certificate", record.certificate], ["Profile", record.profile],
      ["Passport revoked", record.revoked], ["Passport expiry", record.expires_at]);
    scope = { subject, controller, model, benchmark, passport };
    if (task === "grant") {
      if (source !== controller) throw Error("Only the passport controller can grant a review.");
      if (record.revoked || Number(expiry) > record.expires_at) throw Error("Check passport revocation and expiry.");
      scope = { ...scope, action: digest, expires_at: Number(expiry), nonce: hex(crypto.getRandomValues(new Uint8Array(32))) };
      grant = await grantId(trust, scope);
      operation = client.grant(scope);
    }
  } else {
    const record = await client.get(grant);
    if (!record) throw Error("Grant not found.");
    scope = record.scope;
    facts.push(["Passport", scope.passport], ["Issued at", record.issued_at], ["Consumed", record.consumed], ["Revoked", record.revoked]);
    if (task === "inspect") facts.push(["Review receipt", await receipt(client, source, grant, record)]);
    if (task === "submit") {
      if (source !== scope.subject || digest !== scope.action) throw Error("Source or review digest differs from the grant.");
      if (record.revoked || record.consumed) throw Error("This grant is revoked or already consumed.");
      operation = client.submit(grant, source, digest);
    }
    if (task === "revoke") {
      if (![scope.controller, scope.subject].includes(source)) throw Error("Only the subject or controller may revoke.");
      operation = client.revoke(grant, source);
    }
  }
  facts.push(["Subject", scope.subject], ["Controller", scope.controller], ["Model", scope.model], ["Benchmark", scope.benchmark]);
  if (grant) facts.push(["Grant ID", grant], ["Permitted function", "submit"], ["Review digest", scope.action],
    ["Nonce", scope.nonce], ["Exclusive expiry", scope.expires_at]);
  const latest = (await server.getHealth()).latestLedger;
  if (!Number.isSafeInteger(latest) || latest < 1) throw Error("Testnet ledger unavailable.");
  facts.push(["Observed ledger", latest]);
  if (!operation) return { facts };
  const cap = Number(values.cap);
  const transaction = await simulateReview(server, source, operation, cap, task === "grant" ? grant : undefined);
  facts.push(["Total fee bid (stroops)", transaction.fee], ["Your maximum (stroops)", cap],
    ["Envelope expires", new Date(Number(transaction.timeBounds.maxTime) * 1000).toISOString()]);
  return { facts, transaction, client, source, grant };
}

export function mountDelegation({ wallet, renderFacts, clearFacts, status, transactionURL }) {
  const el = name => document.getElementById("delegate-" + name);
  const form = el("form");
  let pending, version = 0, sending = false;
  function notice(message, tone = "") {
    status("delegate-status", message, tone);
    if (!document.getElementById("delegation").hidden) el("status").focus();
  }
  function reset() {
    version++;
    pending = undefined;
    el("review").hidden = el("link").hidden = true;
    el("xdr").value = "";
    clearFacts("delegate-facts");
    const task = form.elements.task.value;
    for (const label of form.querySelectorAll("[data-tasks]")) {
      label.hidden = label.querySelector("input").disabled = !label.dataset.tasks.split(" ").includes(task);
    }
    const read = ["passport", "inspect"].includes(task);
    el("prepare").textContent = read ? "Inspect on Testnet" : "Simulate and prepare";
    el("prepare").disabled = sending;
    status("delegate-status", read ? "Enter the record and deployment details to inspect." : "Simulation creates an unsigned envelope for review.");
  }
  reset();
  form.addEventListener("input", reset);
  window.addEventListener("hashchange", () => { if (!sending && location.hash !== "#delegation") reset(); });
  document.getElementById("privacy-clear").addEventListener("click", () => { form.reset(); reset(); });
  const example = import.meta.env.REVIEW_EXAMPLE;
  el("example").hidden = !example;
  el("sample").addEventListener("click", () => inspect(example));
  form.addEventListener("submit", event => {
    event.preventDefault();
    inspect(Object.fromEntries(new FormData(form)));
  });
  async function inspect(values) {
    if (sending) return;
    reset();
    const current = version;
    el("prepare").disabled = true;
    status("delegate-status", "Checking contract bindings and Testnet state…");
    try {
      const review = await load(values);
      if (current !== version) return;
      renderFacts("delegate-facts", review.facts);
      if (review.transaction) {
        pending = review;
        el("xdr").value = review.transaction.toXDR();
        el("review").hidden = false;
        notice("Simulation passed. Review every parameter before signing.");
      } else notice("Historical record loaded from Testnet.");
    } catch (error) {
      if (current === version) notice(error.message, "bad");
    } finally {
      if (current === version) el("prepare").disabled = false;
    }
  }
  el("confirm").addEventListener("click", async () => {
    if (!pending || sending) return;
    const { client, transaction, source, grant } = pending;
    pending = undefined;
    sending = form.inert = el("review").hidden = el("prepare").disabled = true;
    const current = version;
    let attempted = false;
    const check = () => {
      if (version !== current || location.hash !== "#delegation" ||
          Number(transaction.timeBounds.maxTime) <= Date.now() / 1000) throw Error("Review expired. Simulate again.");
    };
    try {
      notice("Confirm the reviewed transaction in Freighter.");
      if (await wallet() !== source) throw Error("Select the reviewed source account in Freighter.");
      await client.assertBinding();
      check();
      const response = await signTransaction(transaction.toXDR(), { networkPassphrase: Networks.TESTNET, address: source });
      if (response.error || response.signerAddress !== source) throw Error("Freighter did not sign with the expected account.");
      const signed = confirmWalletSignature(transaction, response.signedTxXdr, source);
      check();
      const hash = hex(signed.hash());
      el("link").href = transactionURL(hash);
      el("link").hidden = false;
      attempted = true;
      notice("Waiting for Testnet confirmation…");
      const sent = await client.server.sendTransaction(signed);
      if (sent.hash !== hash || !["PENDING", "DUPLICATE"].includes(sent.status)) throw Error("Submission unconfirmed.");
      const result = await client.server.pollTransaction(hash, { attempts: 24 });
      if (version !== current) return;
      if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) throw Error("Transaction failed or unconfirmed.");
      form.elements.grant.value = grant;
      notice(`Confirmed at ledger ${result.ledger}. Select Inspect grant and receipt to refresh state.`, "good");
    } catch (error) {
      if (version === current) notice(attempted ? "Check the transaction on Stellar Expert before retrying." : error.message, "bad");
    } finally {
      sending = form.inert = el("prepare").disabled = false;
    }
  });
}

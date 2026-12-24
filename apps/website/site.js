import { mountDelegation } from "./delegation.js";
import { mountPassports } from "./passports.js";
import { getNetworkDetails, isConnected, requestAccess, signTransaction } from "@stellar/freighter-api";
import { Networks, rpc } from "@stellar/stellar-sdk";
import { ZyronixClient, hex } from "../../sdk/typescript/src/index.js";
import { policyVerdict } from "../../explorer/logic.js";
import {
  DOCUMENT_LIMIT, KEY_LIMIT, assertCompatibleVerifier, assertMatchingEvaluation, assertMatchingKey,
  certificateFromResult, confirmWalletSignature, contractAddress, identifier, loadProfileBinding,
  makeProofWorker, policyVersion, prepareCertification, readBinding, readBundle, recordType, subjectAddress,
} from "./studio-client.js";

import { inspectFiles, dashboardSnapshot, inspectHistory } from "./workspace.js";
import { BlsClient } from "../../sdk/typescript/src/bls.js";
import { inspectPublicProof } from "../../sdk/typescript/src/artifacts.js";
import { inspectChallengeReceipt } from "./challenge-evidence.mjs";

const el = (id) => document.getElementById(id);
const views = ["overview", "studio", "verify", "registry", "dashboard", "artifacts", "history", "account", "privacy", "core-v2", "delegation", "passports"];
const verifyForm = el("verify-form");
const registryForm = el("registry-form");
const generateForm = el("studio-generate");
const importForm = el("studio-import");
const receiptLoad = fetch(new URL("./testnet.json", import.meta.url))
  .then((response) => response.ok ? response.json() : null)
  .catch(() => null);

let proof;
let prepared;
let studioBusy = false;

function status(id, message, tone = "") {
  el(id).textContent = message;
  el(id).dataset.tone = tone;
}

function displayError(error) {
  return error instanceof Error ? error.message : "Try again in a moment.";
}

function field(form, name) {
  return form.elements.namedItem(name);
}

function input(form, name) {
  return field(form, name).value.trim();
}

function transactionURL(hash) {
  return `https://stellar.expert/explorer/testnet/tx/${identifier(hash, "transaction hash")}`;
}

function renderFacts(id, facts) {
  const list = el(id);
  list.replaceChildren(...facts.map(([name, content]) => {
    const row = document.createElement("div");
    const label = document.createElement("dt");
    label.textContent = name;
    const value = document.createElement("dd");
    value.append(content instanceof Node ? content : document.createTextNode(String(content)));
    row.append(label, value);
    return row;
  }));
  list.hidden = false;
}

function clearFacts(id) {
  el(id).replaceChildren();
  el(id).hidden = true;
}

function show(view, focus = false) {
  for (const id of views) el(id).hidden = id !== view;
  for (const link of document.querySelectorAll("#home-link, .workspace-nav a")) {
    if (link.hash === `#${view}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (view === "overview") el("workspace-link").removeAttribute("aria-current");
  else el("workspace-link").setAttribute("aria-current", "true");
  if (focus) {
    const challenge = location.hash === "#challenge-title";
    const heading = challenge ? el("challenge-title") : el(view).querySelector("h1");
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    if (challenge) heading.scrollIntoView({ block: "start", behavior: "instant" });
    else window.scrollTo({ top: 0, behavior: "instant" });
  }
}

function navigate(view) {
  if (location.hash === `#${view}`) show(view, true);
  else location.hash = view;
}

function currentView() {
  const route = location.hash.slice(1);
  if (route === "challenge-title") return "core-v2";
  return views.includes(route) ? route : "overview";
}

window.addEventListener("hashchange", () => {
  if (location.hash !== "#main") show(currentView(), true);
});

// Re-enable a button that was disabled while working and give back any focus it lost.
function release(button) {
  button.disabled = false;
  if (document.activeElement === document.body) button.focus({ preventScroll: true });
}

function clearProof() {
  proof = prepared = undefined;
  el("proof-output").hidden = true;
  el("transaction-review").hidden = true;
  el("transaction-link").hidden = true;
  el("new-certificate").hidden = true;
  el("prepare-transaction").disabled = false;
  status("transaction-status", "");
}

function studioMode(mode) {
  if (studioBusy) return;
  for (const button of document.querySelectorAll("[data-mode]")) {
    const active = button.dataset.mode === mode;
    button.setAttribute("aria-pressed", String(active));
    el(`studio-${button.dataset.mode}`).hidden = !active;
  }
  clearProof();
  status("proof-status", "Ready for your next evaluation.");
}

function studioControls(busy, statusId) {
  studioBusy = busy;
  // Disabling or hiding the focused button drops keyboard focus, so move it to the announced status.
  if (busy && el("studio").contains(document.activeElement) && document.activeElement.matches("button")) {
    el(statusId).focus({ preventScroll: true });
  }
  for (const button of document.querySelectorAll("#studio button")) button.disabled = busy;
}

function presentProof(bundle) {
  proof = bundle;
  const evaluation = bundle.evaluation;
  const facts = [
    ["Score", `${evaluation.score} / 4 correct`],
    ["Proof system", "Groth16 · BN254"],
    ["Evidence commitment", evaluation.evidence],
  ];
  if (bundle.type === "testnet") {
    facts.push(["Contract", bundle.binding.contract], ["Profile", bundle.binding.profile],
      ["Subject", bundle.binding.subject], ["Nonce", bundle.binding.nonce]);
  }
  renderFacts("proof-facts", facts);
  el("proof-output").hidden = false;
  el("sample-certificate").hidden = bundle.type !== "sample";
  el("certify-actions").hidden = bundle.type !== "testnet";
  status("proof-status", bundle.type === "testnet"
    ? "Proof verified locally against the registered Testnet profile. Ready for certification."
    : "Proof verified locally with its development key. This sample has no on-chain certificate.", "good");
}

async function runStudio(task, pending) {
  if (studioBusy) return;
  clearProof();
  studioControls(true, "proof-status");
  status("proof-status", pending);
  try {
    presentProof(await task());
  } catch (error) {
    status("proof-status", displayError(error), "bad");
  } finally {
    studioControls(false);
  }
}

async function sample() {
  await runStudio(async () => {
    const { evaluation, key } = await makeProofWorker({ operation: "sample" });
    const bundle = readBundle({ version: 1, type: "sample", evaluation, key });
    const { valid } = await makeProofWorker({ operation: "verify", key: bundle.key, evaluation: bundle.evaluation });
    if (!valid) throw new Error("The generated proof failed verification.");
    return bundle;
  }, "Generating fresh parameters and a proof on this device…");
}

async function takeFile(form, name, limit) {
  const control = field(form, name);
  const file = control.files[0];
  control.value = "";
  if (!file?.size || file.size > limit) throw new Error(`Choose a nonempty ${name} file under ${limit / 1024} KiB.`);
  return file;
}

async function getReceipt() {
  const receipt = await receiptLoad;
  if (!receipt) throw new Error("Testnet configuration is unavailable. Reload the workspace to try again.");
  return receipt;
}

el("run-sample").addEventListener("click", sample);
for (const link of document.querySelectorAll("[data-run-sample]")) {
  link.addEventListener("click", (event) => {
    event.preventDefault();
    navigate("studio");
    studioMode("sample");
    void sample();
  });
}
for (const button of document.querySelectorAll("[data-mode]")) {
  button.addEventListener("click", () => studioMode(button.dataset.mode));
}

generateForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void runStudio(async () => {
    const binding = readBinding({
      contract: input(generateForm, "contract"), profile: input(generateForm, "profile"),
      subject: input(generateForm, "subject"), nonce: hex(crypto.getRandomValues(new Uint8Array(32))),
    });
    const [witnessFile, keyFile] = await Promise.all([
      takeFile(generateForm, "witness", DOCUMENT_LIMIT), takeFile(generateForm, "key", KEY_LIMIT),
    ]);
    const profile = await loadProfileBinding(binding, await getReceipt());
    const witness = JSON.parse(await witnessFile.text());
    const keyBytes = new Uint8Array(await keyFile.arrayBuffer());
    const { evaluation, key } = await makeProofWorker({ operation: "prove", witness, context: profile.context }, keyBytes);
    assertMatchingKey(key, profile.key);
    assertMatchingEvaluation(evaluation, profile);
    return readBundle({ version: 1, type: "testnet", binding, evaluation });
  }, "Reading the public profile and generating the proof on this device…");
});

importForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void runStudio(async () => {
    const file = await takeFile(importForm, "bundle", DOCUMENT_LIMIT);
    const bundle = readBundle(JSON.parse(await file.text()));
    let key = bundle.key;
    if (bundle.type === "testnet") {
      const profile = await loadProfileBinding(bundle.binding, await getReceipt());
      assertMatchingEvaluation(bundle.evaluation, profile);
      key = profile.key;
    }
    const { valid } = await makeProofWorker({ operation: "verify", key, evaluation: bundle.evaluation });
    if (!valid) throw new Error("The supplied Groth16 proof failed verification.");
    return bundle;
  }, "Checking the proof on this device…");
});

el("download-proof").addEventListener("click", () => {
  if (!proof) return;
  const blob = new Blob([JSON.stringify(proof, null, 2) + "\n"], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `zyronix-${proof.type}-proof.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5_000);
});

async function wallet() {
  const connection = await isConnected();
  if (connection.error || !connection.isConnected) throw new Error("Open the Freighter browser extension to connect a Testnet wallet.");
  const network = await getNetworkDetails();
  if (network.error || network.networkPassphrase !== Networks.TESTNET) throw new Error("Switch Freighter to Stellar Testnet.");
  const permission = await requestAccess();
  if (permission.error || !permission.address) throw new Error("Freighter did not grant access to the selected account.");
  return permission.address;
}

el("prepare-transaction").addEventListener("click", async () => {
  if (studioBusy || proof?.type !== "testnet") return;
  prepared = undefined;
  el("transaction-review").hidden = true;
  studioControls(true, "transaction-status");
  status("transaction-status", "Connecting Freighter and simulating the certification…");
  try {
    const address = await wallet();
    prepared = await prepareCertification(proof, await getReceipt(), address);
    renderFacts("transaction-facts", [
      ["Operation", "Certify evaluation"], ["Network", "Stellar Testnet"],
      ["Maximum fee", `${(prepared.fee / 10_000_000).toFixed(7)} XLM`],
      ["Signing account", address],
    ]);
    el("transaction-review").hidden = false;
    status("transaction-status", "Simulation passed. Review the fee and sign within three minutes.", "good");
  } catch (error) {
    status("transaction-status", displayError(error), "bad");
  } finally {
    studioControls(false);
  }
});

el("sign-transaction").addEventListener("click", async () => {
  if (studioBusy || !prepared || proof?.type !== "testnet") return;
  const { transaction, client } = prepared;
  const { binding } = proof;
  prepared = undefined;
  studioControls(true, "transaction-status");
  let submittedHash;
  let attempted = false;
  try {
    status("transaction-status", "Confirm the transaction in Freighter.");
    const network = await getNetworkDetails();
    if (network.error || network.networkPassphrase !== Networks.TESTNET) throw new Error("Switch Freighter to Stellar Testnet.");
    if (Number(transaction.timeBounds?.maxTime) <= Math.floor(Date.now() / 1000)) throw new Error("The simulation expired. Connect and simulate again.");
    const signedTx = await signTransaction(transaction.toXDR(), { networkPassphrase: Networks.TESTNET, address: binding.subject });
    if (signedTx.error || signedTx.signerAddress !== binding.subject) throw new Error("Freighter did not sign with the evaluation subject.");
    const signed = confirmWalletSignature(transaction, signedTx.signedTxXdr, binding.subject);
    submittedHash = hex(signed.hash());
    el("transaction-link").href = transactionURL(submittedHash);
    el("transaction-link").hidden = false;
    status("transaction-status", "Submitting to Testnet and waiting for confirmation…");
    attempted = true;
    const sent = await client.server.sendTransaction(signed);
    if (sent.status === "ERROR" || sent.status === "TRY_AGAIN_LATER") {
      attempted = false;
      el("transaction-link").hidden = true;
      throw new Error("Testnet did not accept the transaction. Simulate it again before retrying.");
    }
    const result = await client.server.pollTransaction(submittedHash, { attempts: 18 });
    if (result.status === rpc.Api.GetTransactionStatus.FAILED) {
      attempted = false;
      throw new Error("The submitted transaction failed on Testnet. Inspect it before retrying.");
    }
    if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
      throw new Error("Confirmation is pending. Check the submitted transaction before retrying.");
    }
    const certificate = certificateFromResult(result);
    if (!certificate) throw new Error("The transaction succeeded but the RPC omitted its certificate ID.");
    el("new-certificate").hidden = false;
    el("new-certificate").onclick = (event) => {
      event.preventDefault();
      openCertificate({ contract: binding.contract, certificate, subject: binding.subject });
    };
    status("transaction-status", `Certificate confirmed at ledger ${result.ledger.toLocaleString()}.`, "good");
  } catch (error) {
    status("transaction-status", attempted ? `${displayError(error)} Inspect the transaction link for its latest status.` : displayError(error), "bad");
  } finally {
    el("transaction-review").hidden = true;
    studioControls(false);
    el("prepare-transaction").disabled = attempted;
  }
});

function openCertificate(values) {
  for (const name of ["contract", "certificate", "subject", "policy", "version"]) field(verifyForm, name).value = values[name] ?? "";
  navigate("verify");
  void checkCertificate();
}

async function openSample() {
  try {
    const receipt = await getReceipt();
    openCertificate({ ...receipt, subject: receipt.stored.subject });
  } catch (error) {
    navigate("verify");
    status("verify-status", displayError(error), "bad");
  }
}

for (const control of document.querySelectorAll("[data-open-certificate], #load-certificate")) {
  control.addEventListener("click", (event) => { event.preventDefault(); void openSample(); });
}

let verifyRequest = 0;
async function checkCertificate() {
  const request = ++verifyRequest;
  clearFacts("verify-facts");
  el("verify-profile").hidden = el("verify-transaction").hidden = true;
  status("verify-status", "Reading the selected contract from Stellar Testnet…");
  try {
    const values = {
      contract: contractAddress(input(verifyForm, "contract")),
      certificate: identifier(input(verifyForm, "certificate"), "certificate ID"),
      subject: input(verifyForm, "subject"),
      policy: input(verifyForm, "policy"),
      version: policyVersion(input(verifyForm, "version")),
    };
    if (values.subject) subjectAddress(values.subject);
    if (values.policy) values.policy = identifier(values.policy, "policy ID");
    if (values.version && !values.policy) throw new Error("Enter a policy ID to check a specific policy version.");
    const receipt = await getReceipt();
    const reference = values.contract === receipt.contract;
    const client = new ZyronixClient(values.contract, receipt.source);
    if (reference) await assertCompatibleVerifier(client, receipt.wasm_sha256);
    const certificate = await client.certificate(values.certificate);
    if (!certificate) throw new Error("This certificate is unavailable on Testnet.");
    const active = await client.profileActive(certificate.profile);
    let rule, satisfied;
    if (reference && values.policy && values.subject && !certificate.revoked && active) {
      if (values.version) {
        rule = await client.policyVersion(values.policy, values.version);
        if (rule) satisfied = await client.satisfiesVersion(values.policy, values.version, values.certificate, values.subject);
      } else {
        rule = await client.policy(values.policy);
        if (rule) satisfied = await client.satisfies(values.policy, values.certificate, values.subject);
      }
    }
    if (request !== verifyRequest) return;
    const verdict = policyVerdict({ reference, policyId: values.policy, expectedSubject: values.subject,
      revoked: certificate.revoked, profileActive: active, policyExists: Boolean(rule), satisfied });
    renderFacts("verify-facts", [
      ["Score", reference ? `${certificate.score} / 4` : certificate.score],
      ["Certificate subject", certificate.subject],
      ["Issued at ledger", certificate.issued_at.toLocaleString()],
      ["Certificate state", certificate.revoked ? "Revoked" : active ? "Profile active" : "Profile disabled"],
      ["Evidence commitment", certificate.evidence],
      ...(rule ? [["Policy evaluated", values.version ? `Version ${values.version}` : "Current policy"]] : []),
    ]);
    el("verify-profile").hidden = false;
    el("verify-profile").onclick = (event) => {
      event.preventDefault();
      openRecord(values.contract, "profile", certificate.profile);
    };
    if (reference && values.certificate === receipt.certificate) {
      el("verify-transaction").href = transactionURL(receipt.transactions.certify.hash);
      el("verify-transaction").hidden = false;
    }
    status("verify-status", `${verdict.label}. ${verdict.description}`, verdict.style);
  } catch (error) {
    if (request === verifyRequest) status("verify-status", displayError(error), "bad");
  }
}

verifyForm.addEventListener("submit", (event) => { event.preventDefault(); void checkCertificate(); });

function openRecord(contract, kind, id) {
  field(registryForm, "contract").value = contract;
  field(registryForm, "kind").value = kind;
  field(registryForm, "id").value = id;
  navigate("registry");
  void checkRecord();
}

function recordLink(contract, kind, id) {
  const link = document.createElement("a");
  link.href = "#registry";
  link.textContent = id;
  link.addEventListener("click", (event) => { event.preventDefault(); openRecord(contract, kind, id); });
  return link;
}

let recordRequest = 0;
async function checkRecord() {
  const request = ++recordRequest;
  clearFacts("registry-facts");
  status("registry-status", "Reading the registry on Stellar Testnet…");
  try {
    const contract = contractAddress(input(registryForm, "contract"));
    const id = identifier(input(registryForm, "id"), "record ID");
    const kind = recordType(input(registryForm, "kind"));
    const receipt = await getReceipt();
    const client = new ZyronixClient(contract, receipt.source);
    let facts;
    if (kind === "profile") {
      const profile = await client.profile(id);
      if (profile) facts = [
        ["Model", recordLink(contract, "model", profile.model)],
        ["Benchmark", recordLink(contract, "benchmark", profile.benchmark)],
        ["Circuit", profile.circuit],
        ["Profile state", await client.profileActive(id) ? "Active" : "Disabled"],
      ];
    } else if (kind === "policy") {
      const policy = await client.policy(id);
      if (policy) facts = [
        ["Profile", recordLink(contract, "profile", policy.profile)], ["Minimum score", policy.min_score],
        ["Maximum age", `${policy.max_age_ledgers} ledgers`], ["Status", policy.active ? "Active" : "Inactive"],
        ["Current version", (await client.policyHead(id)) ?? "Legacy policy"],
      ];
    } else {
      const artifact = await client.artifact(kind, id);
      if (artifact) facts = [["Owner", artifact.owner], ["Commitment", artifact.commitment]];
    }
    if (request !== recordRequest) return;
    if (!facts) throw new Error("The contract returned no record for this ID.");
    renderFacts("registry-facts", [["Record ID", id], ...facts]);
    status("registry-status", contract === receipt.contract
      ? "Record found on the reference Testnet deployment."
      : "Record found on a custom contract. Verify its provenance independently.");
  } catch (error) {
    if (request === recordRequest) status("registry-status", displayError(error), "bad");
  }
}

registryForm.addEventListener("submit", (event) => { event.preventDefault(); void checkRecord(); });
for (const button of document.querySelectorAll("[data-sample-record]")) {
  button.addEventListener("click", async () => {
    try {
      const receipt = await getReceipt();
      const kind = button.dataset.sampleRecord;
      openRecord(receipt.contract, kind, receipt[kind]);
    } catch (error) {
      status("registry-status", displayError(error), "bad");
    }
  });
}

const query = new URLSearchParams(location.search);
if (query.has("contract") && query.has("certificate") && (!location.hash || location.hash === "#verify")) {
  openCertificate(Object.fromEntries(query));
} else {
  show(currentView(), location.hash === "#challenge-title");
}
receiptLoad.then((receipt) => {
  if (!receipt) return;
  for (const form of [verifyForm, registryForm, generateForm]) {
    const contract = field(form, "contract");
    if (!contract.value) contract.value = receipt.contract;
  }
  if (!field(generateForm, "profile").value) field(generateForm, "profile").value = receipt.profile;
});


// Read-only dashboard: distinguish recorded receipt from a live RPC read.
receiptLoad.then(receipt => {
  if (receipt) renderFacts("dashboard-recorded", [["Network", receipt.network], ["Contract", receipt.contract],
    ["Recorded issuance ledger", receipt.stored.issued_at], ["Certificate ID", receipt.certificate], ["Scope", "Historical synthetic demonstration"]]);
});
el("dashboard-refresh").addEventListener("click", async () => {
  const button = el("dashboard-refresh");
  button.disabled = true;
  clearFacts("dashboard-live");
  status("dashboard-status", "Reading live Testnet state…");
  try {
    const receipt = await getReceipt();
    const client = new ZyronixClient(receipt.contract, receipt.source);
    await assertCompatibleVerifier(client, receipt.wasm_sha256);
    const certificate = await client.certificate(receipt.certificate);
    const active = certificate ? await client.profileActive(certificate.profile) : null;
    const current = dashboardSnapshot(await client.server.getLatestLedger(), certificate, active);
    renderFacts("dashboard-live", [["Latest ledger", current.ledger.toLocaleString()], ["Pinned reference WASM", "Matches"],
      ["Certificate", current.certificate], ["Issued at", current.issuedAt ?? "Unavailable"], ["Scope", "Live state only; no policy evaluated"]]);
    status("dashboard-status", "Reference contract read completed. Verify a specific policy separately.");
  } catch (error) { status("dashboard-status", displayError(error), "bad"); }
  finally { release(button); }
});

const artifactForm = el("artifact-form");
let artifactRequest = 0;
artifactForm.addEventListener("submit", async event => {
  event.preventDefault();
  const request = ++artifactRequest;
  clearFacts("artifact-facts");
  status("artifact-status", "Inspecting public files locally…");
  try {
    const relation = input(artifactForm, "relation");
    const key = await takeFile(artifactForm, "key", DOCUMENT_LIMIT);
    const evaluation = await takeFile(artifactForm, "evaluation", DOCUMENT_LIMIT);
    const result = inspectFiles(JSON.parse(await key.text()), JSON.parse(await evaluation.text()), relation);
    if (request !== artifactRequest) return;
    renderFacts("artifact-facts", [["Curve", result.curve], ["Relation", result.relation], ["Benchmark rows", result.benchmarkRows],
      ["Metric semantics", result.metric], ["Public input count", result.publicInputs.length], ["Scope", result.scope],
      ...result.publicInputs.map((value, i) => ["Public input " + (i + 1), value])]);
    status("artifact-status", "Encoding checks passed. Proof validity and authorization have NOT been established.");
  } catch (error) { if (request === artifactRequest) status("artifact-status", displayError(error), "bad"); }
});

let historyCursor = null;
async function loadHistory(next = false) {
  const refresh = el("history-refresh"), more = el("history-next");
  refresh.disabled = more.disabled = true;
  if (!next) historyCursor = null;
  clearFacts("history-facts");
  el("history-events").replaceChildren();
  status("history-status", "Reading local index…");
  try {
    const url = new URL("./v1/events", location.href);
    url.search = new URLSearchParams({ limit: "20", ...(historyCursor ? { after: historyCursor } : {}) });
    const response = await fetch(url, { cache: "no-store", credentials: "same-origin" });
    if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) throw new Error("Local history API unavailable. Start the workspace server with an initialized index.");
    const data = inspectHistory(await response.json());
    const s = data.status;
    historyCursor = data.next_cursor;
    renderFacts("history-facts", [["Contract", s.contract], ["Network", s.network], ["Indexed through", s.indexed_through ?? "Not indexed"],
      ["Event count", s.event_count], ["Coverage gap", s.gap ?? "None reported"], ["Scope", "Non-authoritative history"]]);
    for (const event of data.events) {
      const item = document.createElement("li");
      item.textContent = event.kind + " · " + event.certificate + " · " + event.id;
      el("history-events").append(item);
    }
    status("history-status", s.gap ? "Index has a coverage gap; history may be incomplete." : data.events.length ? "Indexed page loaded. Verify current state on Stellar." : "No events in this page.");
    more.disabled = !historyCursor;
  } catch (error) { historyCursor = null; status("history-status", displayError(error), "bad"); }
  finally { release(refresh); }
}
el("history-refresh").addEventListener("click", () => void loadHistory());
el("history-next").addEventListener("click", () => void loadHistory(true));

let accountRequest = 0;
function clearAccount() {
  accountRequest++;
  clearFacts("account-facts");
  status("account-status", "No local account selected. Wallet permissions are managed in Freighter.");
  el("account-connect").disabled = false;
}
el("account-connect").addEventListener("click", async () => {
  const request = ++accountRequest;
  el("account-connect").disabled = true;
  clearFacts("account-facts");
  status("account-status", "Requesting wallet access…");
  try {
    const address = subjectAddress(await wallet(), true);
    if (request !== accountRequest) return;
    renderFacts("account-facts", [["Selected address", address], ["Network", "Stellar Testnet"], ["Scope", "Local wallet access only"]]);
    status("account-status", "Account selected. No transaction signed.");
  } catch (error) { if (request === accountRequest) status("account-status", displayError(error), "bad"); }
  finally { if (request === accountRequest) release(el("account-connect")); }
});
el("account-clear").addEventListener("click", clearAccount);
el("privacy-clear").addEventListener("click", () => {
  if (studioBusy) { status("privacy-status", "A proof or wallet operation is in progress. Clear after it finishes.", "bad"); return; }
  clearProof();
  generateForm.reset();
  importForm.reset();
  clearFacts("proof-facts");
  clearFacts("transaction-facts");
  status("proof-status", "Local proof output cleared.");
  artifactRequest++;
  artifactForm.reset();
  clearFacts("artifact-facts");
  status("artifact-status", "Local artifact summary cleared.");
  clearAccount();
  status("privacy-status", "Local session controls cleared. Downloaded files and wallet permissions remain.");
});

/** Core V2 public historical evidence and unsigned live simulations. */
const BLS_EXPECTED="atlas16-bls12-381-threshold-v1";
const readPublic=async name=>{
  const response=await fetch(new URL(name,import.meta.url),{cache:"no-store"});
  if(!response.ok)throw new Error("Public Core V2 artifact unavailable");
  const text=await response.text();
  if(text.length>DOCUMENT_LIMIT)throw new Error("Public artifact too large");
  return JSON.parse(text);
};
const blsLoad=Promise.all([readPublic("./bls-testnet.json"),readPublic("./bls-vector.json")]).then(([receipt,vector])=>{
  const checked=inspectPublicProof(vector,BLS_EXPECTED);
  if(receipt.network!=="testnet"||receipt.relation!==BLS_EXPECTED||receipt.completed!==true||receipt.revoked_denied!==true||
     receipt.gate_revoked_denied!==true||receipt.stored.evidence!==vector.evaluation.evidence||receipt.stored.metric!==vector.evaluation.minimum_correct)
     throw new Error("Historical public artifacts do not match");
  contractAddress(receipt.contract);subjectAddress(receipt.source,true);
  for(const k of ["certificate","profile","policy","wasm_sha256"])identifier(receipt[k],k);
  return {receipt,vector,checked};
}).catch(()=>null);
async function blsData(){const data=await blsLoad;if(!data)throw new Error("Core V2 evidence unavailable");return data;}
function evidenceLink(label,hash){
  const a=document.createElement("a");a.textContent=label;a.href=transactionURL(hash);a.target="_blank";a.rel="noopener noreferrer";return a;
}
blsLoad.then(data=>{
  if(!data){status("bls-recorded-status","Historical evidence unavailable.","bad");return;}
  const {receipt:r}=data;
  renderFacts("bls-recorded",[
    ["Relation",r.relation],["Issuer",r.contract],["Recorded subject",r.stored.subject],["Certificate",r.certificate],
    ["Policy",r.policy],["Minimum",r.stored.metric+" / 16"],["Issuance",evidenceLink("Ledger "+r.transactions.certify.ledger,r.transactions.certify.hash)],
    ["Consumer action",evidenceLink("Ledger "+r.transactions.gate_submit.ledger,r.transactions.gate_submit.hash)],
    ["Revocation",evidenceLink("Ledger "+r.transactions.revoke.ledger,r.transactions.revoke.hash)],
    ["Scope","Historical development evidence; deliberately revoked"]
  ]);
  status("bls-recorded-status","Recorded public artifacts loaded. Live state not checked.");
});
let blsProofRequest=0;
async function checkBlsProof(live){
  const request=++blsProofRequest;
  clearFacts("bls-proof-facts");status("bls-proof-status",live?"Checking pinned Testnet verifier and simulating pairing verification…":"Inspecting public encoding locally…");
  try{
    const {receipt:r,vector,checked}=await blsData();
    const facts=[["Curve",checked.curve],["Relation",checked.relation],["Lower bound",vector.evaluation.minimum_correct+" / 16"],["Public inputs",checked.publicInputs.length]];
    if(live){
      const client=new BlsClient(r.contract,r.source);await client.assertIssuer(r.wasm_sha256);
      const valid=await client.verifyPublic(vector,BLS_EXPECTED);
      if(request!==blsProofRequest)return;
      renderFacts("bls-proof-facts",[...facts,["Pinned WASM","Matched"],["Mathematical validity",valid?"Accepted":"Rejected"],["Scope","Supplied key; not certificate authorization"]]);
      status("bls-proof-status",valid?"Native pairing simulation accepted. This does not authorize any action.":"Native pairing simulation rejected.",valid?"good":"bad");
    }else{
      if(request!==blsProofRequest)return;
      renderFacts("bls-proof-facts",[...facts,["Scope","encoding_only"]]);
      status("bls-proof-status","Encoding checks passed. Mathematical validity and authorization are not established.");
    }
  }catch(error){if(request===blsProofRequest)status("bls-proof-status",displayError(error),"bad");}
}
el("bls-inspect").addEventListener("click",()=>void checkBlsProof(false));
el("bls-verify").addEventListener("click",()=>void checkBlsProof(true));
const blsForm=el("bls-policy-form");let blsPolicyRequest=0;
blsForm.addEventListener("submit",async event=>{
  event.preventDefault();const request=++blsPolicyRequest;
  clearFacts("bls-policy-facts");status("bls-policy-status","Reading pinned live issuer and policy…");
  try{
    const subject=subjectAddress(input(blsForm,"subject"));
    const {receipt:r}=await blsData();const client=new BlsClient(r.contract,r.source);
    await client.assertIssuer(r.wasm_sha256);
    const cert=await client.blsCertificate(r.certificate);const policy=await client.blsPolicy(r.policy);
    if(!cert||!policy)throw new Error("Certificate or policy unavailable; no authorization established");
    const permitted=await client.blsSatisfies(r.policy,r.certificate,subject);
    if(request!==blsPolicyRequest)return;
    const accepted=permitted===true&&!cert.revoked&&cert.subject===subject&&cert.profile===policy.profile&&cert.metric>=policy.minimum;
    renderFacts("bls-policy-facts",[["Expected subject",subject],["Recorded certificate subject",cert.subject],["Relation",cert.relation],["Metric",cert.metric],["Revoked",cert.revoked?"Yes":"No"],["Policy minimum",policy.minimum],["Live policy simulation",accepted?"Satisfied":"Denied"]]);
    status("bls-policy-status",accepted?"Policy satisfied at simulation time only. Development issuer; not runtime inference.":"Policy denied. No authorization established.",accepted?"good":"bad");
  }catch(error){if(request===blsPolicyRequest)status("bls-policy-status",displayError(error),"bad");}
});
el("privacy-clear").addEventListener("click",()=>{blsProofRequest++;blsPolicyRequest++;blsForm.reset();clearFacts("bls-proof-facts");clearFacts("bls-policy-facts");status("bls-proof-status","Local summary cleared.");status("bls-policy-status","Local summary cleared.");});

readPublic("./bls-challenge-testnet.json").then(raw => {
  const data = inspectChallengeReceipt(raw);
  contractAddress(data.contract);
  subjectAddress(raw.source, true);
  renderFacts("challenge-evidence-facts", [
    ["Issuer", data.contract], ["Round", data.round], ["Certificate", data.certificate],
    ["Recorded minimum", data.minimum + " / 16"], ["Source revision", data.sourceCommit],
    ["Scope", "Historical receipt only; live authorization not checked"]
  ]);
  const list = el("challenge-timeline");
  list.replaceChildren(...data.timeline.map(step => {
    const item = document.createElement("li");
    const title = document.createElement("h3"); title.textContent = step.title;
    const description = document.createElement("p"); description.textContent = step.description;
    const ledger = "Ledger " + step.ledger.toLocaleString("en");
    const link = evidenceLink(ledger, step.hash);
    link.setAttribute("aria-label", `${ledger}: ${step.title} transaction (opens in a new tab)`);
    item.append(title, description, link);
    return item;
  }));
  list.hidden = false;
  status("challenge-evidence-status", "Recorded receipt loaded. Verify current state separately.");
}).catch(() => {
  clearFacts("challenge-evidence-facts");
  const list = el("challenge-timeline"); list.replaceChildren(); list.hidden = true;
  status("challenge-evidence-status", "Historical challenge evidence unavailable or inconsistent.", "bad");
});

mountDelegation({ wallet, renderFacts, clearFacts, status, transactionURL });
mountPassports({ wallet, renderFacts, clearFacts, status, transactionURL });

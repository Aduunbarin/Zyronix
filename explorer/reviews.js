const network = "Test SDF Network ; September 2015";
const byId = id => document.getElementById(id);
const form = byId("search");
const filter = byId("filter");
let report, pending, visible;
// Saved Testnet captures. Only the composite review has saved transaction results, so only it may
// report an acceptance, and only as history.
const examples = {
  signed: { file: "./review-example.json", status: "Historical delegation · No application execution" },
  inference: { file: "./inference-example.json", status: "Historical inference · No application execution" },
  composite: { file: "./composite-example.json", accepted: true,
    status: "Historical composite review · Accepted in past ledgers · Current authorization unknown" },
};

function node(tag, text, className) {
  const item = document.createElement(tag);
  item.textContent = text;
  if (className) item.className = className;
  return item;
}

async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    byId("notice").textContent = "Copied to clipboard.";
  } catch {
    byId("notice").textContent = "Select and copy manually — " + value;
  }
}

function card(row) {
  const item = document.createElement("li");
  const title = row.kind.replaceAll("_", " ");
  const heading = node("h3", title[0].toUpperCase() + title.slice(1));
  const details = document.createElement("details");
  const info = node("dl", "", "metadata");
  details.append(node("summary", "Identifiers and transaction"), info);
  const values = { Contract: row.contract, Reference: row.key, Transaction: row.tx_hash,
    Event: row.id, Subject: row.subject, "Call status": row.call_status,
    "Success reported by": row.success_source?.replace("_", " "), ...row.fields };
  for (const [name, value] of Object.entries(values)) {
    if (value == null) continue;
    const group = document.createElement("div");
    const label = node("dt", name);
    const button = node("button", "Copy", "text-button");
    button.setAttribute("aria-label", "Copy " + name);
    button.onclick = () => copy(String(value));
    label.append(button);
    group.append(label, node("dd", value));
    info.append(group);
  }
  const link = node("a", "View Testnet transaction ↗");
  link.href = "https://stellar.expert/explorer/testnet/tx/" + encodeURIComponent(row.tx_hash);
  link.rel = "noopener noreferrer";
  link.target = "_blank";
  details.append(link);
  item.append(heading, node("div", row.profile + " · Ledger " + row.ledger, "scope"), details);
  return item;
}

function render(reset) {
  const rows = report.events.filter(row => !filter.value || row.profile === filter.value);
  if (reset) {
    byId("events").replaceChildren();
    visible = 0;
  }
  const next = rows.slice(visible, visible + 4).map(card);
  byId("events").append(...next);
  visible += next.length;
  byId("more").hidden = visible >= rows.length;
  byId("count").textContent = visible + " of " + rows.length + " events";
  if (!reset) next[0]?.querySelector("summary").focus();
}

function reset() {
  pending?.abort();
  report = null;
  byId("share").disabled = byId("export").disabled = true;
  byId("coverage").hidden = byId("results").hidden = true;
  for (const id of ["issues", "sources", "events", "notice", "count"]) byId(id).replaceChildren();
  byId("status").textContent = "Submit the reference to update this timeline.";
}

async function search(example = false) {
  reset();
  const controller = pending = new AbortController();
  byId("status").textContent = "Loading history…";
  const contract = byId("contract").value;
  const kind = byId("kind").value;
  const ref = byId("ref").value.toLowerCase();
  const params = new URLSearchParams({ network, contract, [kind]: ref });
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(example ? examples[example].file : "/v1/trace?" + params,
      { signal: controller.signal, credentials: "omit", redirect: "error" });
    if (response.status === 400) throw new RangeError();
    if (!response.ok) throw new Error();
    const result = await response.json();
    if (controller.signal.aborted || pending !== controller) return;
    if (result.network !== network || result.authoritative !== false ||
        (!example && (contract !== result.contract || ref !== result[kind])) ||
        !Array.isArray(result.events) ||
        (example && result.application_action !== (examples[example].accepted ? result.key : null))) throw new Error();
    report = result;
    if (example) {
      byId("contract").value = result.contract;
      byId("kind").value = "key";
      byId("ref").value = result.key;
    }
    history.replaceState(null, "", example ? "?example=" + example : "?" + params);
    byId("status").textContent = example ? examples[example].status
      : report.application_action ? "Linked application acceptance · Indexed history"
      : report.issues.length ? "Incomplete evidence · Execution unconfirmed" : "Indexed history only";
    byId("issues").replaceChildren(...report.issues.map(issue => node("li", issue)));
    byId("sources").replaceChildren(...report.sources.map(source => node("p",
      source.events + " · " + source.contract + " · Ledgers " + (source.first_ledger ?? "?") +
      "–" + (source.indexed_through ?? "?") + (source.gap ? " · Gap recorded" : "") +
      (source.lag_ledgers == null ? " · Tip unknown" : " · Observed lag " + source.lag_ledgers))));
    byId("coverage").hidden = !report.sources.length;
    const roles = new Set(report.events.map(row => row.profile));
    filter.replaceChildren(new Option("All contract roles", ""), ...[...roles].map(r => new Option(r, r)));
    byId("results").hidden = !report.events.length;
    render(true);
    byId("share").disabled = byId("export").disabled = false;
  } catch (error) {
    if (pending !== controller) return;
    reset();
    byId("status").textContent = error instanceof RangeError ?
      "Check the contract allowlist, network and public reference." :
      "History unavailable. Open this page on the local index server or load the signed example.";
  } finally {
    clearTimeout(timer);
  }
}

form.oninput = () => { reset(); pending = undefined; };
form.onsubmit = event => {
  event.preventDefault();
  search();
};
filter.onchange = () => render(true);
byId("more").onclick = () => render(false);
byId("sample").onclick = () => search("signed");
byId("inference").onclick = () => search("inference");
byId("composite").onclick = () => search("composite");
byId("share").onclick = () => copy(location.href);
byId("export").onclick = () => {
  const link = document.createElement("a");
  link.download = "zyronix-review.json";
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};

const params = new URLSearchParams(location.search);
if (params.has("contract")) {
  byId("contract").value = params.get("contract");
  byId("kind").value = params.has("tx_hash") ? "tx_hash" : "key";
  byId("ref").value = params.get(byId("kind").value) ?? "";
  if (params.get("network") === network && params.has("tx_hash") !== params.has("key") && form.checkValidity()) {
    search();
  } else {
    reset();
    byId("status").textContent = "Invalid Testnet link. Check the public reference.";
  }
} else search(Object.hasOwn(examples, params.get("example")) ? params.get("example") : "signed");

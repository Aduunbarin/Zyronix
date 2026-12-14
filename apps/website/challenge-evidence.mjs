// Public historical receipt inspection, not proof verification or authorization.
const HEX = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}$/;
const ADDRESS = /^C[A-Z2-7]{55}$/;
const ACCOUNT = /^G[A-Z2-7]{55}$/;
const matches = (value, pattern) => typeof value === "string" && pattern.test(value);
const ledger = value => Number.isSafeInteger(value) && value > 0 && value <= 0xffffffff;
const steps = [
  ["challenge_create", "Challenge created", "Curator sealed the benchmark commitment."],
  ["challenge_commit", "Model committed", "Participant committed a model before the deadline."],
  ["challenge_reveal", "Benchmark revealed", "Curator opened the sealed commitment."],
  ["challenge_submit", "Proof certified", "Recorded submission issued a certificate."],
  ["challenge_finalize", "Round finalized", "The recorded challenge window closed."],
];
export function inspectChallengeReceipt(receipt) {
  const invalid = () => { throw new Error("Historical challenge receipt is inconsistent or unsupported."); };
  if (!receipt || receipt.network !== "testnet" || receipt.scope !== "synthetic_development_setup"
    || receipt.exercise !== "private_benchmark_challenge" || receipt.completed !== true
    || receipt.relation !== "atlas16-bls12-381-threshold-v1" || receipt.final_phase !== "Finalized"
    || !matches(receipt.source_commit, COMMIT) || !matches(receipt.contract, ADDRESS)
    || !matches(receipt.source, ACCOUNT) || !["round", "profile", "certificate", "nonce", "wasm_sha256"].every(k => matches(receipt[k], HEX))) invalid();
  const { windows: w, stored: c, transactions: tx } = receipt;
  if (!w || !c || !tx || ![w.commit_end, w.reveal_end, w.submit_end].every(ledger)
    || !(w.commit_end < w.reveal_end && w.reveal_end < w.submit_end)
    || c.profile !== receipt.profile || c.subject !== receipt.source || c.nonce !== receipt.nonce
    || c.relation !== "AtlasThreshold" || !Number.isInteger(c.metric) || c.metric < 1 || c.metric > 16
    || !matches(c.evidence, HEX) || !ledger(c.issued_at) || typeof c.revoked !== "boolean") invalid();
  const timeline = steps.map(([key, title, description]) => {
    const t = tx[key];
    if (!t || !matches(t.hash, HEX) || !ledger(t.ledger)) invalid();
    return { title, description, hash: t.hash, ledger: t.ledger };
  });
  if (new Set(timeline.map(t => t.hash)).size !== timeline.length
    || timeline.some((t, i) => i > 0 && t.ledger < timeline[i-1].ledger)) invalid();
  const [create, commit, reveal, submit, finish] = timeline.map(t => t.ledger);
  if (!(create <= commit && commit < w.commit_end && reveal >= w.commit_end
    && reveal < w.reveal_end && submit >= reveal && submit < w.submit_end
    && finish >= w.submit_end && c.issued_at === submit)) invalid();
  return { scope: "historical_receipt_only", sourceCommit: receipt.source_commit, contract: receipt.contract,
    round: receipt.round, certificate: receipt.certificate, minimum: c.metric, timeline };
}

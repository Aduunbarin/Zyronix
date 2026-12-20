import { execFileSync } from "node:child_process";
import { cp, mkdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { build } from "esbuild";

const target = resolve(process.argv[2] ?? "dist/site");
const cargoTarget = resolve(process.env.CARGO_TARGET_DIR ?? "target");
execFileSync("cargo", [
  "build", "--locked", "--release", "-p", "zyronix-studio",
  "--target", "wasm32-unknown-unknown", "--target-dir", cargoTarget,
], { stdio: "inherit" });

// Bundle public identifiers separately from operator-entered signing pins.
const evidence = await readFile("docs/deployments/delegation-testnet.json", "utf8")
  .then(JSON.parse).catch(error => { if (error.code !== "ENOENT") throw error; });
const example = evidence?.completed === true && evidence.network === "testnet" &&
  evidence.exercise === "review_delegation_v1" ? {
    ...evidence.delegation.trust, source: evidence.source, grant: evidence.delegation.grants.accepted.id,
    task: "inspect",
  } : null;

await mkdir(target, { recursive: true });
await Promise.all([
  ...["index.html", "styles.css", "proof-worker.js", "proof-wasm.js"].map(
    (name) => cp(new URL(name, import.meta.url), resolve(target, name)),
  ),
  ...["protocol", "solutions"].map(
    (page) => cp(new URL(`${page}/index.html`, import.meta.url), resolve(target, page, "index.html")),
  ),
  build({
    entryPoints: ["apps/website/site.js"], outfile: resolve(target, "site.js"),
    define: { "import.meta.env.REVIEW_EXAMPLE": JSON.stringify(example) },
    bundle: true, minify: true, platform: "browser", format: "esm", target: "es2022",
  }),
  cp(resolve(cargoTarget, "wasm32-unknown-unknown/release/zyronix_studio.wasm"), resolve(target, "prover.wasm")),
  cp("assets/brand/zyronix.webp", resolve(target, "zyronix.webp")),
  cp("docs/deployments/testnet.json", resolve(target, "testnet.json")),
  cp("docs/deployments/bls-testnet.json", resolve(target, "bls-testnet.json")),
  cp("docs/deployments/bls-challenge-testnet.json", resolve(target, "bls-challenge-testnet.json")),
  cp("tools/verify/fixtures/bls-atlas16/vector.json", resolve(target, "bls-vector.json")),
]);
console.log("Built Zyronix workspace:", target);

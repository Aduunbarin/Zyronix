import { cp, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { build } from "esbuild";

const target = resolve(process.argv[2] ?? "dist/explorer");
await mkdir(target, { recursive: true });
await Promise.all([
  cp("explorer/index.html", resolve(target, "index.html")),
  cp("explorer/style.css", resolve(target, "style.css")),
  ...["reviews.html", "reviews.css", "reviews.js", "review-example.json", "inference-example.json", "composite-example.json"].map(file => cp("explorer/" + file, resolve(target, file))),
  cp("assets/brand/zyronix.webp", resolve(target, "zyronix.webp")),
  cp("docs/deployments/testnet.json", resolve(target, "testnet.json")),
  build({
    entryPoints: ["explorer/app.ts"], bundle: true, minify: true, target: "es2022",
    format: "esm", platform: "browser", outfile: resolve(target, "app.js"),
  }),
]);

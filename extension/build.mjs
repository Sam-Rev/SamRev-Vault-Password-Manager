// Build the load-unpacked extension into dist/ with esbuild (no framework).
import { build } from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";

await rm("dist", { recursive: true, force: true });
await mkdir("dist/icons", { recursive: true });

await build({
  entryPoints: {
    background: "src/background.ts",
    content: "src/content.ts",
    popup: "src/popup.ts",
  },
  bundle: true,
  format: "iife",
  target: "chrome116",
  outdir: "dist",
  minify: false,
  sourcemap: false,
  logLevel: "info",
});

await cp("manifest.json", "dist/manifest.json");
await cp("src/popup.html", "dist/popup.html");
await cp("src/popup.css", "dist/popup.css");
for (const size of [16, 32, 48, 128]) {
  await cp(`icons/icon${size}.png`, `dist/icons/icon${size}.png`);
}
console.log("dist/ ready — load unpacked from this folder.");

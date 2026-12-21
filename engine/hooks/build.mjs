import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, "../src/main/resources/hooks");
fs.mkdirSync(outDir, { recursive: true });

await build({
  entryPoints: [path.join(__dirname, "src/profiles/basic.ts")],
  bundle: true,
  format: "iife",
  platform: "neutral",
  target: ["es2020"],
  minify: false,
  sourcemap: false,
  outfile: path.join(outDir, "basic.bundle.js"),
  mainFields: ["module", "main"],
  banner: {
    js: "// Auto-generated FridaScope Frida 17 self-contained bundle (includes frida-java-bridge).",
  },
});

const size = fs.statSync(path.join(outDir, "basic.bundle.js")).size;
console.log(`Built basic.bundle.js (${size} bytes)`);

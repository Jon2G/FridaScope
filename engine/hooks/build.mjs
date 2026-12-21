import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, "../src/main/resources/hooks");
fs.mkdirSync(outDir, { recursive: true });

// Remove legacy Phase 1 basic.bundle.js if present so only unified agent.bundle.js is packaged.
fs.rmSync(path.join(outDir, "basic.bundle.js"), { force: true });

const outfile = path.join(outDir, "agent.bundle.js");

await build({
  entryPoints: [path.join(__dirname, "src/index.ts")],
  bundle: true,
  format: "iife",
  platform: "neutral",
  target: ["es2020"],
  minify: false,
  sourcemap: false,
  outfile,
  mainFields: ["module", "main"],
  banner: {
    js: "// Auto-generated FridaScope Frida 17 self-contained bundle (includes frida-java-bridge).",
  },
});

const size = fs.statSync(outfile).size;
console.log(`Built agent.bundle.js (${size} bytes)`);

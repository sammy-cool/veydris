#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliEntry = path.resolve(__dirname, "../src/cli/index.ts");
const isWindows = process.platform === "win32";
const localTsx = path.resolve(
  __dirname,
  `../node_modules/.bin/${isWindows ? "tsx.cmd" : "tsx"}`
);

const runner = fs.existsSync(localTsx) ? localTsx : isWindows ? "tsx.cmd" : "tsx";

// Execute CLI directly via local tsx without runtime network downloads or shell injection
const child = spawn(runner, [cliEntry, ...process.argv.slice(2)], {
  stdio: "inherit",
  shell: false,
});

child.on("error", (err) => {
  console.error(`[Veydris CLI] Failed to launch runner '${runner}': ${err.message}`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.exit(1);
  }
  process.exit(code ?? 0);
});

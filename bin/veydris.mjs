#!/usr/bin/env node
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliEntry = path.resolve(__dirname, "../src/cli/index.ts");

const isWindows = process.platform === "win32";
const npxCmd = isWindows ? "npx.cmd" : "npx";

// Execute with tsx without shell injection hazard
const child = spawn(npxCmd, ["--yes", "tsx", cliEntry, ...process.argv.slice(2)], {
  stdio: "inherit",
  shell: false,
});

child.on("exit", (code) => {
  process.exit(code ?? 0);
});

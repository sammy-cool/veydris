#!/usr/bin/env node
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, "..");
const cliEntry = path.resolve(__dirname, "../src/cli/index.ts");
const require = createRequire(import.meta.url);

try {
  const envFile = path.join(projectRoot, ".env");
  if (existsSync(envFile)) process.loadEnvFile(envFile);
  // Node can load the installed TypeScript runner without a shell or .cmd shim.
  const loader = pathToFileURL(require.resolve("tsx")).href;
  const child = spawn(process.execPath, ["--import", loader, cliEntry, ...process.argv.slice(2)], {
    stdio: "inherit",
    shell: false,
    env: {
      ...process.env,
      VEYDRIS_PROJECT_ROOT: projectRoot,
      TSX_TSCONFIG_PATH: path.resolve(__dirname, "../tsconfig.json"),
    },
  });

  const forwardInterrupt = () => child.kill("SIGINT");
  const forwardTermination = () => child.kill("SIGTERM");
  process.once("SIGINT", forwardInterrupt);
  process.once("SIGTERM", forwardTermination);

  child.once("error", (error) => {
    console.error(`[Veydris CLI] Failed to start Node: ${error.message}`);
    process.exitCode = 1;
  });
  child.once("close", (code, signal) => {
    process.removeListener("SIGINT", forwardInterrupt);
    process.removeListener("SIGTERM", forwardTermination);
    process.exitCode = signal ? 1 : (code ?? 1);
  });
} catch (error) {
  console.error(`[Veydris CLI] Unable to load the installed runner. Run npm ci. ${error.message}`);
  process.exitCode = 1;
}

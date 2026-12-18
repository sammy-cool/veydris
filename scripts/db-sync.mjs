import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDatabaseConnection } from "../src/lib/db/connection.mjs";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const seedScript = path.join(projectRoot, "scripts/seed.mjs");
const envFile = path.join(projectRoot, ".env");
if (existsSync(envFile)) process.loadEnvFile(envFile);

const connection = getDatabaseConnection(process.env, projectRoot);
const remote = !connection.options;

function runStep(command, args) {
  const result = spawnSync(command, args, {
    cwd: projectRoot,
    stdio: "inherit",
    env: process.env,
    shell: false,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.signal) {
    process.exit(1);
  }
  if (typeof result.status === "number" && result.status !== 0) {
    process.exit(result.status);
  }
}

if (remote) {
  console.log(
    "[DB Sync] Turso libSQL detected — skipping local prisma/dev.db push and syncing idempotent schema directly to Turso Cloud."
  );
  runStep(process.execPath, [seedScript, "--bootstrap"]);
} else {
  console.log("[DB Sync] Local SQLite mode — synchronizing the configured database schema.");
  const prismaCli = createRequire(import.meta.url).resolve("prisma/build/index.js");
  runStep(process.execPath, [prismaCli, "db", "push"]);
  runStep(process.execPath, [seedScript, "--bootstrap"]);
}

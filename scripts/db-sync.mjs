import { spawnSync } from "node:child_process";

const tursoUrl =
  process.env.TURSO_DATABASE_URL ||
  (process.env.DATABASE_URL?.startsWith("libsql://") ||
  process.env.DATABASE_URL?.startsWith("https://")
    ? process.env.DATABASE_URL
    : undefined);

function runStep(command, args) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    env: process.env,
    shell: process.platform === "win32",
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

if (tursoUrl) {
  console.log(
    "[DB Sync] Turso libSQL detected — skipping local prisma/dev.db push and syncing idempotent schema directly to Turso Cloud."
  );
  runStep("node", ["scripts/seed.mjs", "--if-empty"]);
} else {
  console.log("[DB Sync] Local SQLite mode — synchronizing prisma/dev.db schema.");
  runStep("npx", ["prisma", "db", "push"]);
  runStep("node", ["scripts/seed.mjs", "--if-empty"]);
}

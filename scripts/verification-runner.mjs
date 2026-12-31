import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withVerificationDatabase } from "./verification-environment.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const [stage, ...args] = process.argv.slice(2);
const prisma = "node_modules/prisma/build/index.js";
const vitest = "node_modules/vitest/vitest.mjs";
const playwright = "node_modules/@playwright/test/cli.js";

function runNode(script, parameters, env) {
  const result = spawnSync(process.execPath, [path.resolve(root, script), ...parameters], {
    cwd: root, env, stdio: "inherit", shell: false,
  });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

function runStage(env) {
  // Every stage receives a new schema, never the application's configured DB.
  // Prisma 7 requires generation as a separate operation.
  const generated = runNode(prisma, ["generate"], env);
  if (generated !== 0) return generated;
  const schema = runNode(prisma, ["db", "push"], env);
  if (schema !== 0) return schema;
  if (stage === "build") {
    return runNode("node_modules/next/dist/bin/next", ["build", ...args], { ...env, NODE_ENV: "production" });
  }
  const seeded = runNode("scripts/seed.mjs", ["--if-empty"], env);
  if (seeded !== 0) return seeded;
  if (stage === "recovery") return runNode("scripts/recovery-check.mjs", [], env);
  if (stage === "e2e") return runNode(playwright, ["test", ...args], env);
  const coverageArgs = stage === "release" ? ["--coverage.enabled", "--coverage.thresholds.100"]
    : stage === "coverage" ? ["--coverage"] : [];
  return runNode(vitest, ["run", ...coverageArgs, ...args], env);
}

try {
  if (!["unit", "coverage", "release", "build", "recovery", "e2e"].includes(stage)) {
    throw new Error("Unknown verification stage. Use the npm scripts in package.json.");
  }
  process.exitCode = withVerificationDatabase(runStage);
} catch (error) {
  console.error(`[Verification] ${error.message}`);
  process.exitCode = 1;
}

import { randomBytes } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const prefix = "veydris-verify-";
const databaseUrl = (directory) => pathToFileURL(path.join(directory, "verification.db")).href;

// Use an explicit empty value, not deletion: Next can otherwise load a real
// deployment setting from .env files. Do not modify the caller's environment.
export function verificationEnvironment(directory, inherited = process.env) {
  return {
    ...inherited,
    VEYDRIS_VERIFICATION_DIR: directory,
    DATABASE_URL: databaseUrl(directory),
    TURSO_DATABASE_URL: "",
    TURSO_AUTH_TOKEN: "",
    TURSO_TOKEN: "",
    VEYDRIS_REQUIRE_REMOTE_DB: "false",
    VEYDRIS_OWNERSHIP_DNS_HOSTS: "",
    VEYDRIS_GITHUB_PR_SCOPES: "",
    VEYDRIS_GITHUB_EVIDENCE_SCOPES: "",
    NODE_ENV: "test",
    SESSION_SECRET: randomBytes(32).toString("hex"),
    ENCRYPTION_KEY: randomBytes(32).toString("hex"),
    WEBHOOK_SECRET: "",
    ALLOW_PUBLIC_REGISTRATION: "true",
    ALLOW_DB_RESEED: "false",
    STRICT_ENV_CHECK: "false",
    MAX_CONCURRENT_SCANS: "2",
    RENDER_EXTERNAL_URL: "",
    RENDER_APP_URL: "",
    APP_URL: "",
    NEXT_PUBLIC_APP_URL: "",
    NEXT_PUBLIC_SENTINEL_ENABLED: "false",
    NEXT_PUBLIC_SENTINEL_URL: "",
    NEXT_PUBLIC_SENTINEL_PROJECT_ID: "",
    NEXT_PUBLIC_SENTINEL_KEY: "",
    NEXT_PUBLIC_SENTINEL_SERVICE: "",
    GOOGLE_SITE_VERIFICATION: "",
    BING_SITE_VERIFICATION: "",
  };
}

// Fail closed on accidental direct Vitest/Playwright invocations. This is a
// guard against accidental database selection, not an OS sandbox.
export function assertVerificationEnvironment(env = process.env) {
  const directory = env.VEYDRIS_VERIFICATION_DIR;
  if (!directory || !path.isAbsolute(directory) || !path.basename(directory).startsWith(prefix) ||
      path.dirname(directory) !== realpathSync(os.tmpdir()) ||
      env.DATABASE_URL !== databaseUrl(directory) ||
      env.TURSO_DATABASE_URL || env.TURSO_AUTH_TOKEN || env.TURSO_TOKEN || env.VEYDRIS_REQUIRE_REMOTE_DB === "true") {
    throw new Error("Use npm test, npm run test:coverage or npm run test:e2e to provision an isolated verification database.");
  }
  if (realpathSync(directory) !== directory) {
    throw new Error("Verification database directory must not be a symbolic link.");
  }
}

export function withVerificationDatabase(run, inherited = process.env) {
  // Only this invocation's newly allocated directory is ever removed.
  const directory = mkdtempSync(path.join(realpathSync(os.tmpdir()), prefix));
  try {
    return run(verificationEnvironment(directory, inherited));
  } finally {
    // Native SQLite file handles may be released shortly after process exit.
    // Never silently ignore a failed cleanup.
    rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

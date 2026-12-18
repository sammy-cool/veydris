import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { assertVerificationEnvironment, withVerificationDatabase } from "./verification-environment.mjs";
import { getSqliteDatabaseUrl, getDatabaseConnection, toLibSqlFileUrl } from "../src/lib/db/connection.mjs";

const deployment = {
  VEYDRIS_REQUIRE_REMOTE_DB: "true",
  DATABASE_URL: "file:./dev.db", TURSO_DATABASE_URL: "libsql://database.example.test",
  TURSO_AUTH_TOKEN: "example-token", TURSO_TOKEN: "legacy-token", SESSION_SECRET: "example-session",
  ENCRYPTION_KEY: "example-encryption", NEXT_PUBLIC_SENTINEL_ENABLED: "true",
  RENDER_EXTERNAL_URL: "https://deployment.example.test", ALLOW_PUBLIC_REGISTRATION: "false",
};

test("verification replaces inherited database and application settings without mutating the parent", () => {
  const original = { ...deployment };
  withVerificationDatabase((env) => {
    assertVerificationEnvironment(env);
    assert.equal(env.TURSO_DATABASE_URL, "");
    assert.equal(env.VEYDRIS_REQUIRE_REMOTE_DB, "false");
    assert.equal(env.TURSO_AUTH_TOKEN, "");
    assert.equal(env.TURSO_TOKEN, "");
    assert.equal(env.NEXT_PUBLIC_SENTINEL_ENABLED, "false");
    assert.equal(env.RENDER_EXTERNAL_URL, "");
    assert.equal(env.ALLOW_PUBLIC_REGISTRATION, "true");
    assert.match(env.SESSION_SECRET, /^[a-f0-9]{64}$/);
    assert.notEqual(env.SESSION_SECRET, env.ENCRYPTION_KEY);
    assert.equal(getSqliteDatabaseUrl(env), `file:${fileURLToPath(env.DATABASE_URL)}`);
    assert.deepEqual(getDatabaseConnection(env), {
      config: { url: toLibSqlFileUrl(env.DATABASE_URL) },
      options: { timestampFormat: "unixepoch-ms" },
    });
  }, original);
  assert.deepEqual(original, deployment);
});

test("direct runner and mismatched or remote configuration are rejected", () => {
  assert.throws(() => assertVerificationEnvironment(deployment), /isolated verification database/);
  withVerificationDatabase((env) => {
    for (const invalid of [{ DATABASE_URL: "file:./dev.db" }, { TURSO_DATABASE_URL: deployment.TURSO_DATABASE_URL }, { TURSO_AUTH_TOKEN: "token" }, { VEYDRIS_REQUIRE_REMOTE_DB: "true" }, { VEYDRIS_VERIFICATION_DIR: process.cwd() }]) {
      assert.throws(() => assertVerificationEnvironment({ ...env, ...invalid }), /isolated verification database/);
    }
  });
});

test("real SQLite writes are isolated from an existing database and temporary paths are removed", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "veydris-existing-"));
  const originalPath = path.join(root, "development.db");
  try {
    const originalDb = new DatabaseSync(originalPath);
    originalDb.exec("CREATE TABLE evidence(value TEXT); INSERT INTO evidence VALUES ('preserve');");
    originalDb.close();
    const before = readFileSync(originalPath);
    let temporary;
    withVerificationDatabase((env) => {
      temporary = env.VEYDRIS_VERIFICATION_DIR;
      const db = new DatabaseSync(fileURLToPath(env.DATABASE_URL));
      db.exec("CREATE TABLE evidence(value TEXT); INSERT INTO evidence VALUES ('test');");
      db.close();
      assert.equal(existsSync(fileURLToPath(env.DATABASE_URL)), true);
    }, { DATABASE_URL: pathToFileURL(originalPath).href });
    assert.equal(existsSync(temporary), false);
    assert.deepEqual(readFileSync(originalPath), before);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("separate runs get unique databases and cleanup occurs after a thrown error", () => {
  let first;
  assert.throws(() => withVerificationDatabase((env) => {
    first = env.VEYDRIS_VERIFICATION_DIR;
    writeFileSync(fileURLToPath(env.DATABASE_URL), "fixture");
    throw new Error("test failure");
  }), /test failure/);
  assert.equal(existsSync(first), false);
  withVerificationDatabase((env) => assert.notEqual(env.VEYDRIS_VERIFICATION_DIR, first));
});

// Exercise the real wrapper in a subprocess with stand-in CLI entry points.
// This checks command ordering, environment and exit propagation, not Prisma or browser execution.
function runFixture(stage, failAt = "", args = []) {
  const root = mkdtempSync(path.join(os.tmpdir(), "veydris runner "));
  try {
    const log = path.join(root, "calls.jsonl");
    mkdirSync(path.join(root, "scripts"));
    for (const name of ["verification-runner.mjs", "verification-environment.mjs"]) {
      copyFileSync(new URL(name, import.meta.url), path.join(root, "scripts", name));
    }
    for (const file of ["node_modules/prisma/build/index.js", "node_modules/vitest/vitest.mjs", "node_modules/@playwright/test/cli.js", "node_modules/next/dist/bin/next", "scripts/seed.mjs"]) {
      const target = path.join(root, file);
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(target, `const fs = await import('node:fs');\nfs.appendFileSync(process.env.FIXTURE_LOG, JSON.stringify({file: ${JSON.stringify(file)}, args: process.argv.slice(2), dir: process.env.VEYDRIS_VERIFICATION_DIR, url: process.env.DATABASE_URL, remote: process.env.TURSO_DATABASE_URL, mode: process.env.NODE_ENV})+'\\n');\nif (process.env.FAIL_AT === process.argv[2]) process.exitCode = 7;\n`);
    }
    writeFileSync(path.join(root, "package.json"), '{"type":"module"}');
    const result = spawnSync(process.execPath, [path.join(root, "scripts/verification-runner.mjs"), stage, ...args], {
      env: { ...process.env, ...deployment, FIXTURE_LOG: log, FAIL_AT: failAt }, encoding: "utf8", timeout: 15000,
    });
    assert.ifError(result.error);
    const calls = readFileSync(log, "utf8").trim().split("\n").map(JSON.parse);
    for (const call of calls) {
      assert.equal(call.dir, calls[0].dir);
      assert.equal(call.url, calls[0].url);
      assert.equal(call.remote, "");
    }
    assert.equal(existsSync(calls[0].dir), false);
    return { result, calls };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("release wrapper preserves the strict 100 percent gate and test arguments", () => {
  const { result, calls } = runFixture("release", "", ["src/tests/example.test.ts"]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(calls.map((call) => call.args), [["generate"], ["db", "push"], ["--if-empty"], ["run", "--coverage.enabled", "--coverage.thresholds.100", "src/tests/example.test.ts"]]);
});

test("schema failure stops seeding and tests, preserving the child exit code", () => {
  const { result, calls } = runFixture("unit", "db");
  assert.equal(result.status, 7, result.stderr);
  assert.deepEqual(calls.map((call) => call.args), [["generate"], ["db", "push"]]);
});

test("browser stage uses seeded isolated data; verification build skips demo seeding", () => {
  const browser = runFixture("e2e");
  assert.equal(browser.result.status, 0, browser.result.stderr);
  assert.deepEqual(browser.calls.map((call) => call.args), [["generate"], ["db", "push"], ["--if-empty"], ["test"]]);
  const build = runFixture("build");
  assert.equal(build.result.status, 0, build.result.stderr);
  assert.deepEqual(build.calls.map((call) => call.args), [["generate"], ["db", "push"], ["build"]]);
  assert.equal(build.calls.at(-1).mode, "production");
});

test("failed application tests preserve their exit code and still clean the isolated directory", () => {
  const { result, calls } = runFixture("coverage", "run");
  assert.equal(result.status, 7, result.stderr);
  assert.deepEqual(calls.at(-1).args, ["run", "--coverage"]);
});

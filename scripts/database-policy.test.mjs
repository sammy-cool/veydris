import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { getDatabaseConnection, getPrismaCliDatabaseUrl, getSqliteDatabaseUrl, getTursoConfig } from "../src/lib/db/connection.mjs";

const production = { NODE_ENV: "production" };
const remote = { ...production, TURSO_DATABASE_URL: "libsql://database.example.test", TURSO_AUTH_TOKEN: "example-token", DATABASE_URL: "file:./dev.db" };

test("local development default and explicit production SQLite remain compatible", () => {
  const root = path.resolve(os.tmpdir(), "veydris database policy");
  const local = { ...production, DATABASE_URL: "file:./dev.db" };
  const expected = `file:${path.join(root, "prisma", "dev.db")}`;
  assert.equal(getSqliteDatabaseUrl({}, root), expected);
  assert.equal(getPrismaCliDatabaseUrl(local, root), expected);
  const explicit = pathToFileURL(path.join(root, "persistent.db")).href;
  assert.equal(getDatabaseConnection({ ...local, DATABASE_URL: explicit }, root).options.timestampFormat, "unixepoch-ms");
  assert.throws(() => getDatabaseConnection(production, root), /explicitly configured/);
  assert.equal(getPrismaCliDatabaseUrl(production, root), "");
});

test("remote URL and legacy aliases preserve remote mode without a local CLI datasource", () => {
  assert.deepEqual(getDatabaseConnection(remote), { config: { url: remote.TURSO_DATABASE_URL, authToken: remote.TURSO_AUTH_TOKEN } });
  assert.equal(getPrismaCliDatabaseUrl(remote), "");
  assert.throws(() => getSqliteDatabaseUrl(remote), /remote storage/);
  assert.deepEqual(getTursoConfig({ ...production, DATABASE_URL: "https://database.example.test", TURSO_AUTH_TOKEN: " ", TURSO_TOKEN: " alias " }), {
    url: "https://database.example.test", authToken: "alias",
  });
  assert.equal(getTursoConfig({ DATABASE_URL: "http://localhost:8080" }).url, "http://localhost:8080");
});

test("invalid remote URLs and unsupported DATABASE_URL values cannot fall back", () => {
  for (const url of ["not-a-url", "postgres://host/db", "https://[bad", "file:./other.db", "https:///host", "https://user:secret@host", "libsql://host?tls=0", "https://host#fragment", "https://host/a b"]) {
    const env = { ...remote, TURSO_DATABASE_URL: url };
    assert.throws(() => getDatabaseConnection(env), /Invalid remote database URL/);
    assert.throws(() => getPrismaCliDatabaseUrl(env), /Invalid remote database URL/);
  }
  assert.throws(() => getDatabaseConnection({ DATABASE_URL: "postgres://host/db" }), /Invalid remote database URL/);
  for (const url of ["file:", "file::memory:", "file:./db?mode=memory"]) {
    assert.throws(() => getDatabaseConnection({ DATABASE_URL: url }), /Invalid SQLite database URL/);
  }
});

test("production remote storage requires a token and TLS and remote-only rejects local fallback", () => {
  assert.throws(() => getDatabaseConnection({ ...remote, TURSO_AUTH_TOKEN: " " }), /requires TURSO_AUTH_TOKEN/);
  for (const url of ["http://host", "ws://host"]) {
    assert.throws(() => getDatabaseConnection({ ...remote, TURSO_DATABASE_URL: url }), /require TLS/);
  }
  const local = { ...production, VEYDRIS_REQUIRE_REMOTE_DB: "true", DATABASE_URL: "file:./dev.db" };
  assert.throws(() => getDatabaseConnection(local), /requires a remote database/);
  assert.equal(getPrismaCliDatabaseUrl(local), "");
  assert.throws(() => getDatabaseConnection({ ...production, DATABASE_URL: "file:./dev.db", TURSO_AUTH_TOKEN: "secret-marker" }), (error) => {
    assert.match(error.message, /without a remote database URL/);
    assert.doesNotMatch(error.message, /secret-marker/);
    return true;
  });
});

// Run the actual db:sync orchestration with stand-in Prisma and seed entry points.
// This exercises mode selection and exit propagation without a remote database.
function syncFixture(overrides, failAt = "") {
  const root = mkdtempSync(path.join(os.tmpdir(), "veydris database sync "));
  try {
    const log = path.join(root, "calls.jsonl");
    mkdirSync(path.join(root, "scripts"));
    mkdirSync(path.join(root, "src/lib/db"), { recursive: true });
    copyFileSync(new URL("db-sync.mjs", import.meta.url), path.join(root, "scripts/db-sync.mjs"));
    copyFileSync(new URL("../src/lib/db/connection.mjs", import.meta.url), path.join(root, "src/lib/db/connection.mjs"));
    for (const file of ["node_modules/prisma/build/index.js", "scripts/seed.mjs"]) {
      const target = path.join(root, file);
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(target, `import('node:fs').then(fs => { fs.appendFileSync(process.env.FIXTURE_LOG, JSON.stringify(process.argv.slice(2))+'\\n'); if (process.env.FAIL_AT === process.argv[2]) process.exitCode = 7; });`);
    }
    const result = spawnSync(process.execPath, [path.join(root, "scripts/db-sync.mjs")], {
      env: { ...process.env, ...production, DATABASE_URL: "", TURSO_DATABASE_URL: "", TURSO_AUTH_TOKEN: "", TURSO_TOKEN: "", VEYDRIS_REQUIRE_REMOTE_DB: "false", ...overrides, FIXTURE_LOG: log, FAIL_AT: failAt },
      encoding: "utf8", timeout: 15000,
    });
    assert.ifError(result.error);
    const calls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map(JSON.parse) : [];
    return { result, calls };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("db sync selects only the configured storage path and propagates schema failures", () => {
  const cloud = syncFixture(remote);
  assert.equal(cloud.result.status, 0, cloud.result.stderr);
  assert.deepEqual(cloud.calls, [["--bootstrap"]]);
  const local = syncFixture({ DATABASE_URL: "file:./dev.db" });
  assert.equal(local.result.status, 0, local.result.stderr);
  assert.deepEqual(local.calls, [["db", "push"], ["--bootstrap"]]);
  const failed = syncFixture({ DATABASE_URL: "file:./dev.db" }, "db");
  assert.equal(failed.result.status, 7, failed.result.stderr);
  assert.deepEqual(failed.calls, [["db", "push"]]);
  const failedCloud = syncFixture(remote, "--bootstrap");
  assert.equal(failedCloud.result.status, 7, failedCloud.result.stderr);
  assert.deepEqual(failedCloud.calls, [["--bootstrap"]]);
});

test("db sync invalid configuration exits before any database command", () => {
  for (const env of [{}, { ...remote, TURSO_DATABASE_URL: "https://user:secret-marker@host" }, { ...remote, TURSO_AUTH_TOKEN: "" }, { VEYDRIS_REQUIRE_REMOTE_DB: "true", DATABASE_URL: "file:./dev.db" }]) {
    const { result, calls } = syncFixture(env);
    assert.equal(result.status, 1);
    assert.deepEqual(calls, []);
    assert.doesNotMatch(result.stderr, /secret-marker/);
  }
});

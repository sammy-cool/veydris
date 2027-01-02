import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const launcher = fileURLToPath(new URL("../bin/veydris.mjs", import.meta.url));
const { version: appVersion } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

function runCli(cwd, args) {
  const result = spawnSync(process.execPath, [launcher, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 30_000,
    env: {
      ...process.env,
      NODE_ENV: "test",
      TURSO_DATABASE_URL: "",
      TURSO_AUTH_TOKEN: "",
      TURSO_TOKEN: "",
      DATABASE_URL: pathToFileURL(path.join(cwd, "cli-test.db")).href,
    },
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

test("CLI runs outside the checkout and preserves unsuccessful exit codes", () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "veydris cli "));
  try {
    const version = runCli(directory, ["--version"]);
    assert.equal(version.status, 0, version.stderr);
    assert.equal(version.stdout.trim(), `Veydris CLI v${appVersion}`);

    const unknown = runCli(directory, ["unsupported-command"]);
    assert.equal(unknown.status, 1, unknown.stderr);
    assert.match(unknown.stdout, /Unknown command/);
    assert.equal(existsSync(path.join(directory, "cli-test.db")), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI preserves paths with spaces and the SAST failure threshold", () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "veydris scan "));
  const outputPath = path.join(directory, "scan report.json");
  try {
    writeFileSync(path.join(directory, "fixture.ts"), "export function run(value: string) { return eval(value); }\n");
    const result = runCli(directory, [
      "sast", "--dir", directory, "--format", "sarif", "--output", outputPath, "--fail-on", "INFO",
    ]);
    assert.equal(result.status, 1, result.stderr);
    const report = JSON.parse(readFileSync(outputPath, "utf8"));
    assert.equal(report.version, "2.1.0");
    assert.equal(report.runs[0].tool.driver.version, appVersion);
    assert.ok(report.runs[0].results.length > 0);
    assert.equal(existsSync(path.join(directory, "cli-test.db")), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

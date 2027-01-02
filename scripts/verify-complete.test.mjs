import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { withVerificationDatabase } from "./verification-environment.mjs";
import { rankCoverage, verify } from "./verify-complete.mjs";

function row(lines, branches = 0) {
  return Object.fromEntries(Object.entries({ lines, branches, statements: lines, functions: 0 })
    .map(([key, count]) => [key, { total: count + 1, covered: 1 }]));
}
function check(failures = [], summary = { total: row(0), "src/example.ts": row(0) }, live = false) {
  return verify({ live, run: stage => ({ status: failures.includes(stage) ? 1 : 0 }),
    readSummary: () => summary, save: () => {} });
}
test("ranks remaining files by uncovered lines then branches and retains branch-only gaps", () => {
  const total = row(4, 5);
  for (const metric of Object.values(total)) {
    metric.total += 2;
    metric.covered += 2;
  }
  const report = rankCoverage({ total, "b.ts": row(2), "a.ts": row(2, 1), "c.ts": row(0, 4) });
  assert.deepEqual(report.gaps.map(gap => gap.file.split("/").at(-1)), ["a.ts", "b.ts", "c.ts"]);
});
test("a coverage failure cannot mask browser, container or optional public results", () => {
  const result = check(["test:coverage:release", "regression:container"], undefined, true);
  assert.equal(result.passed, false);
  assert.equal(result.checks.find(item => item.stage === "test:e2e").status, "passed");
  assert.equal(result.checks.at(-1).stage, "smoke:live");
});
test("an old browser build cannot count when this build failed", () => {
  const result = check(["build:verification"]);
  assert.equal(result.checks.find(item => item.stage === "test:e2e").status, "blocked");
  assert.equal(result.checks.at(-1).stage, "regression:container");
  assert.equal(result.passed, false);
});
test("missing, inconsistent, malformed and nonzero coverage gaps block a false green", () => {
  for (const data of [null, { total: row(0) }, { total: row(1), x: row(0) },
    { total: row(-1), x: row(-1) }, { total: row(0, 1), x: row(0, 1) }]) {
    assert.equal(check([], data).passed, false);
  }
  assert.equal(check().passed, true);
  assert.equal(check().checks.some(item => item.stage === "smoke:live"), false);
});

test("formatting failures fail the complete report", () => {
  const result = check(["format:check"]);
  assert.equal(result.checks.find(item => item.stage === "format:check").status, "failed");
  assert.equal(result.passed, false);
});

test("matching gaps cannot hide incorrect denominators, empty measurements or conflicting percentages", () => {
  const inflated = row(0);
  inflated.lines = { total: 5, covered: 5 };
  const empty = Object.fromEntries(Object.keys(inflated).map(key => [key, { total: 0, covered: 0 }]));
  const incorrectPercentage = row(0);
  incorrectPercentage.lines.pct = 50;
  for (const summary of [
    { total: inflated, x: row(0) },
    { total: empty, x: empty },
    { total: incorrectPercentage, x: row(0) },
  ]) {
    const report = check([], summary);
    assert.equal(report.passed, false);
    assert.equal(report.coverage, undefined);
    assert.match(report.checks.find(item => item.stage === "test:coverage:release").reason, /Cannot verify/);
  }
});

test("failed command preserves valid zero-gap evidence and its own exit code", () => {
  const report = check(["test:coverage:release"]);
  assert.equal(report.passed, false);
  assert.deepEqual(report.coverage.gaps, []);
  const strict = report.checks.find(item => item.stage === "test:coverage:release");
  assert.equal(strict.exitCode, 1);
  assert.match(strict.reason, /exited with code 1/);
});

test("a child interruption accounts for every requested stage and checkpoints the running stage", () => {
  const snapshots = [];
  const report = verify({
    live: true,
    run(stage) {
      assert.equal(stage, "doctor");
      return { status: null, signal: "SIGTERM" };
    },
    save: data => snapshots.push(structuredClone(data)),
  });
  assert.equal(report.passed, false);
  const [first, ...rest] = report.checks;
  assert.equal(first.status, "failed");
  assert.equal(first.signal, "SIGTERM");
  assert.equal(rest.at(-1).stage, "smoke:live");
  assert.ok(rest.every(item => item.status === "blocked" && item.reason.includes("doctor")));
  assert.equal(snapshots[0].checks[0].status, "running");
  assert.ok(snapshots[0].checks.slice(1).every(item => item.status === "pending"));
  assert.deepEqual(snapshots.at(-1), report);
});

test("spawn errors and invalid JSON have distinct diagnostics", () => {
  const report = verify({
    run: stage => stage === "doctor" ? { status: null, error: new Error("fixture spawn failure") } : { status: 0 },
    readSummary: () => JSON.parse("{"),
    save() {},
  });
  assert.match(report.checks[0].reason, /fixture spawn failure/);
  assert.match(report.checks.find(item => item.stage === "test:coverage:release").reason, /Invalid JSON/);
  assert.equal(report.passed, false);
});

test("CLI records actual Vitest evidence on assertion failure and never reuses it on a later run", () => {
  withVerificationDatabase(env => {
    const fixture = env.VEYDRIS_VERIFICATION_DIR;
    const repo = fileURLToPath(new URL("../", import.meta.url));
    for (const dir of ["scripts", "src", "node_modules/@vitest"]) {
      mkdirSync(path.join(fixture, dir), { recursive: true });
    }
    for (const file of ["vitest.config.mts", "scripts/verification-environment.mjs", "scripts/verify-complete.mjs"]) {
      copyFileSync(path.join(repo, file), path.join(fixture, file));
    }
    for (const pkg of ["vitest", "@vitest/coverage-v8"]) {
      symlinkSync(path.join(repo, "node_modules", pkg), path.join(fixture, "node_modules", pkg), "junction");
    }
    writeFileSync(path.join(fixture, "src/double.ts"), "export const double = (n: number) => n * 2;\n");
    writeFileSync(path.join(fixture, "src/double.test.ts"), [
      'import { expect, test } from "vitest";',
      'import { double } from "./double";',
      'test("deliberate fixture failure", () => expect(double(2)).toBe(5));',
    ].join("\n"));
    const npmFixture = path.join(fixture, "fixture-npm.mjs");
    writeFileSync(npmFixture, `
      import { spawnSync } from "node:child_process";
      import { rmSync } from "node:fs";
      if (process.argv[3] === "test:smoke") rmSync("coverage", { recursive: true, force: true });
      if (process.argv[3] === "test:coverage:release") {
        if (process.env.NO_SUMMARY === "1") process.exit(0);
        const result = spawnSync(process.execPath, [
          "node_modules/vitest/vitest.mjs", "run", "--coverage.enabled", "--coverage.thresholds.100",
          ...process.argv.slice(5),
        ], { stdio: "inherit" });
        process.exitCode = result.status ?? 1;
      }
    `);
    function runFixture(noSummary) {
      const result = spawnSync(process.execPath, ["scripts/verify-complete.mjs"], {
        cwd: fixture, encoding: "utf8", timeout: 120_000,
        env: { ...env, npm_execpath: npmFixture, NO_SUMMARY: noSummary ? "1" : "0" },
      });
      assert.ifError(result.error);
      assert.equal(result.status, 1, result.stdout + result.stderr);
      const output = result.stdout.match(/^Verification report (.+)$/m)?.[1];
      const report = JSON.parse(readFileSync(output, "utf8"));
      assert.equal(report.passed, false);
      assert.equal(report.checks.at(-1).status, "passed");
      return { report, output, result };
    }
    const first = runFixture(false);
    assert.match(first.result.stdout + first.result.stderr, /expected 4 to be 5/);
    assert.equal(first.report.coverage?.files, 1, first.result.stdout + first.result.stderr);
    assert.deepEqual(first.report.coverage.gaps, []);
    assert.equal(first.report.checks.find(item => item.stage === "test:coverage:release").exitCode, 1);
    const second = runFixture(true);
    assert.notEqual(first.output, second.output);
    assert.equal(second.report.coverage, undefined);
    const stage = second.report.checks.find(item => item.stage === "test:coverage:release");
    assert.equal(stage.exitCode, 0);
    assert.match(stage.reason, /Missing strict\/coverage-summary.json/);
    assert.equal(readdirSync(path.join(fixture, ".verification")).length, 2);
  });
});

test("accepts V8 zero-percent placeholders for modules without executable code", () => {
  const empty = Object.fromEntries(Object.keys(row(0)).map(key => [key, { covered: 0, total: 0, pct: 0 }]));
  assert.deepEqual(rankCoverage({ total: row(0), implementation: row(0), barrel: empty }).gaps, []);
});

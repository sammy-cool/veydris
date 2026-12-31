import assert from "node:assert/strict";
import test from "node:test";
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
  const report = rankCoverage({ total: row(4, 5), "b.ts": row(2), "a.ts": row(2, 1), "c.ts": row(0, 4) });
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

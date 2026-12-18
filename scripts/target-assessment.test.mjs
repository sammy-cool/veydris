import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import { hasRecordedPosture, summarizeRecordedPosture, UNASSESSED_TARGET, TARGET_HEALTH_PAUSED } from "../src/lib/domain/targetAssessment.ts";

const source = (name) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

test("inventory validation needs no DNS lookup, including for unresolved names", async (t) => {
  const lookup = t.mock.method(dns, "lookup", () => { throw new Error("Unexpected lookup"); });
  syncBuiltinESMExports();
  try {
    const { validateTargetRegistration } = await import("../src/lib/security/ssrfValidator.ts");
    assert.deepEqual(validateTargetRegistration(" example.test/path "), {
      valid: true, url: "https://example.test/path", hostname: "example.test",
    });
    assert.equal(validateTargetRegistration("https://nonexistent.example.test").valid, true);
    assert.equal(lookup.mock.callCount(), 0);
  } finally {
    lookup.mock.restore();
    syncBuiltinESMExports();
  }
});

test("inventory rejects invalid schemes, credentials and reserved literal or local hostnames", async () => {
  const { validateTargetRegistration } = await import("../src/lib/security/ssrfValidator.ts");
  for (const value of ["ftp://example.test", "https://user:pass@example.test", "http://localhost", "http://127.0.0.1", "http://[::1]", "https://host.internal", "https://example.test/a b", "https://example.test\\bad", ""]) {
    assert.equal(validateTargetRegistration(value).valid, false, value);
  }
});

test("new records are explicitly unassessed and their stored integer is not a recorded score", () => {
  assert.deepEqual(UNASSESSED_TARGET, { securityScore: 0, sslStatus: "Unassessed" });
  assert.equal(hasRecordedPosture(UNASSESSED_TARGET), false);
  assert.deepEqual(summarizeRecordedPosture([UNASSESSED_TARGET]), {
    count: 0, unassessed: 1, average: null, validTls: 0, validTlsPercent: null,
  });
  assert.equal(summarizeRecordedPosture([]).average, null);
});

test("mixed inventory excludes placeholders but retains a legitimate recorded zero", () => {
  const summary = summarizeRecordedPosture([UNASSESSED_TARGET, { sslStatus: "Valid", securityScore: 80 }, { sslStatus: "Invalid", securityScore: 0 }]);
  assert.deepEqual(summary, { count: 2, unassessed: 1, average: 40, validTls: 1, validTlsPercent: 50 });
});

test("registration and auto-registration source use local validation and no TLS probe", () => {
  for (const path of ["src/app/api/targets/route.ts", "src/lib/repositories/scanRepository.ts"]) {
    const text = source(path);
    assert.match(text, /validateTargetRegistration\(/);
    assert.match(text, /\.\.\.UNASSESSED_TARGET/);
    assert.doesNotMatch(text, /inspectTargetTlsAndHealth|validateSsrfTarget\(/);
  }
});

test("paused direct health refresh and incomplete dashboard/badge are wired", () => {
  assert.match(TARGET_HEALTH_PAUSED, /paused/);
  assert.match(source("src/app/api/targets/route.ts"), /TARGET_HEALTH_PAUSED, status: "PAUSED".*status: 409/);
  assert.match(source("src/app/api/badge/route.ts"), /Assessment Incomplete/);
  assert.match(source("src/app/api/stats/route.ts"), /securityPostureScore: postureComplete \? postureScore : null/);
  assert.doesNotMatch(source("src/app/dashboard/targets/page.tsx"), /handleRecheckHealth/);
});

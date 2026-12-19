import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isFindingStatus, dispositionChange, pausedVerification, FindingDispositionConflict } from "../src/lib/remediation/findingDisposition.ts";

const now = new Date("2026-01-01T12:00:00Z");

test("only explicit triage statuses are accepted", () => {
  for (const status of ["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"]) assert.equal(isFindingStatus(status), true);
  for (const status of [undefined, null, [], {}, "VERIFIED", "resolved", " RESOLVED "]) assert.equal(isFindingStatus(status), false);
});

test("recorded resolution timestamps only actual transitions", () => {
  assert.deepEqual(dispositionChange("OPEN", "RESOLVED", now), { status: "RESOLVED", resolvedAt: now });
  assert.equal(dispositionChange("RESOLVED", "RESOLVED", now), null);
  assert.equal(dispositionChange("OPEN", "OPEN", now), null);
});

test("reopening and other dispositions clear recorded resolution time", () => {
  for (const status of ["OPEN", "IN_REVIEW", "FALSE_POSITIVE"]) {
    assert.deepEqual(dispositionChange("RESOLVED", status, now), { status, resolvedAt: null });
  }
});

test("paused verification never represents an existing disposition as verified", () => {
  for (const status of ["OPEN", "RESOLVED", "FALSE_POSITIVE", "IN_REVIEW"]) {
    const result = pausedVerification({ id: "finding", status });
    assert.equal(result.resolved, false);
    assert.equal(result.verificationStatus, "NOT_VERIFIED");
    assert.equal(result.newStatus, status);
    assert.equal(result.code, "REMEDIATION_VERIFICATION_PAUSED");
    assert.equal("newSecurityScore" in result, false);
    assert.match(result.message, /No verification was performed/);
  }
});

test("compatibility endpoint is scoped and has no probe or resolution call", () => {
  const route = readFileSync(new URL("../src/app/api/vulnerabilities/verify/route.ts", import.meta.url), "utf8");
  assert.match(route, /findVulnerabilityById\(id, rbac.auth.workspaceId\)/);
  assert.match(route, /pausedVerification\(finding\).*status: 409/);
  assert.doesNotMatch(route, /\b(fetch|resolveTxt|resolveVulnerabilityAndRescore|findLatestCodeAnalysisByTarget)\b/);
});

test("manual triage wiring contains scoped conditional mutation and in-transaction audit", () => {
  const repo = readFileSync(new URL("../src/lib/repositories/vulnerabilityRepository.ts", import.meta.url), "utf8");
  const method = repo.slice(repo.indexOf("export async function updateVulnerabilityStatusAndRescore"), repo.indexOf("export async function createVulnerabilityAndRescore"));
  assert.match(method, /prisma\.\$transaction/);
  assert.match(method, /target: \{ workspaceId \}/);
  assert.match(method, /updateMany\([\s\S]*status: owned.status, resolvedAt: owned.resolvedAt/);
  assert.match(method, /if \(claim.count !== 1\) throw new FindingDispositionConflict/);
  assert.match(method, /await tx.auditLog.create/);
  assert.match(method, /previousStatus: owned.status/);
  assert.match(method, /basis: "MANUAL_TRIAGE"/);
  assert.equal(new FindingDispositionConflict().name, "FindingDispositionConflict");
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { registerHooks } from "node:module";
import { readFileSync } from "node:fs";
import { evaluateCompliance } from "../src/lib/compliance/complianceEngine.ts";
import { buildOwaspFramework, toReportFramework } from "../src/lib/compliance/reportReview.ts";

const finding = (status, id) => ({
  id, title: "SQL injection", status, severity: "HIGH", cvssScore: 8,
  cweId: "CWE-89", cveId: "CVE-2024-1234", affectedUrl: "https://example.test/",
});
const signals = { exposure: false, cryptoFailure: false, injection: false, misconfig: false, authFailure: false, supplyChainRisk: false };
const source = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

function assertUnverified(framework) {
  assert.equal(framework.readinessPercentage, null);
  assert.equal(framework.compliantCount, 0);
  assert.equal(framework.nonCompliantCount, 0);
  assert.equal(framework.reviewRequiredCount + framework.notAssessedCount, framework.totalControls);
}

test("empty evidence yields no passing or failing controls in any framework", () => {
  const frameworks = Object.values(evaluateCompliance([]));
  assert.deepEqual(frameworks.map((f) => f.totalControls), [5, 4, 4, 4]);
  for (const framework of frameworks) {
    assertUnverified(framework);
    assert.equal(framework.reviewRequiredCount, 0);
    assert.ok(framework.controls.every((c) => c.status === "NOT_ASSESSED" && c.linkedVulnerabilities.length === 0));
  }
});

test("OPEN and IN_REVIEW records trigger review rather than compliance verdicts", () => {
  for (const status of ["OPEN", "IN_REVIEW"]) {
    const results = evaluateCompliance([finding(status, status)]);
    for (const framework of Object.values(results)) assertUnverified(framework);
    for (const [framework, code] of [[results.SOC2, "CC7.1"], [results.ISO27001, "A.8.8"], [results.PCIDSS, "Req 6.3"], [results.HIPAA, "164.308(a)(1)"]]) {
      const control = framework.controls.find((c) => c.code === code);
      assert.equal(control.status, "REVIEW_REQUIRED", `${status} ${code}`);
      assert.equal(control.linkedVulnerabilities[0].id, status);
    }
  }
});

test("resolved and false-positive records do not prove passing controls or appear as active links", () => {
  const results = evaluateCompliance([finding("RESOLVED", "closed"), finding("FALSE_POSITIVE", "fp")]);
  for (const framework of Object.values(results)) {
    assertUnverified(framework);
    assert.equal(framework.reviewRequiredCount, 0);
    assert.ok(framework.controls.every((c) => c.linkedVulnerabilities.length === 0));
  }
});

test("mixed evidence links only matching active records and preserves unassessed topics", () => {
  const results = evaluateCompliance([finding("OPEN", "open"), finding("IN_REVIEW", "review"), finding("RESOLVED", "closed"), finding("FALSE_POSITIVE", "fp")]);
  const control = results.SOC2.controls.find((c) => c.code === "CC6.6");
  assert.deepEqual(control.linkedVulnerabilities.map((v) => v.id), ["open", "review"]);
  assert.ok(results.SOC2.notAssessedCount > 0);
  const report = toReportFramework("soc2", "selected", results.SOC2);
  assert.equal(report.complianceScore, null);
  assert.equal(report.passingControls, 0);
  assert.equal(report.reviewRequiredCount, results.SOC2.reviewRequiredCount);
  assert.match(report.controls.find((c) => c.id === "CC6.6").note, /2 matching active record/);
});

test("legacy OWASP mapping never generates PASS or FAIL, even for an empty or fully flagged input", () => {
  const empty = buildOwaspFramework(signals);
  assert.match(empty.name, /2021 legacy/);
  assert.equal(empty.complianceScore, null);
  assert.equal(empty.notAssessedCount, 10);
  const flagged = buildOwaspFramework(Object.fromEntries(Object.keys(signals).map((key) => [key, true])));
  assert.equal(flagged.reviewRequiredCount, 6);
  assert.equal(flagged.notAssessedCount, 4);
  assert.equal(flagged.passingControls, 0);
  assert.equal(flagged.controls.find((c) => c.id === "A10").status, "NOT_ASSESSED");
});

test("actual HTML export renders unknown readiness, unverified provenance and no fabricated hash", async () => {
  const hooks = registerHooks({ resolve(specifier, context, nextResolve) {
    if (specifier === "@/lib/domain/targetAssessment") return nextResolve(new URL("../src/lib/domain/targetAssessment.ts", import.meta.url).href, context);
    if (specifier === "./reportScope") return nextResolve(new URL("../src/lib/reports/reportScope.ts", import.meta.url).href, context);
    return nextResolve(specifier, context);
  } });
  try {
    const { generateHtmlComplianceDossier } = await import("../src/lib/reports/htmlReportGenerator.ts");
    const html = generateHtmlComplianceDossier({
      generatedAt: "2026-01-01T00:00:00Z", platform: "<script>test</script>",
      summary: { totalTargets: 0, totalVulnerabilities: 0, activeVulnerabilities: 0, resolvedVulnerabilities: 0 },
      frameworks: [buildOwaspFramework(signals)], targets: [],
    });
    assert.match(html, /Not assessed/);
    assert.match(html, /provenance and accuracy are not verified/);
    assert.match(html, /&lt;script&gt;test&lt;\/script&gt;/);
    assert.doesNotMatch(html, /Dossier Hash|Audit Attestation|Formal Compliance Dossier|>100%<|<script>test/);
  } finally { hooks.deregister(); }
});

test("routes and UI use review semantics; legacy numeric and fabricated claims are not rendered", () => {
  const api = source("src/app/api/compliance/route.ts");
  assert.match(api, /overallReadiness: null/);
  assert.match(api, /UNVERIFIED_RECORDED_FINDINGS/);
  const reports = source("src/app/api/reports/route.ts");
  assert.match(reports, /qualityGatePassRate = reportGateRate/);
  assert.match(reports, /No finding records returned for target/);
  assert.doesNotMatch(reports, /"CLEAN"|"Audited"|"Compliant"/);
  const ui = source("src/app/dashboard/reports/page.tsx");
  assert.match(ui, /exportRequest.current\?\.abort\(\)/);
  assert.doesNotMatch(ui, /DEFCON|Cryptographic Integrity Hash|Audit Compliant/);
  assert.doesNotMatch(source("src/app/dashboard/compliance/page.tsx"), /No violations|readinessPercentage\}%/);
  assert.match(source("src/app/api/badge/route.ts"), /Recorded posture unverified/);
});

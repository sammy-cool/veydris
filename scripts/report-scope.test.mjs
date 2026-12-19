import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { REPORT_LIMITS, REPORT_SCOPE_HEADER, reportScopeHeader, reportWindow, groupReportFindings, reportGateRate, reportTruncationLabel, reportPath } from "../src/lib/reports/reportScope.ts";

const hooks = registerHooks({ resolve(specifier, context, nextResolve) {
  if (specifier === "./reportScope") return nextResolve(new URL("../src/lib/reports/reportScope.ts", import.meta.url).href, context);
  return nextResolve(specifier, context);
} });
const { parseReportSnapshot, loadReportSnapshot, loadReportDownload } = await import("../src/lib/reports/reportClient.ts");
hooks.deregister();
const scope = { workspaceId: "workspace-a", targetId: "target-a" };
const finding = { title: "Recorded finding", severity: "HIGH", status: "OPEN", cvssScore: 7.5, cveId: null, affectedUrl: "https://example.test/" };
const fixture = () => ({
  scope: { ...scope }, generatedAt: "2026-12-01T00:00:00Z", platform: "Veydris",
  evidenceBasis: "UNVERIFIED_RECORDED_FINDINGS", exportLimits: { ...REPORT_LIMITS },
  truncation: { targets: false, findings: false, codeAnalyses: false },
  summary: { totalTargets: 1, totalVulnerabilities: 1, activeVulnerabilities: 1, resolvedVulnerabilities: 0 },
  targets: [{ id: "target-a", name: "Example", url: "https://example.test/", environment: "staging", securityScore: 0, sslStatus: "Unassessed", lastScannedAt: null, vulnerabilities: [{ ...finding }] }],
  codeQuality: { totalAudits: 0, passedGates: 0, failedGates: 0, qualityGatePassRate: null, totalLinesOfCode: 0, totalTechnicalDebtHours: 0 },
  frameworks: [{ id: "example", name: "Example", status: "Not assessed", description: "Review only", complianceScore: null, passingControls: 0, totalControls: 1, reviewRequiredCount: 0, notAssessedCount: 1, controls: [{ id: "C1", name: "Control", status: "NOT_ASSESSED", note: "No matching record" }] }],
});
const jsonResponse = (value, requested = scope) => new Response(JSON.stringify(value), { headers: { "content-type": "application/json", [REPORT_SCOPE_HEADER]: reportScopeHeader(requested) } });
const source = path => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

test("lookahead distinguishes exact limit from a truncated record window", () => {
  assert.deepEqual(reportWindow([1, 2], 2), { records: [1, 2], truncated: false });
  assert.deepEqual(reportWindow([1, 2, 3], 2), { records: [1, 2], truncated: true });
  assert.throws(() => reportWindow([], 0), RangeError);
  assert.equal(reportWindow(Array.from({ length: 2001 }), REPORT_LIMITS.findings).records.length, 2000);
});

test("global finding window is grouped without duplicating records", () => {
  const records = [{ id: "1", targetId: "a" }, { id: "2", targetId: "b" }, { id: "3", targetId: "a" }];
  const grouped = groupReportFindings(records);
  assert.deepEqual(grouped.get("a").map(f => f.id), ["1", "3"]);
  assert.deepEqual(grouped.get("b").map(f => f.id), ["2"]);
  assert.equal(grouped.get("c"), undefined);
});

test("missing gate outcomes cannot create an aggregate pass rate", () => {
  assert.equal(reportGateRate(0, 0, 0), null);
  assert.equal(reportGateRate(3, 2, 0), null);
  assert.equal(reportGateRate(3, 2, 1), 67);
  assert.match(reportTruncationLabel({ targets: true, findings: true, codeAnalyses: false }), /targets, findings within returned targets/);
  assert.match(reportTruncationLabel({ targets: false, findings: false, codeAnalyses: false }), /No record limit exceeded/);
});

test("report parser accepts a bounded, internally consistent scope and rejects another workspace or target", () => {
  assert.deepEqual(parseReportSnapshot(fixture(), scope), fixture());
  assert.throws(() => parseReportSnapshot(fixture(), { ...scope, workspaceId: "other" }), /mismatched/);
  assert.throws(() => parseReportSnapshot(fixture(), { ...scope, targetId: "other" }), /mismatched/);
  const other = fixture(); other.targets[0].id = "other";
  assert.throws(() => parseReportSnapshot(other, scope), /mismatched/);
});

test("report parser rejects malformed counts, framework verdicts, missing metadata and excess findings", () => {
  const mutations = [
    data => { data.summary.totalVulnerabilities = 0; },
    data => { data.frameworks[0].controls[0].status = "PASS"; },
    data => { data.truncation.findings = null; },
    data => { data.codeQuality.qualityGatePassRate = 100; },
    data => { data.targets[0].vulnerabilities = Array.from({ length: 2001 }, () => finding); },
    data => { data.targets[0].securityScore = 101; },
    data => { data.targets.push(data.targets[0]); },
  ];
  for (const mutate of mutations) { const data = fixture(); mutate(data); assert.throws(() => parseReportSnapshot(data, scope), /mismatched/); }
});

test("scoped fetch uses no-store, rejects wrong headers and discards cancelled results", async () => {
  const controller = new AbortController();
  const result = await loadReportSnapshot(scope, controller.signal, async (url, options) => {
    assert.equal(url, "/api/reports?format=json&targetId=target-a");
    assert.equal(options.cache, "no-store");
    return jsonResponse(fixture());
  });
  assert.equal(result.summary.totalTargets, 1);
  await assert.rejects(loadReportSnapshot(scope, controller.signal, async () => jsonResponse(fixture(), { ...scope, workspaceId: "other" })), /scope mismatched/);
  await assert.rejects(loadReportSnapshot(scope, controller.signal, async () => { controller.abort(); return jsonResponse(fixture()); }), /abort/i);
});

test("download requires matching scope and requested media type; scope query is encoded", async () => {
  assert.equal(reportPath("csv", "a&b"), "/api/reports?format=csv&targetId=a%26b");
  assert.equal(reportPath("json", null), "/api/reports?format=json");
  const signal = new AbortController().signal;
  const csv = await loadReportDownload("csv", scope, signal, async () => new Response("example", { headers: { "content-type": "text/csv; charset=utf-8", [REPORT_SCOPE_HEADER]: reportScopeHeader(scope) } }));
  assert.equal(await csv.text(), "example");
  await assert.rejects(loadReportDownload("csv", scope, signal, async () => jsonResponse(fixture())), /scope mismatched/);
  await assert.rejects(loadReportDownload("html", scope, signal, async () => new Response("<html></html>", { headers: { "content-type": "text/html" } })), /scope mismatched/);
});

test("repository wiring uses one global finding limit, explicit tenant filters, and no unsupported SARIF source region", () => {
  const repository = source("src/lib/repositories/systemRepository.ts");
  const reports = source("src/app/api/reports/route.ts");
  assert.match(repository, /take: REPORT_LIMITS\.targets \+ 1/);
  assert.match(repository, /take: REPORT_LIMITS\.findings \+ 1/);
  assert.match(repository, /target: \{ workspaceId \}/);
  assert.doesNotMatch(repository.slice(repository.indexOf("export async function loadReportExportTargets")), /proofOfConcept|remediation: true|complianceAudits:/);
  assert.doesNotMatch(reports, /startLine: 1|startColumn: 1/);
  assert.match(reports, /private, no-store/);
  assert.match(reports, /Record Limit Status/);
  assert.match(source("src/app/dashboard/reports/page.tsx"), /JSON saves the displayed snapshot/);
});

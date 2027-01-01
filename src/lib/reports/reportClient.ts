import type { ReportDataPayload } from "./htmlReportGenerator";
import { REPORT_LIMITS, REPORT_EVIDENCE_BASIS, reportPath, matchesReportScope, reportGateRate, type ReportFormat, type ReportScope, type ReportTruncation } from "./reportScope";

export type ReportSnapshot = ReportDataPayload & {
  scope: ReportScope;
  truncation: ReportTruncation;
  exportLimits: typeof REPORT_LIMITS;
  evidenceBasis: typeof REPORT_EVIDENCE_BASIS;
  codeQuality: NonNullable<ReportDataPayload["codeQuality"]>;
};

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function strings(value: Record<string, unknown>, keys: string[]) {
  return keys.every(key => typeof value[key] === "string");
}
function validFinding(value: unknown): boolean {
  return record(value) && strings(value, ["title", "severity", "status", "affectedUrl"]) &&
    (value.cveId === null || typeof value.cveId === "string") && typeof value.cvssScore === "number" &&
    Number.isFinite(value.cvssScore) && value.cvssScore >= 0 && value.cvssScore <= 10;
}
function validTarget(value: unknown): boolean {
  return record(value) && strings(value, ["id", "name", "url", "environment", "sslStatus"]) &&
    count(value.securityScore) && value.securityScore <= 100 &&
    (value.lastScannedAt === null || typeof value.lastScannedAt === "string") &&
    Array.isArray(value.vulnerabilities) && value.vulnerabilities.length <= REPORT_LIMITS.findings && value.vulnerabilities.every(validFinding);
}
function validControl(value: unknown): boolean {
  return record(value) && strings(value, ["id", "name", "note"]) && (value.status === "REVIEW_REQUIRED" || value.status === "NOT_ASSESSED");
}
function validFramework(value: unknown): boolean {
  if (!record(value) || !strings(value, ["id", "name", "status", "description"]) || value.complianceScore !== null || value.passingControls !== 0 ||
      !Array.isArray(value.controls) || value.controls.length > 100 || !value.controls.every(validControl)) return false;
  const review = value.controls.filter(control => control.status === "REVIEW_REQUIRED").length;
  return value.totalControls === value.controls.length && value.reviewRequiredCount === review && value.notAssessedCount === value.controls.length - review;
}
function validCodeQuality(value: unknown): boolean {
  if (!record(value) || !count(value.totalAudits) || !count(value.passedGates) || !count(value.failedGates) || !count(value.totalLinesOfCode)) return false;
  return value.totalAudits <= REPORT_LIMITS.codeAnalyses && value.passedGates + value.failedGates <= value.totalAudits &&
    value.qualityGatePassRate === reportGateRate(value.totalAudits, value.passedGates, value.failedGates) &&
    typeof value.totalTechnicalDebtHours === "number" && Number.isFinite(value.totalTechnicalDebtHours) && value.totalTechnicalDebtHours >= 0;
}
function validMetadata(value: Record<string, unknown>, scope: ReportScope) {
  return value.evidenceBasis === REPORT_EVIDENCE_BASIS && typeof value.generatedAt === "string" && Number.isFinite(Date.parse(value.generatedAt)) &&
    typeof value.platform === "string" && record(value.scope) && value.scope.workspaceId === scope.workspaceId && value.scope.targetId === scope.targetId &&
    record(value.truncation) && ["targets", "findings", "codeAnalyses"].every(key => typeof (value.truncation as Record<string, unknown>)[key] === "boolean") &&
    record(value.exportLimits) && Object.entries(REPORT_LIMITS).every(([key, limit]) => (value.exportLimits as Record<string, unknown>)[key] === limit);
}
function validateSummary(value: unknown, targets: ReportDataPayload["targets"], scope: ReportScope) {
  const ids = new Set(targets.map(target => target.id));
  const findings = targets.flatMap(target => target.vulnerabilities);
  const active = findings.filter(finding => ["OPEN", "IN_REVIEW"].includes(finding.status)).length;
  const resolved = findings.filter(finding => finding.status === "RESOLVED").length;
  return record(value) && ids.size === targets.length && (scope.targetId === null || (ids.size === 1 && ids.has(scope.targetId))) &&
    findings.length <= REPORT_LIMITS.findings && value.totalTargets === targets.length && value.totalVulnerabilities === findings.length &&
    value.activeVulnerabilities === active && value.resolvedVulnerabilities === resolved;
}

export function parseReportSnapshot(value: unknown, scope: ReportScope): ReportSnapshot {
  if (!record(value) || !validMetadata(value, scope) || !Array.isArray(value.targets) || value.targets.length > REPORT_LIMITS.targets ||
      !value.targets.every(validTarget) || !validateSummary(value.summary, value.targets, scope) || !validCodeQuality(value.codeQuality) ||
      !Array.isArray(value.frameworks) || value.frameworks.length > 20 || !value.frameworks.every(validFramework)) throw new Error("Invalid or mismatched report response");
  return value as unknown as ReportSnapshot;
}

const MIME: Record<ReportFormat, string> = { json: "application/json", csv: "text/csv", sarif: "application/sarif+json", html: "text/html" };
async function fetchScopedReport(format: ReportFormat, scope: ReportScope, signal: AbortSignal, request: typeof fetch) {
  const response = await request(reportPath(format, scope.targetId), { signal, cache: "no-store" });
  signal.throwIfAborted();
  if (!response.ok || !matchesReportScope(response, scope) || response.headers.get("content-type")?.split(";")[0].trim() !== MIME[format]) {
    void response.body?.cancel().catch(() => {});
    throw new Error("Report unavailable or scope mismatched");
  }
  return response;
}

export async function loadReportSnapshot(scope: ReportScope, signal: AbortSignal, request = fetch) {
  const response = await fetchScopedReport("json", scope, signal, request);
  const result = parseReportSnapshot(await response.json(), scope);
  signal.throwIfAborted();
  return result;
}

export async function loadReportDownload(format: Exclude<ReportFormat, "json">, scope: ReportScope, signal: AbortSignal, request = fetch) {
  const response = await fetchScopedReport(format, scope, signal, request);
  const blob = await response.blob();
  signal.throwIfAborted();
  return blob;
}

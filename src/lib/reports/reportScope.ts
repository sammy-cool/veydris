/** Report budgets bound returned records, not database query cost or bytes. */
export const REPORT_LIMITS = { targets: 500, findings: 2000, codeAnalyses: 1000 } as const;
export const REPORT_EVIDENCE_BASIS = "UNVERIFIED_RECORDED_FINDINGS";
export const REPORT_SCOPE_HEADER = "X-Veydris-Report-Scope";
export type ReportFormat = "json" | "csv" | "sarif" | "html";
export type ReportScope = { workspaceId: string; targetId: string | null };
export type ReportTruncation = { targets: boolean; findings: boolean; codeAnalyses: boolean };

export function reportWindow<T>(records: readonly T[], limit: number) {
  if (!Number.isSafeInteger(limit) || limit < 1) throw new RangeError("Invalid report limit");
  return { records: records.slice(0, limit), truncated: records.length > limit };
}

export function groupReportFindings<T extends { targetId: string }>(records: readonly T[]) {
  const byTarget = new Map<string, T[]>();
  for (const finding of records) {
    const group = byTarget.get(finding.targetId) ?? [];
    group.push(finding);
    byTarget.set(finding.targetId, group);
  }
  return byTarget;
}

export function reportPath(format: ReportFormat, targetId: string | null) {
  const query = new URLSearchParams({ format });
  if (targetId !== null) query.set("targetId", targetId);
  return `/api/reports?${query}`;
}

export function reportScopeHeader(scope: ReportScope) {
  return encodeURIComponent(JSON.stringify([scope.workspaceId, scope.targetId]));
}

export function matchesReportScope(response: Response, scope: ReportScope) {
  return response.headers.get(REPORT_SCOPE_HEADER) === reportScopeHeader(scope);
}

export function reportGateRate(total: number, passed: number, failed: number) {
  return total > 0 && passed + failed === total ? Math.round(passed / total * 100) : null;
}

export function reportTruncationLabel(truncation: ReportTruncation) {
  const categories = [truncation.targets && "targets", truncation.findings && "findings within returned targets", truncation.codeAnalyses && "code analyses"].filter(Boolean);
  return categories.length ? `Record limits reached: ${categories.join(", ")}.` : "No record limit exceeded in the returned scope.";
}

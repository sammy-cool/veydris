import { createHash } from "node:crypto";

export const MAX_HISTORY_ISSUES = 500;
export const MAX_HISTORY_JSON_CHARS = 2_000_000;

export interface AnalysisInputFile {
  path: string;
  content: string;
  language?: string;
}

/** Fingerprint the supplied input, not a verified repository revision. */
export function fingerprintAnalysis(files: readonly AnalysisInputFile[]) {
  return {
    basis: "CALLER_SUPPLIED_FILES" as const,
    sha256: createHash("sha256").update(JSON.stringify(files.map(file => [file.path, file.language ?? null, file.content]))).digest("hex"),
    fileCount: files.length,
    repositoryVerified: false as const,
    releaseApproved: false as const,
  };
}

function boundedText(value: unknown, max: number): string | undefined {
  return typeof value === "string" && value.length <= max ? value : undefined;
}

function positiveInteger(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

/** Persist only review metadata. Never persist the raw snippet or dynamic diagnostic message. */
export function historyIssueMetadata(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const issue = value as Record<string, unknown>;
  const ruleId = boundedText(issue.ruleId, 100);
  if (!ruleId) return null;
  return {
    ruleId,
    title: boundedText(issue.title, 300),
    category: boundedText(issue.category, 40),
    severity: boundedText(issue.severity, 20),
    filePath: boundedText(issue.filePath, 500),
    line: positiveInteger(issue.line),
    column: positiveInteger(issue.column),
    cweId: boundedText(issue.cweId, 40),
    remediation: boundedText(issue.remediation, 2000),
  };
}

export function serializeHistoryIssues(issues: readonly unknown[]): string {
  return JSON.stringify(issues.slice(0, MAX_HISTORY_ISSUES).map(historyIssueMetadata).filter(issue => issue !== null));
}

export function inspectHistoryIssues(raw: string): { issuesJson: string | null; detailsAvailable: boolean } {
  if (raw.length > MAX_HISTORY_JSON_CHARS) return { issuesJson: null, detailsAvailable: false };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return { issuesJson: null, detailsAvailable: false };
    return { issuesJson: serializeHistoryIssues(parsed), detailsAvailable: parsed.length <= MAX_HISTORY_ISSUES && parsed.every(issue => historyIssueMetadata(issue) !== null) };
  } catch {
    return { issuesJson: null, detailsAvailable: false };
  }
}

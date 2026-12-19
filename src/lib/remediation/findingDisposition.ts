export const FINDING_STATUSES = ["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export function isFindingStatus(value: unknown): value is FindingStatus {
  return typeof value === "string" && FINDING_STATUSES.some((status) => status === value);
}

export const VERIFICATION_STATUS = "NOT_VERIFIED" as const;
export const VERIFICATION_PAUSED_MESSAGE = "Automatic remediation verification is paused. No verification was performed. Review revision-specific test evidence before recording a triage decision.";

export function pausedVerification(finding: { id: string; status: string }) {
  return {
    resolved: false,
    verificationStatus: VERIFICATION_STATUS,
    code: "REMEDIATION_VERIFICATION_PAUSED",
    message: VERIFICATION_PAUSED_MESSAGE,
    error: VERIFICATION_PAUSED_MESSAGE,
    vulnerabilityId: finding.id,
    newStatus: finding.status,
  };
}

export function dispositionChange(previousStatus: string, nextStatus: FindingStatus, now: Date) {
  if (previousStatus === nextStatus) return null;
  return { status: nextStatus, resolvedAt: nextStatus === "RESOLVED" ? now : null };
}

export class FindingDispositionConflict extends Error {
  constructor() {
    super("Finding changed during review. Refresh and retry.");
    this.name = "FindingDispositionConflict";
  }
}

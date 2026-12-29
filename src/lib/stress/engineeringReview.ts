/** A local evidence index, not an automated release gate or a security certification. */
export const REVIEW_AREAS = ["scenarios", "regression", "infrastructure", "security"] as const;
export type ReviewArea = typeof REVIEW_AREAS[number];
export type ReviewStatus = "met" | "blocked" | "incomplete";

export interface ReviewSnapshot {
  area: ReviewArea;
  releaseScope: string;
  sourceScope: string;
  capturedAt: string;
  policyKey: string;
  status: ReviewStatus;
  explanation: string;
  evidence: object;
}
export type ReviewSnapshots = Partial<Record<ReviewArea, ReviewSnapshot>>;

export function scenarioReviewStatus(verdict: "MET_FOR_SCENARIOS" | "NOT_MET" | "INCOMPLETE"): ReviewStatus {
  if (verdict === "NOT_MET") return "blocked";
  return verdict === "MET_FOR_SCENARIOS" ? "met" : "incomplete";
}

export function regressionReviewStatus(comparison: "WITHIN_BUDGET" | "BUDGET_EXCEEDED" | "INCOMPLETE", candidate: "MET_FOR_RUN" | "NOT_MET" | "INCOMPLETE" | undefined): ReviewStatus {
  if (comparison === "BUDGET_EXCEEDED" || candidate === "NOT_MET") return "blocked";
  return comparison === "WITHIN_BUDGET" && candidate === "MET_FOR_RUN" ? "met" : "incomplete";
}

/** A resource observation can be captured only with the current launch P95 objective. */
export function infrastructureMatchesLaunchLimit(observedLimit: number, launchLimit: number): boolean {
  return Number.isFinite(launchLimit) && launchLimit > 0 && observedLimit === launchLimit;
}

interface ResourceObservation {
  latencyLimit: number;
  resourceLimit: number;
  windows: ReadonlyArray<{ p95Ms: number | null; maxResource: number | null; status: "overlap" | "resource-only" | "latency-only" | "neither" | "unknown" }>;
}

export function infrastructureReviewStatus(observation: ResourceObservation): ReviewStatus {
  const { latencyLimit, resourceLimit, windows } = observation;
  if (windows.some((row) => row.status === "overlap" || row.status === "resource-only" || row.status === "latency-only")) return "blocked";
  // An absent paired metric cannot hide a reported breach. Allow only arithmetic roundoff in converted resource units.
  const partialBreach = windows.some((row) => row.status === "unknown" && (
    (row.p95Ms !== null && row.p95Ms > latencyLimit) ||
    (row.maxResource !== null && row.maxResource - resourceLimit > Number.EPSILON * Math.max(row.maxResource, resourceLimit) * 4)
  ));
  if (partialBreach) return "blocked";
  return windows.length > 0 && windows.every((row) => row.status === "neither" && row.p95Ms !== null && row.maxResource !== null) ? "met" : "incomplete";
}

/** Confirmation is tied to the exact captured snapshots, not just their verdicts. */
export function reviewSignature(scope: string, snapshots: ReviewSnapshots, policyKey: string): string {
  return JSON.stringify([scope.trim(), policyKey, ...REVIEW_AREAS.map((area) => snapshots[area] ?? null)]);
}

export function evaluateEngineeringReview(scope: string, snapshots: ReviewSnapshots, confirmation: string, policyKey: string) {
  const releaseScope = scope.trim();
  const rows = REVIEW_AREAS.map((area) => {
    const snapshot = snapshots[area];
    if (!releaseScope || !snapshot || snapshot.area !== area || snapshot.releaseScope.trim() !== releaseScope || snapshot.sourceScope.trim() !== releaseScope) {
      return { area, status: "incomplete" as const, explanation: "Capture evidence for this exact release scope." };
    }
    if (area !== "security" && snapshot.policyKey !== policyKey) return { area, status: "incomplete" as const, explanation: "Launch assumptions changed. Review and capture this evidence again." };
    return { area, status: snapshot.status, explanation: snapshot.explanation };
  });
  const confirmed = !!releaseScope && rows.every((row) => row.status !== "incomplete") && confirmation === reviewSignature(scope, snapshots, policyKey);
  let verdict: "BLOCKERS_RECORDED" | "INCOMPLETE" | "REVIEW_RECORDED" = "INCOMPLETE";
  if (rows.some((row) => row.status === "blocked")) verdict = "BLOCKERS_RECORDED";
  else if (confirmed && rows.every((row) => row.status === "met")) verdict = "REVIEW_RECORDED";
  return { rows, confirmed, verdict };
}

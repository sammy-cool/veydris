import { describe, expect, it } from "vitest";
import { evaluateEngineeringReview, REVIEW_AREAS, reviewSignature, scenarioReviewStatus, regressionReviewStatus, infrastructureReviewStatus, type ReviewSnapshots } from "@/lib/stress/engineeringReview";

const scope = "candidate / staging";
const policy = "fixture policy";
function captured(): ReviewSnapshots {
  return Object.fromEntries(REVIEW_AREAS.map((area) => [area, { area, releaseScope: scope, sourceScope: scope, capturedAt: "2026-12-18T12:00:00Z", policyKey: policy, status: "met", explanation: "Test fixture", evidence: {} }]));
}

describe("Consolidated engineering review", () => {
  it("requires current scoped evidence and confirmation, never labels a release approved", () => {
    const items = captured();
    const signature = reviewSignature(scope, items, policy);
    expect(evaluateEngineeringReview(scope, items, signature, policy).verdict).toBe("REVIEW_RECORDED");
    expect(evaluateEngineeringReview(scope, items, "", policy).verdict).toBe("INCOMPLETE");
    expect(evaluateEngineeringReview(scope, items, signature, "new policy").verdict).toBe("INCOMPLETE");
    expect(evaluateEngineeringReview("other release", items, signature, policy).verdict).toBe("INCOMPLETE");
    if (items.security) items.security.status = "blocked";
    delete items.scenarios;
    expect(evaluateEngineeringReview(scope, items, "", policy).verdict).toBe("BLOCKERS_RECORDED");
  });
  it("requires both reported metrics before recording resource criteria as met", () => {
    const limits = { latencyLimit: 500, resourceLimit: 80 };
    expect(infrastructureReviewStatus({ ...limits, windows: [{ status: "neither", p95Ms: 500, maxResource: 80 }] })).toBe("met");
    expect(infrastructureReviewStatus({ ...limits, windows: [{ status: "neither", p95Ms: 500, maxResource: null }] })).toBe("incomplete");
    expect(infrastructureReviewStatus({ ...limits, windows: [] })).toBe("incomplete");
  });

  it("requires a current confirmation even when a recorded blocker already determines the verdict", () => {
    const items = captured();
    const security = items.security!;
    items.security = { ...security, status: "blocked" };
    const confirmation = reviewSignature(scope, items, policy);
    expect(evaluateEngineeringReview(scope, items, confirmation, policy)).toMatchObject({ confirmed: true, verdict: "BLOCKERS_RECORDED" });
  });

  it("does not hide a failed candidate or unresolved resource observation", () => {
    expect(scenarioReviewStatus("NOT_MET")).toBe("blocked");
    expect(regressionReviewStatus("WITHIN_BUDGET", "NOT_MET")).toBe("blocked");
    expect(regressionReviewStatus("WITHIN_BUDGET", "MET_FOR_RUN")).toBe("met");
    expect(regressionReviewStatus("INCOMPLETE", undefined)).toBe("incomplete");
    expect(infrastructureReviewStatus({ latencyLimit: 500, resourceLimit: 80, windows: [{ status: "unknown", p95Ms: 501, maxResource: null }] })).toBe("blocked");
    expect(infrastructureReviewStatus({ latencyLimit: 500, resourceLimit: 80, windows: [{ status: "unknown", p95Ms: null, maxResource: 50 }] })).toBe("incomplete");
  });
});

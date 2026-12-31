import { describe, expect, it } from "vitest";
import { evaluateLaunch, manualObservationSignature, planLaunch, reviewedManualObservation, type LaunchPlan, type RunObservation } from "@/lib/stress/launchReadiness";

const plan: LaunchPlan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const observation: RunObservation = { source: "synthetic fixture", durationSec: 60, completed: 3600, failed: 3, p95Ms: 500, droppedWork: "none", representative: true };

describe("Launch observation evaluation", () => {
  it("computes demand independently of the observation", () => {
    expect(planLaunch(plan)).toEqual({ peakRps: 40, designRps: 60 });
    expect(planLaunch({ ...plan, headroomMultiplier: 0.5 })).toBeNull();
    expect(planLaunch({ ...plan, peakVisitsPerMinute: Infinity })).toBeNull();
  });

  it("rejects finite input values that would overflow demand or measured throughput", () => {
    const unboundedPlan = { ...plan, peakVisitsPerMinute: Number.MAX_VALUE };
    expect(planLaunch(unboundedPlan)).toBeNull();
    expect(evaluateLaunch(unboundedPlan, observation)).toBeNull();
    expect(evaluateLaunch(plan, { ...observation, durationSec: Number.MIN_VALUE })).toBeNull();
  });

  it("keeps legacy observations with no application checks unknown and binds acknowledgement to current evidence", () => {
    const manual = {
      source: observation.source, durationSec: observation.durationSec, completed: observation.completed,
      failed: observation.failed, p95Ms: observation.p95Ms, droppedWork: observation.droppedWork,
    };
    const confirmation = manualObservationSignature(plan, manual);
    const reviewed = reviewedManualObservation(plan, manual, confirmation);
    expect(reviewed).toMatchObject({ representative: true, businessChecks: "unknown" });
    expect(evaluateLaunch(plan, reviewed)?.verdict).toBe("INCOMPLETE");
    expect(reviewedManualObservation({ ...plan, p95LimitMs: 550 }, manual, confirmation).representative).toBe(false);
    expect(reviewedManualObservation(plan, { ...manual, businessChecks: "passed" }, confirmation).representative).toBe(false);
  });

  it("requires sufficient delivered work, duration, latency and success", () => {
    expect(evaluateLaunch(plan, observation)?.verdict).toBe("MET_FOR_RUN");
    expect(evaluateLaunch(plan, { ...observation, completed: 3599 })?.verdict).toBe("NOT_MET");
    expect(evaluateLaunch(plan, { ...observation, p95Ms: 501 })?.verdict).toBe("NOT_MET");
    expect(evaluateLaunch(plan, { ...observation, durationSec: 59 })?.verdict).toBe("NOT_MET");
    expect(evaluateLaunch(plan, { ...observation, failed: 4 })?.verdict).toBe("NOT_MET");
  });

  it("does not turn missing or inconsistent data into a pass", () => {
    expect(evaluateLaunch(plan, { ...observation, source: "" })).toBeNull();
    expect(evaluateLaunch(plan, { ...observation, failed: 3601 })).toBeNull();
    expect(evaluateLaunch(plan, { ...observation, droppedWork: "unknown" })?.verdict).toBe("INCOMPLETE");
    expect(evaluateLaunch(plan, { ...observation, representative: false })?.verdict).toBe("INCOMPLETE");
    expect(evaluateLaunch(plan, { ...observation, droppedWork: "some" })?.verdict).toBe("NOT_MET");
  });
});

import { describe, expect, it } from "vitest";
import { evaluateLaunch, planLaunch, type LaunchPlan, type RunObservation } from "@/lib/stress/launchReadiness";

const plan: LaunchPlan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const observation: RunObservation = { source: "synthetic fixture", durationSec: 60, completed: 3600, failed: 3, p95Ms: 500, droppedWork: "none", representative: true };

describe("Launch observation evaluation", () => {
  it("computes demand independently of the observation", () => {
    expect(planLaunch(plan)).toEqual({ peakRps: 40, designRps: 60 });
    expect(planLaunch({ ...plan, headroomMultiplier: 0.5 })).toBeNull();
    expect(planLaunch({ ...plan, peakVisitsPerMinute: Infinity })).toBeNull();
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

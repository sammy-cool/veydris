import { describe, expect, it } from "vitest";
import { evaluateScenarioAssessment, type LaunchPlan, type ScenarioEvidenceSet } from "@/lib/stress/launchReadiness";
import type { ImportedK6Summary } from "@/lib/stress/k6Summary";

const plan: LaunchPlan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const scope = "synthetic fixture: revision, staging, user journey";
function summary(day: number, durationSec: number, completed: number): ImportedK6Summary {
  return { schemaVersion: "1.0.0", k6Version: "2.2.0", generatedAt: `2026-12-${day}T00:00:00Z`, execution: "local", droppedIterations: 0,
    businessChecks: { failed: 0, total: 100 }, observation: { durationSec, completed, failed: 0, p95Ms: 400, droppedWork: "none", businessChecks: "passed" } };
}
function evidence(): ScenarioEvidenceSet {
  return {
    baseline: { minimumRps: 30, minimumDurationSec: 60, reference: "normal", reviewed: true, summary: summary(13, 60, 1800) },
    peak: { minimumRps: 1, minimumDurationSec: 1, reference: "peak", reviewed: true, summary: summary(14, 60, 3600) },
    burst: { minimumRps: 90, minimumDurationSec: 30, reference: "burst", reviewed: true, summary: summary(15, 30, 2700) },
    endurance: { minimumRps: 30, minimumDurationSec: 600, reference: "endurance", reviewed: true, summary: summary(16, 600, 18000) },
    recovery: { minimumRps: 30, minimumDurationSec: 60, reference: "after endurance", reviewed: true, summary: summary(17, 60, 1800) },
  };
}

describe("Multi-scenario launch assessment", () => {
  it("uses separate scenario objectives and the actual forecast peak policy", () => {
    const result = evaluateScenarioAssessment(plan, scope, evidence());
    expect(result.verdict).toBe("MET_FOR_SCENARIOS");
    expect(result.met).toBe(5);
    expect(result.scenarios.map((row) => row.policy?.minimumRps)).toEqual([30, 60, 90, 30, 30]);
  });
  it("does not approve missing, reused or unreviewed evidence", () => {
    const observations = evidence();
    observations.baseline.summary = null;
    observations.peak.reviewed = false;
    observations.recovery.summary = observations.endurance.summary;
    const result = evaluateScenarioAssessment(plan, scope, observations);
    expect(result.verdict).toBe("INCOMPLETE");
    expect(result.met).toBe(1);
    expect(result.incomplete).toBe(4);
  });
  it("preserves observed failures even when evidence is incomplete elsewhere", () => {
    const observations = evidence();
    observations.baseline.reference = "";
    const peak = summary(14, 60, 3599);
    peak.observation.businessChecks = "failed";
    observations.peak.summary = peak;
    const result = evaluateScenarioAssessment(plan, scope, observations);
    expect(result.verdict).toBe("NOT_MET");
    expect(result.failed).toBe(1);
    expect(result.incomplete).toBe(1);
  });
  it("requires application-check evidence in previously exported summaries", () => {
    const observations = evidence();
    const legacy = summary(14, 60, 3600);
    delete legacy.observation.businessChecks;
    observations.peak.summary = legacy;
    const result = evaluateScenarioAssessment(plan, scope, observations);
    expect(result.verdict).toBe("INCOMPLETE");
    expect(result.met).toBe(4);
    expect(result.scenarios.find((row) => row.scenario === "peak")?.result?.checks).toContainEqual(
      expect.objectContaining({ name: "Reported application checks", passed: null }),
    );
  });

  it("blocks invalid plans, burst targets and endurance windows", () => {
    const observations = evidence();
    observations.burst.minimumRps = 60;
    observations.endurance.minimumDurationSec = 60;
    expect(evaluateScenarioAssessment(plan, scope, observations).incomplete).toBe(2);
    expect(evaluateScenarioAssessment({ ...plan, minimumDurationSec: 0 }, scope, observations).incomplete).toBe(5);
  });
});

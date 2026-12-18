import { describe, expect, it } from "vitest";
import { parseK6Summary } from "@/lib/stress/k6Summary";
import { evaluateLaunch, type LaunchPlan } from "@/lib/stress/launchReadiness";

function summary() {
  return {
    version: "1.0.0",
    metadata: { k6Version: "2.2.0", generatedAt: "2026-12-17T00:00:00Z" },
    config: { execution: "local", duration: 60 },
    results: {
      metrics: [
        { name: "http_reqs", type: "counter", contains: "default", values: { count: 3600 } },
        { name: "http_req_failed", type: "rate", contains: "default", values: { matches: 3, total: 3600, rate: 3 / 3600 } },
        { name: "http_req_duration", type: "trend", contains: "time", values: { "p(95)": 500 } },
        { name: "dropped_iterations", type: "counter", contains: "default", values: { count: 0 } },
      ],
      checks: { metrics: [{ name: "checks_failed", type: "rate", contains: "default", values: { matches: 0, total: 3600, rate: 0 } }] },
    },
  };
}
const plan: LaunchPlan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const parse = (data: unknown) => parseK6Summary(JSON.stringify(data));
const decision = (data: unknown) => evaluateLaunch(plan, { ...parse(data).observation, source: "synthetic fixture", representative: true });

describe("k6 machine-readable summary import", () => {
  it("reads measured HTTP fields and preserves explicit failure counts", () => {
    expect(parse(summary()).observation).toEqual({ durationSec: 60, completed: 3600, failed: 3, p95Ms: 500, droppedWork: "none", businessChecks: "passed" });
    expect(decision(summary())?.verdict).toBe("MET_FOR_RUN");
  });
  it("does not pass missing application checks or dropped work", () => {
    const data = summary();
    data.results.metrics.pop();
    expect(decision(data)?.verdict).toBe("INCOMPLETE");
    const missingChecks = summary();
    missingChecks.results.checks.metrics = [];
    expect(decision(missingChecks)?.verdict).toBe("INCOMPLETE");
  });
  it("fails a reported application check even when HTTP objectives pass", () => {
    const data = summary();
    data.results.checks.metrics[0].values = { matches: 1, total: 3600, rate: 1 / 3600 };
    expect(decision(data)?.verdict).toBe("NOT_MET");
  });
  it("rejects missing or contradictory metrics and unsupported schemas", () => {
    const data = summary();
    data.results.metrics.push(data.results.metrics[0]);
    expect(() => parse(data)).toThrow(/exactly one/);
    expect(() => parse({ ...summary(), version: "2.0.0" })).toThrow(/schema 1.0.0/);
    const inconsistent = summary();
    inconsistent.results.metrics[1].values = { matches: 1, total: 1, rate: 1 };
    expect(() => parse(inconsistent)).toThrow(/same non-empty sample/);
  });
});

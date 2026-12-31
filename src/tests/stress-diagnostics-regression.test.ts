import { expect, it } from "vitest";
import { calculatePercentile, computeLatencyMetrics, generateSreDiagnostics, getPatternMultiplier } from "@/lib/stress/loadGenerator";
import type { StressTestResult } from "@/lib/stress/types";

const recorded = {
  concurrency: 1,
  rps: 10,
  latency: computeLatencyMetrics([14, 10, 12]),
  statusCodes: { success2xx: 10, wafMitigated403: 0, throttled429: 0, clientError4xx: 0, serverError5xx: 0, timeouts: 0 },
};

it("reports empty latency samples without inventing a measured distribution", () => {
  expect(computeLatencyMetrics([])).toEqual({ min: 0, avg: 0, p50: 0, p90: 0, p95: 0, p99: 0, max: 0 });
  const samples = [40, 10, 20];
  expect(computeLatencyMetrics(samples)).toMatchObject({ min: 10, p50: 20, max: 40 });
  expect(samples).toEqual([40, 10, 20]);
});

it.each([
  ["MODELLED", "Offline model estimate"],
  ["LEGACY_MIXED", "Legacy mixed estimate"],
  [undefined, "Estimate with unverified provenance"],
] satisfies [StressTestResult["evidenceMode"], string][])("labels diagnostic summaries by evidence provenance (%s)", (evidenceMode, label) => {
  const result = generateSreDiagnostics({ ...recorded, evidenceMode });
  expect(result.summary).toContain(label);
  expect(result.summary).not.toContain("System demonstrated");
  expect(result.summary).toContain("P95");
});

it("excludes empty intervals from the latency baseline before estimating capacity", () => {
  const timeline = [
    { second: 1, rps: 0, p95Latency: 0 },
    { second: 2, rps: 20, p95Latency: 190 },
    { second: 3, rps: 32, p95Latency: 225 },
  ];
  const diagnostics = generateSreDiagnostics({ ...recorded, rps: 26, timeline, evidenceMode: "MODELLED" });
  expect(diagnostics.kneeOfCurveRps).toBeUndefined();
  expect(diagnostics.maxStableRps).toBe(26);
});

it("still locates the first real latency breach after an empty interval", () => {
  const timeline = [
    { second: 1, rps: 0, p95Latency: 0 },
    { second: 2, rps: 20, p95Latency: 140 },
    { second: 3, rps: 30, p95Latency: 225 },
    { second: 4, rps: 40, p95Latency: 340 },
    { second: 5, rps: 50, p95Latency: 430 },
  ];
  const diagnostics = generateSreDiagnostics({ ...recorded, timeline, evidenceMode: "MODELLED" });
  expect(diagnostics.kneeOfCurveRps).toBe(40);
  expect(diagnostics.maxStableRps).toBe(34);
});

it("keeps latency-only diagnostics from inventing a bottleneck or throughput figure", () => {
  const diagnostics = generateSreDiagnostics({ latency: recorded.latency });
  expect(diagnostics).toMatchObject({ bottlenecksDetected: [], maxStableRps: 0 });
  expect(diagnostics.summary).toContain("Estimate with unverified provenance");
  expect(diagnostics.summary).toContain("reported P95 latency is 14 ms");
});

it("retains recorded origin failures and timeouts as separate diagnostic signals", () => {
  const diagnostics = generateSreDiagnostics({
    ...recorded, evidenceMode: "LEGACY_MIXED", rateLimitEnforced: true,
    statusCodes: { ...recorded.statusCodes, success2xx: 8, serverError5xx: 1, timeouts: 1 },
  });
  expect(diagnostics.capacityGrade).toBe("F");
  expect(diagnostics.bottlenecksDetected).toEqual([
    expect.stringContaining("Server Saturation: 10%"),
    expect.stringContaining("Socket Exhaustion: 10%"),
    expect.stringContaining("Edge Rate Limiting Engaged"),
  ]);
});

it("leaves capacity and resilience unassessed when there are no request observations", () => {
  const diagnostic = generateSreDiagnostics({ concurrency: 3, evidenceMode: "MODELLED" });
  expect(diagnostic).toMatchObject({
    capacityGrade: "UNASSESSED", mttrResilienceScore: null, recommendations: [], maxStableRps: 0,
  });
  expect(diagnostic.summary).toContain("Capacity unassessed");
});

it("still reports failure when requests were recorded but all of them timed out", () => {
  const diagnostic = generateSreDiagnostics({
    evidenceMode: "LEGACY_MIXED",
    statusCodes: { ...recorded.statusCodes, success2xx: 0, timeouts: 8 },
  });
  expect(diagnostic.capacityGrade).toBe("F");
  expect(diagnostic.bottlenecksDetected).toEqual([expect.stringContaining("Socket Exhaustion: 100%")]);
});

it("describes the absence of a limiting signal in a completed offline observation", () => {
  const diagnostic = generateSreDiagnostics({
    ...recorded, evidenceMode: "MODELLED",
    statusCodes: { ...recorded.statusCodes, success2xx: 160 },
  });
  expect(diagnostic.bottlenecksDetected).toEqual([
    "Rate limiting unobserved: no throttling or mitigation responses were recorded in this sample.",
  ]);
  expect(diagnostic.recommendations).toContain("Review configured rate limits and corroborate them with recorded observations.");
});

it("leaves capacity unassessed when successful request counts lack latency measurements", () => {
  const diagnostic = generateSreDiagnostics({
    rps: 5, concurrency: 1, evidenceMode: "LEGACY_MIXED",
    statusCodes: { ...recorded.statusCodes, success2xx: 5 },
  });
  expect(diagnostic).toMatchObject({ capacityGrade: "UNASSESSED", mttrResilienceScore: null, recommendations: [] });
  expect(diagnostic.summary).toContain("P95 latency unavailable");
});

it("keeps positive throughput separate from unavailable latency in an empty observation", () => {
  const diagnostic = generateSreDiagnostics({
    rps: 0, evidenceMode: "MODELLED",
    statusCodes: { ...recorded.statusCodes, success2xx: 0 },
  });
  expect(diagnostic.summary).toContain("reported throughput is 0 req/s");
  expect(diagnostic.summary).toContain("P95 latency unavailable");
  expect(diagnostic.capacityGrade).toBe("UNASSESSED");
});

it("does not grade a nonfinite P95 or publish a nonfinite throughput estimate", () => {
  const result = generateSreDiagnostics({
    ...recorded, evidenceMode: "MODELLED", rps: Infinity, latency: { ...recorded.latency, p95: NaN },
  });
  expect(result).toMatchObject({ capacityGrade: "UNASSESSED", mttrResilienceScore: null, maxStableRps: 0 });
  expect(result.summary).toContain("throughput unavailable");
  expect(result.summary).toContain("P95 latency unavailable");
  expect(result.summary).not.toMatch(/NaN|Infinity/);
});

it("ignores a timeline interval with invalid throughput while locating a later usable interval", () => {
  const result = generateSreDiagnostics({
    ...recorded, evidenceMode: "MODELLED",
    timeline: [{ second: 1, rps: 10, p95Latency: 120 }, { second: 2, rps: Infinity, p95Latency: 250 },
      { second: 3, rps: 35, p95Latency: 300 }],
  });
  expect(result.kneeOfCurveRps).toBe(35);
  expect(result.maxStableRps).toBe(30);
});

it("uses the earliest recorded latency breach even when timeline buckets are stored out of order", () => {
  const timeline = [
    { second: 5, rps: 50, p95Latency: 420 },
    { second: 1, rps: 12, p95Latency: 100 },
    { second: 3, rps: 30, p95Latency: 280 },
  ];
  const result = generateSreDiagnostics({ ...recorded, evidenceMode: "MODELLED", timeline });
  expect(result.kneeOfCurveRps).toBe(30);
  expect(result.maxStableRps).toBe(26);
  expect(timeline.map(({ second }) => second)).toEqual([5, 1, 3]);
});

it("bounds percentile queries to the observed endpoints", () => {
  const ordered = [25, 50, 75];
  expect(calculatePercentile(ordered, -10)).toBe(25);
  expect(calculatePercentile(ordered, 120)).toBe(75);
  expect(calculatePercentile(ordered, 25)).toBe(38);
});

it("retains the original sample order when a long tail moves p95 away from the median", () => {
  const latencies = [1010, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10];
  expect(computeLatencyMetrics(latencies)).toMatchObject({ p50: 10, p90: 10, p95: 510, p99: 910, max: 1010 });
  expect(latencies[0]).toBe(1010);
});

it("keeps offline demand finite before a planning window has a positive duration", () => {
  expect(getPatternMultiplier("STEP_RAMP_UP", 0, 0)).toBe(1);
  expect(getPatternMultiplier(undefined, 1, 10)).toBe(1);
});

import { expect, it } from "vitest";
import { computeLatencyMetrics, generateSreDiagnostics } from "@/lib/stress/loadGenerator";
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

import { describe, it, expect } from "vitest";
import { calculatePercentile, computeLatencyMetrics, LoadGenerator } from "@/lib/stress/loadGenerator";

describe("Stress Engine: Latency Percentiles", () => {
  it("calculates accurate percentiles on sorted array", () => {
    const latencies = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    expect(calculatePercentile(latencies, 50)).toBe(55);
    expect(calculatePercentile(latencies, 90)).toBe(91);
    expect(calculatePercentile(latencies, 99)).toBe(99);
  });

  it("handles empty and single element cases", () => {
    expect(calculatePercentile([], 50)).toBe(0);
    expect(calculatePercentile([42], 90)).toBe(42);
  });

  it("computes complete latency metrics envelope", () => {
    const samples = [15, 20, 25, 30, 35, 40, 50, 60, 80, 120];
    const metrics = computeLatencyMetrics(samples);

    expect(metrics.min).toBe(15);
    expect(metrics.max).toBe(120);
    expect(metrics.avg).toBe(48);
    expect(metrics.p95).toBeGreaterThanOrEqual(metrics.p50);
  });
});

describe("Stress Engine: LoadGenerator execution", () => {
  it("simulates calibrated burst traffic and generates telemetry timeline", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/search",
      concurrency: 20,
      durationSec: 5,
      mockMode: true,
    });

    expect(result.targetUrl).toBe("https://api.veydris.test/v1/search");
    expect(result.concurrency).toBe(20);
    expect(result.totalRequests).toBeGreaterThan(0);
    expect(result.rps).toBeGreaterThan(0);
    expect(result.timeline.length).toBe(5);
    expect(result.latency.min).toBeGreaterThan(0);
  });

  it("detects rate-limiting when concurrency exceeds safe thresholds", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/search",
      concurrency: 50,
      durationSec: 3,
      mockMode: true,
    });

    expect(result.rateLimitEnforced).toBe(true);
    expect(result.statusCodes.throttled429).toBeGreaterThan(0);
  });
});

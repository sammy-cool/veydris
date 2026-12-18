import { describe, it, expect } from "vitest";
import {
  calculatePercentile,
  computeLatencyMetrics,
  getPatternMultiplier,
  determineCapacityGrade,
  detectBottlenecks,
  buildSreRecommendations,
  generateSreDiagnostics,
  LoadGenerator,
} from "@/lib/stress/loadGenerator";
import { exportResilienceDossierMarkdown } from "@/lib/stress/dossierExport";
import { StressTestResult } from "@/lib/stress/types";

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

describe("Stress Engine: Traffic Pattern Multipliers", () => {
  it("returns 1.0 for CONSTANT_LOAD throughout execution", () => {
    expect(getPatternMultiplier("CONSTANT_LOAD", 1, 10)).toBe(1.0);
    expect(getPatternMultiplier("CONSTANT_LOAD", 5, 10)).toBe(1.0);
    expect(getPatternMultiplier("CONSTANT_LOAD", 10, 10)).toBe(1.0);
  });

  it("surges to 1.0 during midpoint and drops to 0.3 outside for SPIKE_BURST", () => {
    expect(getPatternMultiplier("SPIKE_BURST", 1, 10)).toBe(0.3);
    expect(getPatternMultiplier("SPIKE_BURST", 5, 10)).toBe(1.0);
    expect(getPatternMultiplier("SPIKE_BURST", 9, 10)).toBe(0.3);
  });

  it("ramps up in staircase increments for STEP_RAMP_UP", () => {
    expect(getPatternMultiplier("STEP_RAMP_UP", 1, 10)).toBeCloseTo(0.2, 5);
    expect(getPatternMultiplier("STEP_RAMP_UP", 4, 10)).toBeCloseTo(0.4, 5);
    expect(getPatternMultiplier("STEP_RAMP_UP", 6, 10)).toBeCloseTo(0.6, 5);
    expect(getPatternMultiplier("STEP_RAMP_UP", 8, 10)).toBeCloseTo(0.8, 5);
    expect(getPatternMultiplier("STEP_RAMP_UP", 10, 10)).toBeCloseTo(1.0, 5);
  });

  it("produces dynamic oscillation between 0.3 and 1.0 for CHAOS_JITTER", () => {
    const m1 = getPatternMultiplier("CHAOS_JITTER", 2, 10);
    const m2 = getPatternMultiplier("CHAOS_JITTER", 7, 10);
    expect(m1).toBeGreaterThanOrEqual(0.3);
    expect(m1).toBeLessThanOrEqual(1.0);
    expect(m2).toBeGreaterThanOrEqual(0.3);
    expect(m2).toBeLessThanOrEqual(1.0);
  });
});

describe("Stress Engine: SRE Diagnostics & Bottleneck Detection", () => {
  it("determines appropriate capacity grade based on error ratio and latency", () => {
    expect(determineCapacityGrade(0.25, 300, false)).toBe("F");
    expect(determineCapacityGrade(0.08, 400, false)).toBe("D");
    expect(determineCapacityGrade(0.0, 1500, false)).toBe("C");
    expect(determineCapacityGrade(0.0, 250, true)).toBe("A+");
    expect(determineCapacityGrade(0.0, 380, false)).toBe("A");
    expect(determineCapacityGrade(0.0, 600, false)).toBe("B");
  });

  it("detects server saturation, socket exhaustion, and tail latency", () => {
    const status = {
      success2xx: 80,
      wafMitigated403: 0,
      throttled429: 0,
      clientError4xx: 0,
      serverError5xx: 15,
      timeouts: 5,
    };
    const latency = { min: 20, avg: 150, p50: 50, p90: 250, p95: 400, p99: 800, max: 950 };
    const bottlenecks = detectBottlenecks(status, latency, false);

    expect(bottlenecks.some((b) => b.includes("Server Saturation"))).toBe(true);
    expect(bottlenecks.some((b) => b.includes("Socket Exhaustion"))).toBe(true);
    expect(bottlenecks.some((b) => b.includes("Severe Tail Latency"))).toBe(true);
  });

  it("generates actionable SRE recommendations", () => {
    const bottlenecks = ["Server Saturation", "Socket Exhaustion", "Severe Tail Latency"];
    const recs = buildSreRecommendations(bottlenecks, "D");

    expect(recs.some((r) => r.includes("Leaky Bucket"))).toBe(true);
    expect(recs.some((r) => r.includes("connection pool size"))).toBe(true);
    expect(recs.some((r) => r.includes("Redis caching"))).toBe(true);
  });

  it("evaluates comprehensive SRE envelope via generateSreDiagnostics", () => {
    const diag = generateSreDiagnostics({
      targetUrl: "https://api.veydris.test",
      concurrency: 40,
      rps: 320,
      rateLimitEnforced: true,
      timeline: [
        { second: 1, rps: 100, p95Latency: 45 },
        { second: 2, rps: 200, p95Latency: 52 },
        { second: 3, rps: 300, p95Latency: 220 }, // knee of curve
        { second: 4, rps: 320, p95Latency: 280 },
      ],
      latency: { min: 15, avg: 85, p50: 60, p90: 180, p95: 280, p99: 450, max: 500 },
      statusCodes: {
        success2xx: 850,
        wafMitigated403: 0,
        throttled429: 150,
        clientError4xx: 0,
        serverError5xx: 0,
        timeouts: 0,
      },
    });

    expect(diag.capacityGrade).toBe("A+");
    expect(diag.mttrResilienceScore).toBeGreaterThanOrEqual(90);
    expect(diag.kneeOfCurveRps).toBe(300);
    expect(diag.maxStableRps).toBe(255); // 300 * 0.85
    expect(diag.recommendations.length).toBeGreaterThan(0);
  });
});

describe("Stress Engine: Executive Resilience Dossier Export", () => {
  it("formats executive markdown dossier with SOC 2 / PCI-DSS compliance references", () => {
    const mockResult: StressTestResult = {
      id: "stress_test_123",
      targetUrl: "https://api.enterprise.test/v1",
      concurrency: 50,
      durationMs: 10000,
      totalRequests: 2500,
      rps: 250,
      trafficPattern: "STEP_RAMP_UP",
      statusCodes: {
        success2xx: 2350,
        wafMitigated403: 0,
        throttled429: 150,
        clientError4xx: 0,
        serverError5xx: 0,
        timeouts: 0,
      },
      latency: { min: 12, avg: 65, p50: 45, p90: 120, p95: 180, p99: 310, max: 400 },
      rateLimitEnforced: true,
      defenseType: "Edge WAF Token Bucket",
      evaluatedAt: "2026-11-15T12:00:00Z",
      timeline: [
        { second: 1, rps: 50, p95Latency: 30 },
        { second: 2, rps: 100, p95Latency: 45 },
      ],
    };

    const markdown = exportResilienceDossierMarkdown(mockResult);

    expect(markdown).toContain("# Executive SRE Resilience & Stress Dossier");
    expect(markdown).toContain("https://api.enterprise.test/v1");
    expect(markdown).toContain("STEP_RAMP_UP");
    expect(markdown).toContain("Unknown provenance");
    expect(markdown).toContain("not verified capacity");
    expect(markdown).not.toContain("Financial Risk Rating");
    expect(markdown).not.toContain("Compliance Verification Reference");
    expect(markdown).not.toContain("Recommended Max Stable RPS");
  });
});

describe("Stress Engine: LoadGenerator execution with Traffic Profiles", () => {
  it("simulates calibrated burst traffic with SPIKE_BURST profile", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/search",
      concurrency: 20,
      durationSec: 5,
      trafficPattern: "SPIKE_BURST",
      mockMode: true,
      wafEvasion: true,
    });

    expect(result.targetUrl).toBe("https://api.veydris.test/v1/search");
    expect(result.trafficPattern).toBe("SPIKE_BURST");
    expect(result.concurrency).toBe(20);
    expect(result.totalRequests).toBeGreaterThan(0);
    expect(result.rps).toBeGreaterThan(0);
    expect(result.timeline.length).toBe(5);
    expect(result.diagnostics).toBeDefined();
    expect(result.diagnostics?.capacityGrade).toBeDefined();
    expect(result.wafEvasionProbes?.length).toBe(5);
    expect(result.wafResilienceScore).toBeGreaterThanOrEqual(0);
  });

  it("simulates STEP_RAMP_UP and detects rate-limiting", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/checkout",
      concurrency: 60,
      durationSec: 5,
      trafficPattern: "STEP_RAMP_UP",
      mockMode: true,
    });

    expect(result.trafficPattern).toBe("STEP_RAMP_UP");
    expect(result.rateLimitEnforced).toBe(true);
    expect(result.statusCodes.throttled429).toBeGreaterThan(0);
    expect(result.diagnostics?.capacityGrade).toBeDefined();
  });
});

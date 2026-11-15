import { describe, it, expect } from "vitest";
import {
  calculateErrorBudgetBurn,
  calculateAutoscalingCooldown,
  compareCanaryAbRuns,
  getGeoLatencyOffset,
} from "@/lib/stress/sreBudgetEngine";
import { LoadGenerator } from "@/lib/stress/loadGenerator";
import { StressTestResult } from "@/lib/stress/types";

describe("SRE Budget Engine: calculateErrorBudgetBurn", () => {
  it("computes HEALTHY burn rate when observed errors are below SLA threshold", () => {
    // 99.9% SLA target -> allowed error budget = 0.1%
    // 10,000 total requests, 2 errors -> error rate = 0.02%
    // Multiplier = 0.02 / 0.1 = 0.2x
    const result = calculateErrorBudgetBurn(99.9, 10000, 2);

    expect(result.targetSla).toBe(99.9);
    expect(result.burnRateMultiplier).toBe(0.2);
    expect(result.burnSeverity).toBe("HEALTHY");
    expect(result.financialRiskRating).toBe("LOW");
    expect(result.sloComplianceStatus).toBe("PASSING");
    expect(result.timeToBudgetExhaustion).toBe("> 30 days (Within Budget)");
  });

  it("computes ELEVATED burn rate when burn rate is between 1.0x and 3.0x", () => {
    // 99.9% SLA target, 10,000 total requests, 15 errors -> 0.15% error rate
    // Multiplier = 0.15 / 0.1 = 1.5x
    const result = calculateErrorBudgetBurn(99.9, 10000, 15);

    expect(result.burnRateMultiplier).toBe(1.5);
    expect(result.burnSeverity).toBe("ELEVATED");
    expect(result.financialRiskRating).toBe("MODERATE");
    expect(result.sloComplianceStatus).toBe("AT_RISK");
    expect(result.timeToBudgetExhaustion).toContain("days");
  });

  it("computes CRITICAL burn rate when burn rate reaches elevated tier (>3.0x and <=14.4x)", () => {
    // 99.9% SLA target, 10,000 total requests, 144 errors -> 1.44% error rate
    // Multiplier = 1.44 / 0.1 = 14.4x
    const result = calculateErrorBudgetBurn(99.9, 10000, 144);

    expect(result.burnRateMultiplier).toBe(14.4);
    expect(result.burnSeverity).toBe("CRITICAL");
    expect(result.financialRiskRating).toBe("SEVERE");
    expect(result.sloComplianceStatus).toBe("AT_RISK");
    expect(result.timeToBudgetExhaustion).toBe("50 hours");
  });

  it("computes EXHAUSTED burn rate when error rate is severe (>14.4x)", () => {
    // 99.0% SLA target (allowed = 1%)
    // 10,000 total requests, 2000 errors -> 20% error rate
    // Multiplier = 20 / 1 = 20x
    const result = calculateErrorBudgetBurn(99.0, 10000, 2000);

    expect(result.burnRateMultiplier).toBe(20);
    expect(result.burnSeverity).toBe("EXHAUSTED");
    expect(result.financialRiskRating).toBe("CATASTROPHIC");
    expect(result.sloComplianceStatus).toBe("BREACHED");
    expect(result.timeToBudgetExhaustion).toContain("minutes");
  });

  it("handles zero errors with perfect SLO compliance", () => {
    const result = calculateErrorBudgetBurn(99.99, 5000, 0);

    expect(result.burnRateMultiplier).toBe(0);
    expect(result.burnSeverity).toBe("HEALTHY");
    expect(result.financialRiskRating).toBe("LOW");
    expect(result.sloComplianceStatus).toBe("PASSING");
  });
});

describe("SRE Budget Engine: calculateAutoscalingCooldown", () => {
  it("detects IMMEDIATE recovery when latency returns below 1.15x baseline", () => {
    const timeline = [
      { second: 1, rps: 50, p95Latency: 40 },
      { second: 2, rps: 100, p95Latency: 45 },
      { second: 3, rps: 300, p95Latency: 250 },
      { second: 4, rps: 80, p95Latency: 48 },
      { second: 5, rps: 50, p95Latency: 42 },
    ];

    const metrics = calculateAutoscalingCooldown(timeline);

    expect(metrics.peakRps).toBe(300);
    expect(metrics.cooldownRps).toBe(50);
    expect(metrics.preBurstBaselineLatencyMs).toBe(40);
    expect(metrics.postBurstRecoveryLatencyMs).toBe(42);
    expect(metrics.connectionLeakDetected).toBe(false);
    expect(metrics.recoveryStatus).toBe("IMMEDIATE");
    expect(metrics.mttrSeconds).toBe(0);
  });

  it("detects RESOURCE_LEAK_SUSPECTED when post-burst latency remains elevated and exceeds 250ms", () => {
    const timeline = [
      { second: 1, rps: 50, p95Latency: 40 },
      { second: 2, rps: 100, p95Latency: 45 },
      { second: 3, rps: 300, p95Latency: 350 },
      { second: 4, rps: 150, p95Latency: 280 },
      { second: 5, rps: 50, p95Latency: 290 }, // latencyRatio = 290/40 = 7.25 > 2.0 and > 250ms
    ];

    const metrics = calculateAutoscalingCooldown(timeline);

    expect(metrics.postBurstRecoveryLatencyMs).toBe(290);
    expect(metrics.connectionLeakDetected).toBe(true);
    expect(metrics.recoveryStatus).toBe("RESOURCE_LEAK_SUSPECTED");
    expect(metrics.mttrSeconds).toBe(5);
  });

  it("handles short or empty timelines gracefully with defensive defaults", () => {
    const metrics = calculateAutoscalingCooldown([]);

    expect(metrics.mttrSeconds).toBe(0);
    expect(metrics.connectionLeakDetected).toBe(false);
    expect(metrics.recoveryStatus).toBe("IMMEDIATE");
  });
});

describe("SRE Budget Engine: compareCanaryAbRuns", () => {
  const baseResult: StressTestResult = {
    id: "run_baseline_001",
    targetUrl: "https://api.veydris.test/v1",
    concurrency: 50,
    durationMs: 5000,
    totalRequests: 1000,
    rps: 200,
    trafficPattern: "CONSTANT_LOAD",
    statusCodes: {
      success2xx: 990,
      wafMitigated403: 0,
      throttled429: 0,
      clientError4xx: 0,
      serverError5xx: 10,
      timeouts: 0,
    },
    latency: { min: 20, avg: 50, p50: 45, p90: 80, p95: 120, p99: 200, max: 250 },
    rateLimitEnforced: false,
    evaluatedAt: "2026-11-15T10:00:00Z",
    timeline: [],
    diagnostics: {
      capacityGrade: "B",
      summary: "Baseline run",
      bottlenecksDetected: [],
      recommendations: [],
      maxStableRps: 180,
      mttrResilienceScore: 80,
    },
  };

  it("detects SIGNIFICANT_IMPROVEMENT when canary has higher RPS and lower latency", () => {
    const canaryResult: StressTestResult = {
      ...baseResult,
      id: "run_canary_002",
      rps: 250, // +25%
      latency: { ...baseResult.latency, p95: 90 }, // -25% faster
      statusCodes: {
        ...baseResult.statusCodes,
        success2xx: 1000,
        serverError5xx: 0, // 0 errors
      },
      diagnostics: {
        ...baseResult.diagnostics!,
        capacityGrade: "A",
      },
    };

    const comparison = compareCanaryAbRuns(baseResult, canaryResult);

    expect(comparison.verdict).toBe("SIGNIFICANT_IMPROVEMENT");
    expect(comparison.rpsDelta).toBe(50);
    expect(comparison.rpsDeltaPct).toBe(25);
    expect(comparison.p95DeltaMs).toBe(-30);
    expect(comparison.p95DeltaPct).toBe(-25);
    expect(comparison.gradeBefore).toBe("B");
    expect(comparison.gradeAfter).toBe("A");
    expect(comparison.summary).toContain("Defensive optimization verified");
  });

  it("detects REGRESSION_DETECTED when canary has latency spike or error rate jump", () => {
    const canaryResult: StressTestResult = {
      ...baseResult,
      id: "run_canary_003",
      rps: 160, // -20%
      latency: { ...baseResult.latency, p95: 220 }, // +83% slower
      statusCodes: {
        ...baseResult.statusCodes,
        success2xx: 850,
        serverError5xx: 150, // +15% error rate
      },
      diagnostics: {
        ...baseResult.diagnostics!,
        capacityGrade: "D",
      },
    };

    const comparison = compareCanaryAbRuns(baseResult, canaryResult);

    expect(comparison.verdict).toBe("REGRESSION_DETECTED");
    expect(comparison.rpsDelta).toBe(-40);
    expect(comparison.p95DeltaMs).toBe(100);
    expect(comparison.errorRateDeltaPct).toBeGreaterThan(0);
    expect(comparison.summary).toContain("Performance regression identified");
  });

  it("detects NEUTRAL_STABLE when performance variation is minimal (<5%)", () => {
    const canaryResult: StressTestResult = {
      ...baseResult,
      id: "run_canary_004",
      rps: 202, // +1%
      latency: { ...baseResult.latency, p95: 122 }, // +1.6%
    };

    const comparison = compareCanaryAbRuns(baseResult, canaryResult);

    expect(comparison.verdict).toBe("NEUTRAL_STABLE");
    expect(comparison.summary).toContain("consistent performance");
  });
});

describe("SRE Budget Engine: getGeoLatencyOffset", () => {
  it("returns calibrated RTT offsets for all defined regions", () => {
    expect(getGeoLatencyOffset("US_EAST", 1)).toBe(22);
    expect(getGeoLatencyOffset("EU_WEST", 1)).toBe(82);
    expect(getGeoLatencyOffset("AP_SOUTH", 1)).toBe(152);

    // GLOBAL_MIX cycles through 25, 85, 150
    expect(getGeoLatencyOffset("GLOBAL_MIX", 0)).toBe(25);
    expect(getGeoLatencyOffset("GLOBAL_MIX", 1)).toBe(85);
    expect(getGeoLatencyOffset("GLOBAL_MIX", 2)).toBe(150);
    expect(getGeoLatencyOffset("GLOBAL_MIX", 3)).toBe(25);
  });
});

describe("LoadGenerator: Advanced L7 Attack Vectors & Telemetry Stream", () => {
  it("simulates CACHE_BUST_ORIGIN vector with second-by-second telemetry logs", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/products",
      concurrency: 25,
      durationSec: 5,
      trafficPattern: "CONSTANT_LOAD",
      attackVector: "CACHE_BUST_ORIGIN",
      geoRegion: "US_EAST",
      targetSla: 99.9,
      mockMode: true,
    });

    expect(result.attackVector).toBe("CACHE_BUST_ORIGIN");
    expect(result.geoRegion).toBe("US_EAST");
    expect(result.errorBudget).toBeDefined();
    expect(result.errorBudget?.targetSla).toBe(99.9);
    expect(result.cooldownMetrics).toBeDefined();
    expect(result.telemetryLogs).toBeDefined();
    expect(result.telemetryLogs?.length).toBe(5);

    // Verify first telemetry entry structure
    const firstLog = result.telemetryLogs![0];
    expect(firstLog.second).toBe(1);
    expect(firstLog.geoRegion).toBe("US_EAST");
    expect(firstLog.phase).toBe("WARMUP");
    expect(firstLog.logMessage).toContain("[GEO:US_EAST]");
    expect(firstLog.logMessage).toContain("WARMUP");
  });

  it("executes Canary A/B comparison when baselineResult is provided", async () => {
    const generator = new LoadGenerator();

    const baseline = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/checkout",
      concurrency: 20,
      durationSec: 5,
      trafficPattern: "CONSTANT_LOAD",
      mockMode: true,
    });

    const canary = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/checkout",
      concurrency: 20,
      durationSec: 5,
      trafficPattern: "CONSTANT_LOAD",
      mockMode: true,
      baselineResult: baseline,
    });

    expect(canary.canaryComparison).toBeDefined();
    expect(canary.canaryComparison?.baselineRunId).toBe(baseline.id);
    expect(canary.canaryComparison?.canaryRunId).toBe(canary.id);
    expect(["SIGNIFICANT_IMPROVEMENT", "NEUTRAL_STABLE", "REGRESSION_DETECTED"]).toContain(
      canary.canaryComparison?.verdict
    );
  });
});

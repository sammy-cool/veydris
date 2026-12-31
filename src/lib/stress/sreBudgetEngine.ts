import {
  SreErrorBudgetBurn,
  AutoscalingCooldownMetrics,
  CanaryAbComparison,
  StressTestResult,
  GeoRegion,
} from "./types";

export function calculateErrorBudgetBurn(
  targetSla: number,
  totalRequests: number,
  errorCount: number
): SreErrorBudgetBurn {
  if (!Number.isSafeInteger(totalRequests) || totalRequests < 1 ||
      !Number.isSafeInteger(errorCount) || errorCount < 0 || errorCount > totalRequests ||
      !Number.isFinite(targetSla) || targetSla <= 0 || targetSla >= 100) {
    throw new RangeError("Supply a positive request count, a valid error count and a target between 0 and 100 percent.");
  }
  const safeTotal = totalRequests;
  const errorRatePct = Number((100 * errorCount / safeTotal).toPrecision(6)); // e.g. 0.45%
  const allowedErrorRatePct = 100 - targetSla; // e.g. 0.1% for 99.9%
  const rawBurn = (100 * errorCount / safeTotal) / allowedErrorRatePct;
  const burnRateMultiplier = Math.round(rawBurn * 10) / 10;

  let burnSeverity: SreErrorBudgetBurn["burnSeverity"] = "HEALTHY";
  let financialRiskRating: SreErrorBudgetBurn["financialRiskRating"] = "LOW";
  let sloComplianceStatus: SreErrorBudgetBurn["sloComplianceStatus"] = "PASSING";
  // Subtracting a decimal SLA from 100 introduces error near exact thresholds.
  const tolerance = Math.min(1e-9, Number.EPSILON * 100 / allowedErrorRatePct);
  let timeToBudgetExhaustion = Math.abs(rawBurn - 1) <= tolerance ? "30 days" : "> 30 days (Within Budget)";

  if (rawBurn > 14.4 * (1 + tolerance)) {
    burnSeverity = "EXHAUSTED";
    financialRiskRating = "CATASTROPHIC";
    sloComplianceStatus = "BREACHED";
    const minutesLeft = Math.max(1, Math.round((30 * 24 * 60) / rawBurn));
    timeToBudgetExhaustion = `${minutesLeft} minutes (Immediate Threat)`;
  } else if (rawBurn > 3.0 * (1 + tolerance)) {
    burnSeverity = "CRITICAL";
    financialRiskRating = "SEVERE";
    sloComplianceStatus = "AT_RISK";
    const hoursLeft = Math.max(1, Math.round((30 * 24) / rawBurn));
    timeToBudgetExhaustion = `${hoursLeft} hours`;
  } else if (rawBurn > 1.0 * (1 + tolerance)) {
    burnSeverity = "ELEVATED";
    financialRiskRating = "MODERATE";
    sloComplianceStatus = "AT_RISK";
    const daysLeft = Number((30 / rawBurn).toFixed(2));
    timeToBudgetExhaustion = `${daysLeft} days`;
  }

  return {
    targetSla,
    observedErrorRatePct: errorRatePct,
    burnRateMultiplier,
    burnSeverity,
    timeToBudgetExhaustion,
    financialRiskRating,
    sloComplianceStatus,
  };
}

export function calculateAutoscalingCooldown(
  timeline: { second: number; rps: number; p95Latency: number }[]
): AutoscalingCooldownMetrics {
  if (timeline.length < 2) {
    return {
      peakRps: timeline[0]?.rps || 0,
      cooldownRps: timeline[0]?.rps || 0,
      preBurstBaselineLatencyMs: timeline[0]?.p95Latency || 20,
      postBurstRecoveryLatencyMs: timeline[0]?.p95Latency || 20,
      mttrSeconds: 0,
      recoveryStatus: "IMMEDIATE",
      connectionLeakDetected: false,
    };
  }

  const peakRps = Math.max(...timeline.map((t) => t.rps));
  const baselineCount = Math.max(1, Math.floor(timeline.length * 0.3));
  const preBurstSlice = timeline.slice(0, baselineCount);
  const postBurstSlice = timeline.slice(-baselineCount);

  const preBurstBaselineLatencyMs = Math.round(
    preBurstSlice.reduce((sum, t) => sum + t.p95Latency, 0) / preBurstSlice.length
  );
  const postBurstRecoveryLatencyMs = Math.round(
    postBurstSlice.reduce((sum, t) => sum + t.p95Latency, 0) / postBurstSlice.length
  );
  const cooldownRps = Math.round(
    postBurstSlice.reduce((sum, t) => sum + t.rps, 0) / postBurstSlice.length
  );

  const latencyRatio = postBurstRecoveryLatencyMs / Math.max(1, preBurstBaselineLatencyMs);
  const connectionLeakDetected = latencyRatio > 2.0 && postBurstRecoveryLatencyMs > 250;

  let mttrSeconds = 0;
  let recoveryStatus: AutoscalingCooldownMetrics["recoveryStatus"] = "IMMEDIATE";

  if (connectionLeakDetected) {
    recoveryStatus = "RESOURCE_LEAK_SUSPECTED";
    mttrSeconds = timeline.length;
  } else if (latencyRatio > 1.4) {
    recoveryStatus = "DEGRADED";
    mttrSeconds = Math.round(timeline.length * 0.6);
  } else if (latencyRatio > 1.15) {
    recoveryStatus = "ACCEPTABLE";
    mttrSeconds = Math.round(timeline.length * 0.3);
  }

  return {
    peakRps,
    cooldownRps,
    preBurstBaselineLatencyMs,
    postBurstRecoveryLatencyMs,
    mttrSeconds,
    recoveryStatus,
    connectionLeakDetected,
  };
}

export function compareCanaryAbRuns(
  baseline: StressTestResult,
  canary: StressTestResult
): CanaryAbComparison {
  const rpsDelta = Math.round((canary.rps - baseline.rps) * 10) / 10;
  const rpsDeltaPct = Math.round((rpsDelta / Math.max(1, baseline.rps)) * 100);

  const p95DeltaMs = canary.latency.p95 - baseline.latency.p95;
  const p95DeltaPct = Math.round((p95DeltaMs / Math.max(1, baseline.latency.p95)) * 100);

  const baseErrorRate =
    (baseline.statusCodes.serverError5xx + baseline.statusCodes.timeouts) /
    Math.max(1, baseline.totalRequests);
  const canaryErrorRate =
    (canary.statusCodes.serverError5xx + canary.statusCodes.timeouts) /
    Math.max(1, canary.totalRequests);
  const errorRateDeltaPct = Math.round((canaryErrorRate - baseErrorRate) * 1000) / 10;

  const gradeBefore = baseline.diagnostics?.capacityGrade || "B";
  const gradeAfter = canary.diagnostics?.capacityGrade || "B";

  let verdict: CanaryAbComparison["verdict"] = "NEUTRAL_STABLE";
  let summary = "System demonstrated consistent performance between test iterations.";

  if (p95DeltaPct > 25 || errorRateDeltaPct > 2.0) {
    verdict = "REGRESSION_DETECTED";
    summary = `Performance regression identified: P95 latency increased by ${p95DeltaPct}% (${p95DeltaMs > 0 ? "+" : ""}${p95DeltaMs}ms).`;
  } else if (p95DeltaPct < -15 || (rpsDeltaPct > 20 && errorRateDeltaPct <= 0)) {
    verdict = "SIGNIFICANT_IMPROVEMENT";
    summary = `Defensive optimization verified: P95 latency dropped by ${Math.abs(p95DeltaPct)}% with ${rpsDeltaPct > 0 ? "+" : ""}${rpsDeltaPct}% throughput.`;
  }

  return {
    baselineRunId: baseline.id,
    canaryRunId: canary.id,
    baselineTargetUrl: baseline.targetUrl,
    canaryTargetUrl: canary.targetUrl,
    rpsDelta,
    rpsDeltaPct,
    p95DeltaMs,
    p95DeltaPct,
    errorRateDeltaPct,
    gradeBefore,
    gradeAfter,
    verdict,
    summary,
  };
}

export function getGeoLatencyOffset(region: GeoRegion = "GLOBAL_MIX", second: number): number {
  switch (region) {
    case "US_EAST":
      return 22;
    case "EU_WEST":
      return 82;
    case "AP_SOUTH":
      return 152;
    case "GLOBAL_MIX":
    default: {
      const cycle = second % 3;
      if (cycle === 0) return 25;
      if (cycle === 1) return 85;
      return 150;
    }
  }
}

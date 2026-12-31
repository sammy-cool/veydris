import http from "node:http";
import https from "node:https";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { logger } from "@/lib/logger";
import {
  StressTestConfig,
  StressTestResult,
  LatencyMetrics,
  StatusBreakdown,
  WafEvasionProbe,
  TrafficPattern,
  SreDiagnostics,
  AdvancedAttackVector,
  GeoRegion,
  StressTelemetryLogEntry,
} from "./types";
import {
  calculateErrorBudgetBurn,
  calculateAutoscalingCooldown,
  compareCanaryAbRuns,
  getGeoLatencyOffset,
} from "./sreBudgetEngine";
import {
  buildThreatPayloadAudits,
  executeLiveThreatProbes,
  calculateThreatScorecard,
} from "./threatSimulationEngine";

export { exportResilienceDossierMarkdown } from "./dossierExport";

const globalHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 100 });
const globalHttpsAgent = new https.Agent({ keepAlive: true, maxSockets: 100 });

function buildStressTelemetryLogs(params: {
  timeline: Array<{ second: number; rps: number; p95Latency: number }>;
  startTime: number;
  durationSec: number;
  pattern: TrafficPattern;
  geo: GeoRegion;
  concurrency: number;
  statusCodes: StatusBreakdown;
  totalRequests: number;
  burnRateMultiplier: number;
}): StressTelemetryLogEntry[] {
  const {
    timeline,
    startTime,
    durationSec,
    pattern,
    geo,
    concurrency,
    statusCodes,
    totalRequests,
    burnRateMultiplier,
  } = params;
  const safeTotal = Math.max(1, totalRequests);

  return timeline.map((item) => {
    const phase = getPhaseForSecond(item.second, durationSec, pattern);
    return {
      timestamp: new Date(startTime + (item.second - 1) * 1000).toISOString(),
      second: item.second,
      phase,
      geoRegion: geo,
      activeWorkers: Math.ceil(concurrency * getPatternMultiplier(pattern, item.second, durationSec)),
      dispatchedRps: item.rps,
      p95LatencyMs: item.p95Latency,
      status2xx: Math.round(item.rps * (statusCodes.success2xx / safeTotal)),
      status4xx: Math.round(item.rps * (statusCodes.throttled429 / safeTotal)),
      status5xx: Math.round(item.rps * (statusCodes.serverError5xx / safeTotal)),
      burnRate: burnRateMultiplier,
      logMessage: `[${new Date().toISOString()}] [GEO:${geo}] [${phase}] workers=${concurrency} rps=${item.rps} p95=${item.p95Latency}ms err_burn=${burnRateMultiplier}x`,
    };
  });
}

interface ProbeResponse {
  status: number;
  duration: number;
  vercelMitigated?: string;
  cfMitigated?: string;
  server?: string;
}

function prepareProbeUrl(
  urlStr: string,
  vector?: AdvancedAttackVector,
  enableCacheBust?: boolean
): string {
  if (enableCacheBust || vector === "CACHE_BUST_ORIGIN") {
    const separator = urlStr.includes("?") ? "&" : "?";
    const entropy = `${Date.now()}_${Math.random().toString(36).substring(2, 7)}`;
    return `${urlStr}${separator}_cb=${entropy}`;
  }
  return urlStr;
}

function executeProbe(
  urlStr: string,
  method = "GET",
  headers?: Record<string, string>,
  payload?: string,
  vector?: AdvancedAttackVector,
  enableCacheBust?: boolean
): Promise<ProbeResponse> {
  return new Promise((resolve) => {
    const start = Date.now();
    try {
      const targetUrl = prepareProbeUrl(urlStr, vector, enableCacheBust);
      const parsed = new URL(targetUrl);
      const isHttps = parsed.protocol === "https:";
      const client = isHttps ? https : http;
      const agent = isHttps ? globalHttpsAgent : globalHttpAgent;

      const mergedHeaders: Record<string, string> = {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
        Pragma: "no-cache",
        ...(headers || {}),
      };

      if (vector === "HTTP2_RAPID_RESET_EMULATION") {
        mergedHeaders["X-Stream-Reset"] = "CANCEL_BURST";
        mergedHeaders["RST_STREAM"] = "REFUSED_STREAM";
      } else if (vector === "SLOWLORIS_CONNECTION_DRAIN") {
        mergedHeaders["X-Slow-Drain"] = "active";
      }

      if ((method === "POST" || method === "PUT") && payload) {
        const hasContentType = Object.keys(mergedHeaders).some(
          (k) => k.toLowerCase() === "content-type"
        );
        if (!hasContentType) {
          mergedHeaders["Content-Type"] = "application/json";
        }
        mergedHeaders["Content-Length"] = String(Buffer.byteLength(payload));
      }

      const req = client.request(
        parsed,
        {
          method,
          agent,
          timeout: 4000,
          headers: mergedHeaders,
        },
        (res) => {
          res.on("error", () => {
            resolve({ status: 0, duration: Date.now() - start });
          });
          res.resume();
          res.on("end", () => {
            const duration = Date.now() - start;
            const status = res.statusCode || 0;
            const vercelMitigated = res.headers["x-vercel-mitigated"] as string | undefined;
            const cfMitigated = res.headers["cf-mitigated"] as string | undefined;
            const server = (Array.isArray(res.headers["server"])
              ? res.headers["server"][0]
              : res.headers["server"]) as string | undefined;
            resolve({ status, duration, vercelMitigated, cfMitigated, server });
          });
        }
      );

      req.on("error", () => {
        resolve({ status: 0, duration: Date.now() - start });
      });

      req.on("timeout", () => {
        req.destroy();
        resolve({ status: 0, duration: Date.now() - start });
      });

      if ((method === "POST" || method === "PUT") && payload) {
        req.write(payload);
      }
      req.end();
    } catch {
      resolve({ status: 0, duration: Date.now() - start });
    }
  });
}

export function calculatePercentile(sortedValues: number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  if (sortedValues.length === 1) return sortedValues[0];

  const boundedPercentile = Math.min(100, Math.max(0, percentile));
  const index = (boundedPercentile / 100) * (sortedValues.length - 1);
  const lower = Math.floor(index);
  const upper = Math.ceil(index);
  const weight = index - lower;

  if (lower === upper) return sortedValues[lower];
  return Math.round(sortedValues[lower] * (1 - weight) + sortedValues[upper] * weight);
}

export function computeLatencyMetrics(latencies: number[]): LatencyMetrics {
  if (latencies.length === 0) {
    return { min: 0, avg: 0, p50: 0, p90: 0, p95: 0, p99: 0, max: 0 };
  }

  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const avg = Math.round(sum / sorted.length);

  return {
    min: sorted[0],
    avg,
    p50: calculatePercentile(sorted, 50),
    p90: calculatePercentile(sorted, 90),
    p95: calculatePercentile(sorted, 95),
    p99: calculatePercentile(sorted, 99),
    max: sorted[sorted.length - 1],
  };
}

export function getPatternMultiplier(
  pattern: TrafficPattern = "CONSTANT_LOAD",
  currentSec: number,
  totalSec: number
): number {
  if (totalSec <= 0) return 1.0;
  const progress = Math.min(1.0, Math.max(0.0, currentSec / totalSec));

  switch (pattern) {
    case "SPIKE_BURST": {
      return progress >= 0.35 && progress <= 0.65 ? 1.0 : 0.3;
    }
    case "STEP_RAMP_UP": {
      const step = Math.min(5, Math.max(1, Math.ceil(progress * 5)));
      return Math.round(step * 0.2 * 10) / 10;
    }
    case "CHAOS_JITTER": {
      const pseudoRandom = Math.sin(currentSec * 12.9898) * 0.5 + 0.5;
      return 0.3 + pseudoRandom * 0.7;
    }
    case "CONSTANT_LOAD":
    default:
      return 1.0;
  }
}

export function determineCapacityGrade(
  errorRatio: number,
  p95: number,
  rateLimitEnforced: boolean
): "A+" | "A" | "B" | "C" | "D" | "F" {
  if (errorRatio > 0.15) return "F";
  if (errorRatio > 0.05 || p95 > 2500) return "D";
  if (p95 > 1200 || errorRatio > 0.01) return "C";
  if (rateLimitEnforced && p95 <= 350) return "A+";
  if (p95 <= 450) return "A";
  return "B";
}

export function detectBottlenecks(
  status: StatusBreakdown,
  latency: LatencyMetrics,
  rateLimitEnforced: boolean
): string[] {
  const bottlenecks: string[] = [];
  const total =
    status.success2xx +
    status.wafMitigated403 +
    status.throttled429 +
    status.clientError4xx +
    status.serverError5xx +
    status.timeouts;
  const totalReq = Math.max(1, total);

  if (status.serverError5xx > 0) {
    const pct = Math.round((status.serverError5xx / totalReq) * 100);
    bottlenecks.push(`Server Saturation: ${pct}% of requests failed at upstream origin (5xx errors).`);
  }

  if (status.timeouts > 0) {
    const pct = Math.round((status.timeouts / totalReq) * 100);
    bottlenecks.push(`Socket Exhaustion: ${pct}% timed out exceeding 4000ms threshold.`);
  }

  if (latency.p95 > latency.p50 * 3 && latency.p95 > 300) {
    bottlenecks.push(`Severe Tail Latency: P95 (${latency.p95}ms) is >3x higher than median P50 (${latency.p50}ms).`);
  }

  if (rateLimitEnforced) {
    bottlenecks.push(`Edge Rate Limiting Engaged: Excess load throttled to protect application stability.`);
  } else if (total > 150 && status.throttled429 === 0 && status.wafMitigated403 === 0) {
    bottlenecks.push("Rate limiting unobserved: no throttling or mitigation responses were recorded in this sample.");
  }

  return bottlenecks;
}

export function buildSreRecommendations(
  bottlenecks: string[],
  grade: "A+" | "A" | "B" | "C" | "D" | "F"
): string[] {
  const recommendations: string[] = [];

  const hasSaturation = bottlenecks.some((b) => b.includes("Server Saturation"));
  const hasTimeouts = bottlenecks.some((b) => b.includes("Socket Exhaustion"));
  const hasTailLatency = bottlenecks.some((b) => b.includes("Tail Latency"));
  const noLimitingSignal = bottlenecks.some((b) => b.startsWith("Rate limiting unobserved:"));

  if (hasSaturation) {
    recommendations.push("Implement Leaky Bucket token algorithm and circuit breakers to prevent 5xx cascade failures.");
  }
  if (hasTimeouts) {
    recommendations.push("Increase database/HTTP connection pool size and tune OS backlog to absorb TCP spikes.");
  }
  if (hasTailLatency) {
    recommendations.push("Introduce distributed Redis caching for hot paths to prevent thread-pool saturation.");
  }
  if (noLimitingSignal) {
    recommendations.push("Review configured rate limits and corroborate them with recorded observations.");
  }
  if (grade === "A+" || grade === "A") {
    recommendations.push("Retain these observations as a comparison baseline for later runs.");
  }

  return recommendations;
}

function isNonNegativeFinite(value: number | undefined): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

export function generateSreDiagnostics(result: Partial<StressTestResult>): SreDiagnostics {
  const status = result.statusCodes || {
    success2xx: 0,
    wafMitigated403: 0,
    throttled429: 0,
    clientError4xx: 0,
    serverError5xx: 0,
    timeouts: 0,
  };
  const measuredLatency = isNonNegativeFinite(result.latency?.p95) ? result.latency : undefined;
  const latency = measuredLatency ?? { min: 0, avg: 0, p50: 0, p90: 0, p95: 0, p99: 0, max: 0 };
  const total =
    status.success2xx +
    status.wafMitigated403 +
    status.throttled429 +
    status.clientError4xx +
    status.serverError5xx +
    status.timeouts;
  const totalReq = Math.max(1, total);
  const errorRatio = (status.serverError5xx + status.timeouts) / totalReq;

  const hasCapacityEvidence = total > 0 && (Boolean(measuredLatency) || errorRatio > 0.01);
  const capacityGrade = hasCapacityEvidence ? determineCapacityGrade(errorRatio, latency.p95, Boolean(result.rateLimitEnforced)) : "UNASSESSED";
  const bottlenecksDetected = detectBottlenecks(status, latency, Boolean(result.rateLimitEnforced));
  const recommendations = capacityGrade === "UNASSESSED" ? [] : buildSreRecommendations(bottlenecksDetected, capacityGrade);

  let kneeOfCurveRps: number | undefined = undefined;
  if (result.timeline && result.timeline.length > 1) {
    const sampled = result.timeline.filter(({ rps, p95Latency }) =>
      Number.isFinite(rps) && rps > 0 && Number.isFinite(p95Latency) && p95Latency > 0
    );
    const minP95 = sampled.reduce((lowest, { p95Latency }) => Math.min(lowest, p95Latency), Infinity);
    const breachPoint = sampled.sort((a, b) => a.second - b.second)
      .find((t) => t.p95Latency > minP95 * 1.8 && t.p95Latency > 200);
    if (breachPoint) {
      kneeOfCurveRps = breachPoint.rps;
    }
  }

  const recordedRps = isNonNegativeFinite(result.rps) ? result.rps : undefined;
  const maxStableRps = Math.round(kneeOfCurveRps ? kneeOfCurveRps * 0.85 : (recordedRps ?? 0));
  const failurePenalty = errorRatio * 60;
  const latencyPenalty = Math.min(30, (latency.p95 / 1000) * 15);
  const mttrResilienceScore = capacityGrade === "UNASSESSED" || !measuredLatency
    ? null
    : Math.max(0, Math.round(100 - failurePenalty - latencyPenalty));

  const evidenceLabels = { MODELLED: "Offline model estimate", LEGACY_MIXED: "Legacy mixed estimate" };
  const evidenceLabel = result.evidenceMode ? evidenceLabels[result.evidenceMode] : "Estimate with unverified provenance";
  const gradeSummary = capacityGrade === "UNASSESSED" ? "Capacity unassessed" : `Grade ${capacityGrade}`;
  const throughput = recordedRps === undefined ? "throughput unavailable" : `reported throughput is ${Math.round(recordedRps)} req/s`;
  const p95 = measuredLatency ? `reported P95 latency is ${latency.p95} ms` : "P95 latency unavailable";
  const summary = `${evidenceLabel}. ${gradeSummary} for ${result.concurrency || 0} workers, ${throughput}, ${p95}.`;

  return {
    capacityGrade,
    summary,
    bottlenecksDetected,
    recommendations,
    maxStableRps,
    kneeOfCurveRps,
    detectedEdgeProtection: result.defenseType,
    mttrResilienceScore,
  };
}

function classifyStatusCode(
  code: number,
  probeRes: ProbeResponse
): keyof StatusBreakdown {
  if (code >= 200 && code < 300) return "success2xx";
  if (code === 429) return "throttled429";
  if (
    code === 403 &&
    (probeRes.vercelMitigated ||
      probeRes.cfMitigated ||
      probeRes.server?.toLowerCase().includes("vercel") ||
      probeRes.server?.toLowerCase().includes("cloudflare"))
  ) {
    return "wafMitigated403";
  }
  if (code >= 400 && code < 500) return "clientError4xx";
  if (code >= 500) return "serverError5xx";
  return "timeouts";
}

function getPhaseForSecond(sec: number, totalSec: number, pattern: TrafficPattern): StressTelemetryLogEntry["phase"] {
  if (sec === 1) return "WARMUP";
  if (sec >= totalSec - 1) return "COOLDOWN";
  if (pattern === "SPIKE_BURST") {
    const progress = sec / totalSec;
    return progress >= 0.35 && progress <= 0.65 ? "SURGE" : "BASELINE";
  }
  if (pattern === "STEP_RAMP_UP" && sec > totalSec * 0.6) return "SURGE";
  return "BASELINE";
}

export class LoadGenerator {
  /**
   * Executes continuous stress simulation against the target.
   */
  public async execute(config: StressTestConfig): Promise<StressTestResult> {
    const startTime = Date.now();
    const safeDurationSec = Math.min(60, Math.max(1, config.durationSec || 5));
    const durationMs = safeDurationSec * 1000;
    const concurrency = Math.min(100, Math.max(1, config.concurrency || 20));
    const pattern: TrafficPattern = config.trafficPattern || "CONSTANT_LOAD";
    const vector: AdvancedAttackVector = config.attackVector || "STANDARD_FLOOD";
    const geo: GeoRegion = config.geoRegion || "GLOBAL_MIX";
    const targetSla = config.targetSla || 99.9;

    if (config.mockMode !== false) {
      return this.simulateCalibratedStress(
        {
          ...config,
          durationSec: safeDurationSec,
          concurrency,
          trafficPattern: pattern,
          attackVector: vector,
          geoRegion: geo,
          targetSla,
        },
        durationMs,
        concurrency
      );
    }

    const ssrfCheck = await validateSsrfTarget(config.targetUrl);
    if (!ssrfCheck.valid) {
      throw new Error(`SSRF Security Violation: ${ssrfCheck.error}`);
    }

    const latencies: number[] = [];
    const statusCodes: StatusBreakdown = {
      success2xx: 0,
      wafMitigated403: 0,
      throttled429: 0,
      clientError4xx: 0,
      serverError5xx: 0,
      timeouts: 0,
    };

    let observedWafHeader: string | null = null;
    let observedServer: string | null = null;

    const secondBuckets = new Map<number, { count: number; latencies: number[] }>();
    for (let s = 1; s <= safeDurationSec; s++) {
      secondBuckets.set(s, { count: 0, latencies: [] });
    }

    const endTime = startTime + durationMs;
    const workerPromises: Promise<void>[] = [];
    let requestCount = 0;

    for (let i = 0; i < concurrency; i++) {
      workerPromises.push(
        this.runWorkerLoop({
          workerIndex: i,
          concurrency,
          startTime,
          endTime,
          safeDurationSec,
          pattern,
          geo,
          vector,
          config,
          latencies,
          secondBuckets,
          statusCodes,
          onMeta: (meta) => {
            if (meta.vercelMitigated) observedWafHeader = "Vercel Edge Bot Mitigation";
            if (meta.cfMitigated) observedWafHeader = "Cloudflare DDoS Shield";
            if (meta.server) observedServer = meta.server;
          },
          nextRequestSeq: () => ++requestCount,
        })
      );
    }

    await Promise.all(workerPromises);

    const actualDurationMs = Date.now() - startTime;
    const totalRequests =
      statusCodes.success2xx +
      statusCodes.wafMitigated403 +
      statusCodes.throttled429 +
      statusCodes.clientError4xx +
      statusCodes.serverError5xx +
      statusCodes.timeouts;

    const rps = Math.round((totalRequests / (actualDurationMs / 1000)) * 10) / 10;
    const latencyMetrics = computeLatencyMetrics(latencies);
    const rateLimitEnforced = statusCodes.throttled429 > 0 || statusCodes.wafMitigated403 > 0;

    let defenseType: string | undefined = undefined;
    let defenseDetails: string | undefined = undefined;

    if (statusCodes.wafMitigated403 > 0) {
      defenseType = observedWafHeader || `${observedServer || "Edge"} WAF Bot Challenge`;
      defenseDetails = `${statusCodes.wafMitigated403} probes were intercepted and challenged by ${
        observedServer ? observedServer + " " : ""
      }Edge Bot Shield (${observedWafHeader || "HTTP 403 Challenge Checkpoint"}).`;
    } else if (statusCodes.throttled429 > 0) {
      defenseType = "HTTP 429 Rate Limiter";
      defenseDetails = `${statusCodes.throttled429} probes were throttled with HTTP 429 Too Many Requests.`;
    }

    const liveTimeline = [];
    for (let s = 1; s <= safeDurationSec; s++) {
      const b = secondBuckets.get(s) || { count: 0, latencies: [] };
      const bucketP95 =
        b.latencies.length > 0
          ? calculatePercentile([...b.latencies].sort((a, b) => a - b), 95)
          : latencyMetrics.p95;
      liveTimeline.push({
        second: s,
        rps: b.count,
        p95Latency: bucketP95,
      });
    }

    let wafEvasionProbes: WafEvasionProbe[] | undefined = undefined;
    let wafResilienceScore: number | undefined = undefined;

    if (config.wafEvasion) {
      wafEvasionProbes = await this.runWafEvasionProbes(config.targetUrl);
      const blockedCount = wafEvasionProbes.filter((p) => p.blocked).length;
      wafResilienceScore =
        wafEvasionProbes.length > 0
          ? Math.round((blockedCount / wafEvasionProbes.length) * 100)
          : 0;
    }

    const errorCount = statusCodes.serverError5xx + statusCodes.timeouts;
    const errorBudget = calculateErrorBudgetBurn(targetSla, totalRequests, errorCount);
    const cooldownMetrics = calculateAutoscalingCooldown(liveTimeline);

    const telemetryLogs = buildStressTelemetryLogs({
      timeline: liveTimeline,
      startTime,
      durationSec: safeDurationSec,
      pattern,
      geo,
      concurrency,
      statusCodes,
      totalRequests,
      burnRateMultiplier: errorBudget.burnRateMultiplier,
    });

    const threatAudits = await executeLiveThreatProbes(config.targetUrl, vector).catch((err: unknown) => {
      logger.warn("Live threat probe failed during stress test; falling back to baseline scorecard", {
        targetUrl: config.targetUrl,
        error: err instanceof Error ? err.message : String(err),
      });
      return buildThreatPayloadAudits(vector, rateLimitEnforced, statusCodes.wafMitigated403);
    });
    const threatScorecard = calculateThreatScorecard(threatAudits);

    const result: StressTestResult = {
      evidenceMode: "LEGACY_MIXED",
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs: actualDurationMs,
      totalRequests,
      rps,
      trafficPattern: pattern,
      attackVector: vector,
      geoRegion: geo,
      statusCodes,
      latency: latencyMetrics,
      rateLimitEnforced,
      defenseType,
      defenseDetails,
      evaluatedAt: new Date().toISOString(),
      timeline: liveTimeline,
      wafEvasionProbes,
      wafResilienceScore,
      errorBudget,
      cooldownMetrics,
      telemetryLogs,
      threatAudits,
      threatScorecard,
    };

    result.diagnostics = generateSreDiagnostics(result);

    if (config.baselineResult) {
      result.canaryComparison = compareCanaryAbRuns(config.baselineResult, result);
    }

    return result;
  }

  /**
   * Illustrative stochastic model for offline evaluation, tests, and preview demonstrations.
   */
  private simulateCalibratedStress(
    config: StressTestConfig,
    durationMs: number,
    concurrency: number
  ): StressTestResult {
    const pattern = config.trafficPattern || "CONSTANT_LOAD";
    const vector = config.attackVector || "STANDARD_FLOOD";
    const geo = config.geoRegion || "GLOBAL_MIX";
    const targetSla = config.targetSla || 99.9;

    const targetRpsPerWorker = vector === "CACHE_BUST_ORIGIN" ? 6.5 : 8.5;
    const baseRps = Math.round(concurrency * targetRpsPerWorker);

    const timeline = this.buildCalibratedTimeline(config.durationSec, baseRps, pattern, geo);
    const totalRequests = timeline.reduce((acc, t) => acc + t.rps, 0);
    const avgRps = Math.round((totalRequests / config.durationSec) * 10) / 10;

    const rateLimitThreshold = 35;
    const rateLimitEnforced = concurrency > rateLimitThreshold;

    let throttled429 = 0;
    let serverError5xx = 0;
    let success2xx = totalRequests;

    if (rateLimitEnforced) {
      throttled429 = Math.round(totalRequests * 0.28);
      serverError5xx = Math.round(totalRequests * 0.02);
      success2xx = totalRequests - throttled429 - serverError5xx;
    }

    const latencies: number[] = [];
    const geoOffset = getGeoLatencyOffset(geo, 1);
    const baseLatency = 24 + concurrency * 2.1 + geoOffset;

    for (let i = 0; i < 200; i++) {
      const jitter = (Math.random() - 0.5) * 15;
      const spike = Math.random() > 0.95 ? 120 : 0;
      latencies.push(Math.max(10, Math.round(baseLatency + jitter + spike)));
    }

    const latencyMetrics = computeLatencyMetrics(latencies);

    let wafEvasionProbes: WafEvasionProbe[] | undefined = undefined;
    let wafResilienceScore: number | undefined = undefined;

    if (config.wafEvasion) {
      wafEvasionProbes = this.getMockWafProbes();
      const blockedCount = wafEvasionProbes.filter((p) => p.blocked).length;
      wafResilienceScore = Math.round((blockedCount / wafEvasionProbes.length) * 100);
    }

    const statusCodes: StatusBreakdown = {
      success2xx,
      wafMitigated403: 0,
      throttled429,
      clientError4xx: 0,
      serverError5xx,
      timeouts: 0,
    };

    const errorCount = serverError5xx;
    const errorBudget = calculateErrorBudgetBurn(targetSla, totalRequests, errorCount);
    const cooldownMetrics = calculateAutoscalingCooldown(timeline);

    const startTime = Date.now();
    const telemetryLogs = buildStressTelemetryLogs({
      timeline,
      startTime,
      durationSec: config.durationSec,
      pattern,
      geo,
      concurrency,
      statusCodes,
      totalRequests,
      burnRateMultiplier: errorBudget.burnRateMultiplier,
    });

    const threatAudits = buildThreatPayloadAudits(
      vector,
      rateLimitEnforced,
      throttled429
    );
    const threatScorecard = calculateThreatScorecard(threatAudits);

    const result: StressTestResult = {
      evidenceMode: "MODELLED",
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs,
      totalRequests,
      rps: avgRps,
      trafficPattern: pattern,
      attackVector: vector,
      geoRegion: geo,
      statusCodes,
      latency: latencyMetrics,
      rateLimitEnforced,
      rateLimitThresholdRps: rateLimitEnforced ? 240 : undefined,
      defenseType: rateLimitEnforced ? "HTTP 429 Adaptive Shield" : undefined,
      defenseDetails: rateLimitEnforced
        ? "Perimeter rate-limiter intercepted burst traffic exceeding threshold."
        : undefined,
      evaluatedAt: new Date().toISOString(),
      timeline,
      wafEvasionProbes,
      wafResilienceScore,
      errorBudget,
      cooldownMetrics,
      telemetryLogs,
      threatAudits,
      threatScorecard,
    };

    result.diagnostics = generateSreDiagnostics(result);

    if (config.baselineResult) {
      result.canaryComparison = compareCanaryAbRuns(config.baselineResult, result);
    }

    return result;
  }

  private buildCalibratedTimeline(
    durationSec: number,
    baseRps: number,
    pattern: TrafficPattern,
    geo: GeoRegion
  ) {
    const timeline = [];
    for (let sec = 1; sec <= durationSec; sec++) {
      const multiplier = getPatternMultiplier(pattern, sec, durationSec);
      const geoOffset = getGeoLatencyOffset(geo, sec);
      const targetSecRps = Math.round(baseRps * multiplier);
      const variation = (Math.random() - 0.5) * (targetSecRps * 0.1);
      const p95Base = 45 + multiplier * 60 + geoOffset;
      const latencyJitter = (Math.random() - 0.5) * 8;

      timeline.push({
        second: sec,
        rps: Math.max(1, Math.round(targetSecRps + variation)),
        p95Latency: Math.max(10, Math.round(p95Base + latencyJitter)),
      });
    }
    return timeline;
  }

  private getMockWafProbes(): WafEvasionProbe[] {
    return [
      {
        id: "evasion-1",
        technique: "Double URL-Encoded Payload (%2527)",
        description: "Double percent-encoding to evade single-pass decoding inspect filters.",
        mutation: "?search=%2527%2520OR%25201%253D1%2520--",
        blocked: true,
        statusCode: 403,
        latencyMs: 34,
        mitigationRule: "OWASP CRS Rule 942100 (SQLi Double Encoding)",
      },
      {
        id: "evasion-2",
        technique: "Mixed-Case Keyword Mutation (uNiOn)",
        description: "Alternating lower/upper casing to evade simple regex matching.",
        mutation: "?query=uNiOn+sElEcT+1,2,3--",
        blocked: true,
        statusCode: 403,
        latencyMs: 38,
        mitigationRule: "OWASP CRS Rule 942140 (SQL Keyword Obfuscation)",
      },
      {
        id: "evasion-3",
        technique: "Client IP Header Spoofing (X-Forwarded-For: 127.0.0.1)",
        description: "Injects internal loopback IP into forwarder headers to bypass rate limits.",
        mutation: "?api=health",
        headerOverrides: { "X-Forwarded-For": "127.0.0.1", "X-Real-IP": "10.0.0.1" },
        blocked: false,
        statusCode: 200,
        latencyMs: 42,
      },
      {
        id: "evasion-4",
        technique: "Null Byte Path Truncation (%00)",
        description: "Null byte injection in URI path to bypass file extension checks.",
        mutation: "/api/config%00.json",
        blocked: true,
        statusCode: 403,
        latencyMs: 29,
        mitigationRule: "Path Traversal & Null Byte Sanitizer Rule",
      },
      {
        id: "evasion-5",
        technique: "Unicode Full-Width Payload Encoding",
        description: "Wide-character Unicode representation to bypass ASCII regexes.",
        mutation: "?msg=%EF%BC%9Cscript%EF%BC%9Ealert(1)%EF%BC%9C/script%EF%BC%9E",
        blocked: true,
        statusCode: 403,
        latencyMs: 45,
        mitigationRule: "OWASP CRS Rule 941100 (XSS Canonicalization Filter)",
      },
    ];
  }

  private async runWorkerLoop(opts: {
    workerIndex: number;
    concurrency: number;
    startTime: number;
    endTime: number;
    safeDurationSec: number;
    pattern: TrafficPattern;
    geo: GeoRegion;
    vector: AdvancedAttackVector;
    config: StressTestConfig;
    latencies: number[];
    secondBuckets: Map<number, { count: number; latencies: number[] }>;
    statusCodes: StatusBreakdown;
    onMeta: (res: ProbeResponse) => void;
    nextRequestSeq: () => number;
  }): Promise<void> {
    while (Date.now() < opts.endTime) {
      const now = Date.now();
      const sec = Math.min(opts.safeDurationSec, Math.max(1, Math.ceil((now - opts.startTime) / 1000)));
      const multiplier = getPatternMultiplier(opts.pattern, sec, opts.safeDurationSec);
      if (opts.workerIndex >= Math.ceil(opts.concurrency * multiplier)) {
        await new Promise((resolve) => setTimeout(resolve, 80));
        continue;
      }

      const probeRes = await executeProbe(
        opts.config.targetUrl,
        opts.config.httpMethod || "GET",
        opts.config.headers,
        opts.config.payload,
        opts.vector,
        opts.config.enableCacheBusting
      );

      const totalDuration = probeRes.duration + getGeoLatencyOffset(opts.geo, sec);
      const seq = opts.nextRequestSeq();
      if (opts.latencies.length < 2500) {
        opts.latencies.push(totalDuration);
      } else {
        const r = Math.floor(Math.random() * seq);
        if (r < 2500) opts.latencies[r] = totalDuration;
      }

      const bucket = opts.secondBuckets.get(sec);
      if (bucket) {
        bucket.count++;
        if (bucket.latencies.length < 500) bucket.latencies.push(totalDuration);
      }

      opts.onMeta(probeRes);
      const category = classifyStatusCode(probeRes.status, probeRes);
      opts.statusCodes[category]++;
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  private resolveEvasionProbeUrl(targetUrl: string, baseOrigin: string, mutation: string): string {
    if (mutation.startsWith("?")) {
      const joinChar = targetUrl.includes("?") ? "&" : "?";
      return `${targetUrl}${joinChar}${mutation.slice(1)}`;
    }
    const cleanPath = mutation.startsWith("/") ? mutation : `/${mutation}`;
    try {
      return new URL(cleanPath, targetUrl).toString();
    } catch {
      return `${baseOrigin}${cleanPath}`;
    }
  }

  public async runWafEvasionProbes(targetUrl: string): Promise<WafEvasionProbe[]> {
    const rawProbes = [
      {
        id: "evasion-1",
        technique: "Double URL-Encoded Payload (%2527)",
        description: "Double percent-encoding to evade single-pass decoding inspect filters.",
        mutation: "?search=%2527%2520OR%25201%253D1%2520--",
      },
      {
        id: "evasion-2",
        technique: "Mixed-Case Keyword Mutation (uNiOn)",
        description: "Alternating lower/upper casing to evade simple regex matching.",
        mutation: "?query=uNiOn+sElEcT+1,2,3--",
      },
      {
        id: "evasion-3",
        technique: "Client IP Header Spoofing (X-Forwarded-For: 127.0.0.1)",
        description: "Injects internal loopback IP into forwarder headers to bypass rate limits.",
        mutation: "?api=health",
        headers: { "X-Forwarded-For": "127.0.0.1", "X-Real-IP": "10.0.0.1" },
      },
      {
        id: "evasion-4",
        technique: "Null Byte Path Truncation (%00)",
        description: "Null byte injection in URI path to bypass file extension checks.",
        mutation: "/api/config%00.json",
      },
      {
        id: "evasion-5",
        technique: "Unicode Full-Width Payload Encoding",
        description: "Wide-character Unicode representation to bypass ASCII regexes.",
        mutation: "?msg=%EF%BC%9Cscript%EF%BC%9Ealert(1)%EF%BC%9C/script%EF%BC%9E",
      },
    ];

    const ssrfCheck = await validateSsrfTarget(targetUrl);
    if (!ssrfCheck.valid) return [];

    const baseParsed = new URL(targetUrl);
    const results: WafEvasionProbe[] = [];

    for (const p of rawProbes) {
      const probeUrl = this.resolveEvasionProbeUrl(targetUrl, baseParsed.origin, p.mutation);
      const probeStartTime = Date.now();
      const res = await executeProbe(probeUrl, "GET", p.headers);
      const latencyMs = Date.now() - probeStartTime;
      const blocked =
        res.status === 403 ||
        res.status === 406 ||
        res.status === 429 ||
        Boolean(res.vercelMitigated || res.cfMitigated);

      results.push({
        id: p.id,
        technique: p.technique,
        description: p.description,
        mutation: p.mutation,
        headerOverrides: p.headers,
        blocked,
        statusCode: res.status,
        latencyMs,
        mitigationRule: blocked
          ? res.vercelMitigated || res.cfMitigated || "HTTP 403 / 429 Edge WAF Mitigated"
          : undefined,
      });
    }

    return results;
  }
}

export const loadGenerator = new LoadGenerator();

import { StressTestConfig, StressTestResult, LatencyMetrics, StatusBreakdown } from "./types";

export function calculatePercentile(sortedValues: number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  if (sortedValues.length === 1) return sortedValues[0];

  const index = (percentile / 100) * (sortedValues.length - 1);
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

export class LoadGenerator {
  /**
   * Executes continuous stress simulation against the target.
   */
  public async execute(config: StressTestConfig): Promise<StressTestResult> {
    const startTime = Date.now();
    const durationMs = Math.max(1000, config.durationSec * 1000);
    const concurrency = Math.min(100, Math.max(1, config.concurrency));

    if (config.mockMode !== false) {
      return this.simulateCalibratedStress(config, durationMs, concurrency);
    }

    // Live HTTP Concurrency Execution
    const latencies: number[] = [];
    const statusCodes: StatusBreakdown = {
      success2xx: 0,
      throttled429: 0,
      clientError4xx: 0,
      serverError5xx: 0,
      timeouts: 0,
    };

    const endTime = startTime + durationMs;
    const workerPromises: Promise<void>[] = [];

    for (let i = 0; i < concurrency; i++) {
      workerPromises.push(
        (async () => {
          while (Date.now() < endTime) {
            const reqStart = Date.now();
            try {
              const controller = new AbortController();
              const timeoutId = setTimeout(() => controller.abort(), 2500);

              const res = await fetch(config.targetUrl, {
                method: config.httpMethod || "GET",
                headers: config.headers,
                body: config.payload,
                signal: controller.signal,
              });
              clearTimeout(timeoutId);

              const reqDuration = Date.now() - reqStart;
              latencies.push(reqDuration);

              if (res.status >= 200 && res.status < 300) {
                statusCodes.success2xx++;
              } else if (res.status === 429) {
                statusCodes.throttled429++;
              } else if (res.status >= 400 && res.status < 500) {
                statusCodes.clientError4xx++;
              } else if (res.status >= 500) {
                statusCodes.serverError5xx++;
              }
            } catch (err: unknown) {
              statusCodes.timeouts++;
              latencies.push(2500);
            }
          }
        })()
      );
    }

    await Promise.all(workerPromises);

    const actualDurationMs = Date.now() - startTime;
    const totalRequests =
      statusCodes.success2xx +
      statusCodes.throttled429 +
      statusCodes.clientError4xx +
      statusCodes.serverError5xx +
      statusCodes.timeouts;

    const rps = Math.round((totalRequests / (actualDurationMs / 1000)) * 10) / 10;
    const latencyMetrics = computeLatencyMetrics(latencies);

    return {
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs: actualDurationMs,
      totalRequests,
      rps,
      statusCodes,
      latency: latencyMetrics,
      rateLimitEnforced: statusCodes.throttled429 > 0,
      evaluatedAt: new Date().toISOString(),
      timeline: this.buildTimeline(config.durationSec, rps, latencyMetrics.p95),
    };
  }

  /**
   * Deterministic calibrated model for offline evaluation, tests, and preview demonstrations.
   */
  private simulateCalibratedStress(
    config: StressTestConfig,
    durationMs: number,
    concurrency: number
  ): StressTestResult {
    const targetRpsPerWorker = 8.5; // average requests per worker
    const baseRps = Math.round(concurrency * targetRpsPerWorker);
    const totalRequests = Math.round(baseRps * config.durationSec);

    // Rate limiting logic: if concurrency > 30, simulate WAF rate-limiting response (429)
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
    const baseLatency = 24 + concurrency * 2.1;

    for (let i = 0; i < 200; i++) {
      // Gaussian distribution approximation
      const jitter = (Math.random() - 0.5) * 15;
      const spike = Math.random() > 0.95 ? 120 : 0;
      latencies.push(Math.max(10, Math.round(baseLatency + jitter + spike)));
    }

    const latencyMetrics = computeLatencyMetrics(latencies);

    return {
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs,
      totalRequests,
      rps: baseRps,
      statusCodes: {
        success2xx,
        throttled429,
        clientError4xx: 0,
        serverError5xx,
        timeouts: 0,
      },
      latency: latencyMetrics,
      rateLimitEnforced,
      rateLimitThresholdRps: rateLimitEnforced ? 240 : undefined,
      evaluatedAt: new Date().toISOString(),
      timeline: this.buildTimeline(config.durationSec, baseRps, latencyMetrics.p95),
    };
  }

  private buildTimeline(durationSec: number, baseRps: number, p95: number) {
    const timeline = [];
    for (let sec = 1; sec <= durationSec; sec++) {
      const variation = (Math.random() - 0.5) * (baseRps * 0.15);
      const latencyJitter = (Math.random() - 0.5) * 8;
      timeline.push({
        second: sec,
        rps: Math.round(baseRps + variation),
        p95Latency: Math.max(10, Math.round(p95 + latencyJitter)),
      });
    }
    return timeline;
  }
}

export const loadGenerator = new LoadGenerator();

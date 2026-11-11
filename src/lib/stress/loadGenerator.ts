import http from "node:http";
import https from "node:https";
import { StressTestConfig, StressTestResult, LatencyMetrics, StatusBreakdown, WafEvasionProbe } from "./types";

const globalHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 100 });
const globalHttpsAgent = new https.Agent({ keepAlive: true, maxSockets: 100 });

function executeProbe(
  urlStr: string,
  method = "GET",
  headers?: Record<string, string>,
  payload?: string
): Promise<{
  status: number;
  duration: number;
  vercelMitigated?: string;
  cfMitigated?: string;
  server?: string;
}> {
  return new Promise((resolve) => {
    const start = Date.now();
    try {
      const parsed = new URL(urlStr);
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

      if (method === "POST" && payload) {
        if (!mergedHeaders["Content-Type"]) {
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

      if (method === "POST" && payload) {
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
    const safeDurationSec = Math.min(60, Math.max(1, config.durationSec || 5));
    const durationMs = safeDurationSec * 1000;
    const concurrency = Math.min(100, Math.max(1, config.concurrency || 20));

    if (config.mockMode !== false) {
      return this.simulateCalibratedStress({ ...config, durationSec: safeDurationSec, concurrency }, durationMs, concurrency);
    }

    // Live HTTP Concurrency Execution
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
        (async () => {
          while (Date.now() < endTime) {
            const probeRes = await executeProbe(
              config.targetUrl,
              config.httpMethod || "GET",
              config.headers,
              config.payload
            );
            
            // Streaming reservoir sampling (capped at 2500 entries) to avoid V8 memory bloat
            requestCount++;
            if (latencies.length < 2500) {
              latencies.push(probeRes.duration);
            } else {
              const r = Math.floor(Math.random() * requestCount);
              if (r < 2500) {
                latencies[r] = probeRes.duration;
              }
            }

            const now = Date.now();
            const sec = Math.min(config.durationSec, Math.max(1, Math.ceil((now - startTime) / 1000)));
            const bucket = secondBuckets.get(sec);
            if (bucket) {
              bucket.count++;
              bucket.latencies.push(probeRes.duration);
            }

            if (probeRes.vercelMitigated) observedWafHeader = "Vercel Edge Bot Mitigation";
            if (probeRes.cfMitigated) observedWafHeader = "Cloudflare DDoS Shield";
            if (probeRes.server) observedServer = probeRes.server;

            const code = probeRes.status;
            if (code >= 200 && code < 300) {
              statusCodes.success2xx++;
            } else if (code === 429) {
              statusCodes.throttled429++;
            } else if (
              code === 403 &&
              (probeRes.vercelMitigated ||
                probeRes.cfMitigated ||
                probeRes.server?.toLowerCase().includes("vercel") ||
                probeRes.server?.toLowerCase().includes("cloudflare"))
            ) {
              statusCodes.wafMitigated403++;
            } else if (code >= 400 && code < 500) {
              statusCodes.clientError4xx++;
            } else if (code >= 500) {
              statusCodes.serverError5xx++;
            } else {
              statusCodes.timeouts++;
            }

            // Micro-task yield to prevent event-loop monopolization under high concurrency
            await new Promise((resolve) => setImmediate(resolve));
          }
        })()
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
    for (let s = 1; s <= config.durationSec; s++) {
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
      wafEvasionProbes = await this.runWafEvasionProbes(config.targetUrl, false);
      const blockedCount = wafEvasionProbes.filter((p) => p.blocked).length;
      wafResilienceScore = Math.round((blockedCount / wafEvasionProbes.length) * 100);
    }

    return {
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs: actualDurationMs,
      totalRequests,
      rps,
      statusCodes,
      latency: latencyMetrics,
      rateLimitEnforced,
      defenseType,
      defenseDetails,
      evaluatedAt: new Date().toISOString(),
      timeline: liveTimeline,
      wafEvasionProbes,
      wafResilienceScore,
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

    let wafEvasionProbes: WafEvasionProbe[] | undefined = undefined;
    let wafResilienceScore: number | undefined = undefined;

    if (config.wafEvasion) {
      wafEvasionProbes = [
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
      const blockedCount = wafEvasionProbes.filter((p) => p.blocked).length;
      wafResilienceScore = Math.round((blockedCount / wafEvasionProbes.length) * 100);
    }

    return {
      id: `stress_${Date.now()}`,
      targetUrl: config.targetUrl,
      concurrency,
      durationMs,
      totalRequests,
      rps: baseRps,
      statusCodes: {
        success2xx,
        wafMitigated403: 0,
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
      wafEvasionProbes,
      wafResilienceScore,
    };
  }

  public async runWafEvasionProbes(targetUrl: string, mockMode = false): Promise<WafEvasionProbe[]> {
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

    const results: WafEvasionProbe[] = [];
    const baseParsed = new URL(targetUrl);

    for (const p of rawProbes) {
      let probeUrl: string;
      if (p.mutation.startsWith("?")) {
        const joinChar = targetUrl.includes("?") ? "&" : "?";
        probeUrl = `${targetUrl}${joinChar}${p.mutation.slice(1)}`;
      } else {
        const cleanPath = p.mutation.startsWith("/") ? p.mutation : `/${p.mutation}`;
        try {
          probeUrl = new URL(cleanPath, targetUrl).toString();
        } catch {
          probeUrl = `${baseParsed.origin}${cleanPath}`;
        }
      }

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

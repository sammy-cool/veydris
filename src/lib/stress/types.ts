export type TrafficPattern =
  | "CONSTANT_LOAD"
  | "SPIKE_BURST"
  | "STEP_RAMP_UP"
  | "CHAOS_JITTER";

export interface SreDiagnostics {
  capacityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  summary: string;
  bottlenecksDetected: string[];
  recommendations: string[];
  maxStableRps: number;
  kneeOfCurveRps?: number;
  detectedEdgeProtection?: string;
  mttrResilienceScore: number; // 0 to 100
}

export interface WafEvasionProbe {
  id: string;
  technique: string;
  description: string;
  mutation: string;
  headerOverrides?: Record<string, string>;
  blocked: boolean;
  statusCode: number;
  latencyMs: number;
  mitigationRule?: string;
}

export interface StressTestConfig {
  targetUrl: string;
  concurrency: number; // e.g. 5 to 100
  durationSec: number; // e.g. 5 to 30
  trafficPattern?: TrafficPattern;
  httpMethod?: "GET" | "POST" | "HEAD";
  headers?: Record<string, string>;
  payload?: string;
  mockMode?: boolean;
  wafEvasion?: boolean;
}

export interface LatencyMetrics {
  min: number;
  avg: number;
  p50: number;
  p90: number;
  p95: number;
  p99: number;
  max: number;
}

export interface StatusBreakdown {
  success2xx: number;
  wafMitigated403: number;
  throttled429: number;
  clientError4xx: number;
  serverError5xx: number;
  timeouts: number;
}

export interface StressTestResult {
  id: string;
  targetUrl: string;
  concurrency: number;
  durationMs: number;
  totalRequests: number;
  rps: number; // Requests Per Second
  trafficPattern?: TrafficPattern;
  statusCodes: StatusBreakdown;
  latency: LatencyMetrics;
  rateLimitEnforced: boolean;
  rateLimitThresholdRps?: number;
  defenseType?: string;
  defenseDetails?: string;
  evaluatedAt: string;
  timeline: {
    second: number;
    rps: number;
    p95Latency: number;
  }[];
  wafEvasionProbes?: WafEvasionProbe[];
  wafResilienceScore?: number;
  diagnostics?: SreDiagnostics;
}

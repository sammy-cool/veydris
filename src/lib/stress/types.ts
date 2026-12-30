export type TrafficPattern =
  | "CONSTANT_LOAD"
  | "SPIKE_BURST"
  | "STEP_RAMP_UP"
  | "CHAOS_JITTER";

export type AdvancedAttackVector =
  | "STANDARD_FLOOD"
  | "SQLI_INJECTION_FLOOD"
  | "XSS_POLYGLOT_STORM"
  | "BRUTE_FORCE_CREDENTIAL_STUFFING"
  | "PORT_SCAN_RECON_FLOOD"
  | "CACHE_BUST_ORIGIN"
  | "SLOWLORIS_CONNECTION_DRAIN"
  | "HTTP2_RAPID_RESET_EMULATION";

export interface ThreatPayloadAudit {
  id: string;
  category: "SQLI" | "XSS" | "BRUTE_FORCE" | "PORT_RECON" | "DOS";
  payload: string;
  targetParameterOrPort: string;
  mitreTactic: string;
  blocked: boolean;
  httpStatus: number;
  latencyMs: number;
  threatVerdict: "BLOCKED_BY_WAF" | "RATE_LIMITED_429" | "POTENTIAL_EXPLOIT_LEAK" | "ORIGIN_ERROR_5XX";
  cweReference: string;
  recommendation: string;
  telemetryMode?: "LIVE_WIRE" | "CALIBRATED_MODEL";
}

export interface CyberThreatScorecard {
  totalAttacksSimulated: number;
  blockedCount: number;
  bypassedCount: number;
  inconclusiveCount?: number;
  deflectionRatePct: number;
  securityPostureGrade: "SECURE_HARDENED" | "ADEQUATE" | "PERIMETER_AT_RISK" | "HIGHLY_VULNERABLE" | "UNASSESSED";
  mitreCoverage: {
    tacticId: string;
    name: string;
    status: "PROTECTED" | "PARTIALLY_SHIELDED" | "EXPOSED" | "UNASSESSED";
  }[];
  criticalThreatAlerts: string[];
  telemetryMode?: "LIVE_WIRE" | "CALIBRATED_MODEL" | "MIXED_OR_UNVERIFIED";
}

export type GeoRegion =
  | "US_EAST"
  | "EU_WEST"
  | "AP_SOUTH"
  | "GLOBAL_MIX";

export interface GeoDistributionPoint {
  region: GeoRegion;
  label: string;
  baseRttMs: number;
  requestSharePct: number;
}

export interface SreErrorBudgetBurn {
  targetSla: number; // e.g. 99.9 or 99.99
  observedErrorRatePct: number; // e.g. 0.45%
  burnRateMultiplier: number; // e.g. 4.5x
  burnSeverity: "HEALTHY" | "ELEVATED" | "CRITICAL" | "EXHAUSTED";
  timeToBudgetExhaustion: string; // e.g. "42 minutes" or "14 days"
  financialRiskRating: "LOW" | "MODERATE" | "SEVERE" | "CATASTROPHIC";
  sloComplianceStatus: "PASSING" | "AT_RISK" | "BREACHED";
}

export interface AutoscalingCooldownMetrics {
  peakRps: number;
  cooldownRps: number;
  preBurstBaselineLatencyMs: number;
  postBurstRecoveryLatencyMs: number;
  mttrSeconds: number; // Time in seconds for latency to return within 1.2x baseline
  recoveryStatus: "IMMEDIATE" | "ACCEPTABLE" | "DEGRADED" | "RESOURCE_LEAK_SUSPECTED";
  connectionLeakDetected: boolean;
}

export interface CanaryAbComparison {
  baselineRunId: string;
  canaryRunId: string;
  baselineTargetUrl: string;
  canaryTargetUrl: string;
  rpsDelta: number;
  rpsDeltaPct: number;
  p95DeltaMs: number;
  p95DeltaPct: number;
  errorRateDeltaPct: number;
  gradeBefore: string;
  gradeAfter: string;
  verdict: "SIGNIFICANT_IMPROVEMENT" | "NEUTRAL_STABLE" | "REGRESSION_DETECTED";
  summary: string;
}

export interface StressTelemetryLogEntry {
  timestamp: string;
  second: number;
  phase: "WARMUP" | "BASELINE" | "SURGE" | "DRAIN" | "COOLDOWN";
  geoRegion: GeoRegion;
  activeWorkers: number;
  dispatchedRps: number;
  p95LatencyMs: number;
  status2xx: number;
  status4xx: number;
  status5xx: number;
  burnRate: number;
  logMessage: string;
}

export interface SreDiagnostics {
  capacityGrade: "A+" | "A" | "B" | "C" | "D" | "F" | "UNASSESSED";
  summary: string;
  bottlenecksDetected: string[];
  recommendations: string[];
  maxStableRps: number;
  kneeOfCurveRps?: number;
  detectedEdgeProtection?: string;
  mttrResilienceScore: number | null; // 0 to 100 when request observations are available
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
  attackVector?: AdvancedAttackVector;
  geoRegion?: GeoRegion;
  targetSla?: number; // e.g. 99.0, 99.9, 99.99
  enableCacheBusting?: boolean;
  httpMethod?: "GET" | "POST" | "HEAD";
  headers?: Record<string, string>;
  payload?: string;
  mockMode?: boolean;
  wafEvasion?: boolean;
  baselineResult?: StressTestResult; // For Canary A/B Comparison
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
  evidenceMode?: "MODELLED" | "LEGACY_MIXED";
  id: string;
  targetUrl: string;
  concurrency: number;
  durationMs: number;
  totalRequests: number;
  rps: number; // Requests Per Second
  trafficPattern?: TrafficPattern;
  attackVector?: AdvancedAttackVector;
  geoRegion?: GeoRegion;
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
  errorBudget?: SreErrorBudgetBurn;
  cooldownMetrics?: AutoscalingCooldownMetrics;
  telemetryLogs?: StressTelemetryLogEntry[];
  canaryComparison?: CanaryAbComparison;
  threatScorecard?: CyberThreatScorecard;
  threatAudits?: ThreatPayloadAudit[];
}

import { NextResponse } from "next/server";
import { loadGenerator } from "@/lib/stress/loadGenerator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { SCANNER_CONSTANTS } from "@/constants";
import { TrafficPattern, AdvancedAttackVector, GeoRegion, StressTestResult } from "@/lib/stress/types";

const VALID_PATTERNS: readonly TrafficPattern[] = ["CONSTANT_LOAD", "SPIKE_BURST", "STEP_RAMP_UP", "CHAOS_JITTER"];
const VALID_VECTORS: readonly AdvancedAttackVector[] = [
  "STANDARD_FLOOD",
  "SQLI_INJECTION_FLOOD",
  "XSS_POLYGLOT_STORM",
  "BRUTE_FORCE_CREDENTIAL_STUFFING",
  "PORT_SCAN_RECON_FLOOD",
  "CACHE_BUST_ORIGIN",
  "SLOWLORIS_CONNECTION_DRAIN",
  "HTTP2_RAPID_RESET_EMULATION",
];
const VALID_GEOS: readonly GeoRegion[] = ["US_EAST", "EU_WEST", "AP_SOUTH", "GLOBAL_MIX"];
const BLOCKED_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "cookie",
  "authorization",
]);

function pickAllowed<T extends string>(val: unknown, allowed: readonly T[], fallback: T): T {
  return typeof val === "string" && allowed.includes(val as T) ? (val as T) : fallback;
}

function sanitizeStressHeaders(raw: unknown): Record<string, string> | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return undefined;
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const keyLower = k.trim().toLowerCase();
    if (!keyLower || BLOCKED_CUSTOM_HEADERS.has(keyLower)) continue;
    if (/[\r\n]/.test(k)) continue;
    if (typeof v === "string" && !/[\r\n]/.test(v) && v.length <= 1024) {
      clean[k.trim()] = v;
    }
  }
  return Object.keys(clean).length > 0 ? clean : undefined;
}

function sanitizeBaselineResult(raw: unknown): StressTestResult | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  const hasCurrentShape =
    typeof obj.rps === "number" && typeof obj.latency === "object" && obj.latency !== null;
  const hasLegacyShape =
    typeof obj.requestsPerSec === "number" &&
    typeof obj.latencyStats === "object" &&
    obj.latencyStats !== null;
  if (!hasCurrentShape && !hasLegacyShape) {
    return undefined;
  }
  return raw as StressTestResult;
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`stress_${clientIp}`, 15, 60000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Stress engine rate limit exceeded. Retry in ${rl.resetSeconds}s.` },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const body = parsedBody.data;
    const {
      targetUrl,
      concurrency = 20,
      durationSec = 5,
      trafficPattern = "CONSTANT_LOAD",
      attackVector = "STANDARD_FLOOD",
      geoRegion = "GLOBAL_MIX",
      targetSla = 99.9,
      enableCacheBusting = false,
      httpMethod = "GET",
      headers,
      payload,
      mockMode = true,
      wafEvasion = false,
      baselineResult,
    } = body;

    if (!targetUrl || typeof targetUrl !== "string" || !targetUrl.trim()) {
      return NextResponse.json({ error: "targetUrl is required" }, { status: 400 });
    }
    if (typeof mockMode !== "boolean" || typeof enableCacheBusting !== "boolean" || typeof wafEvasion !== "boolean") {
      return NextResponse.json({ error: "Boolean flags (mockMode, enableCacheBusting, wafEvasion) must be booleans." }, { status: 400 });
    }

    let normalizedTarget = targetUrl.trim();
    if (!/^https?:\/\//i.test(normalizedTarget)) {
      normalizedTarget = `https://${normalizedTarget}`;
    }

    // A saved target or workspace role does not establish permission to generate active traffic.
    // Keep public API execution model-only until destination and workload isolation are verified.
    if (!mockMode) {
      return NextResponse.json(
        { error: "Active traffic execution is unavailable. Use the launch readiness planner with observations from an authorized test." },
        { status: 403 }
      );
    }

    const safeConcurrency = Math.min(100, Math.max(1, parseInt(String(concurrency), 10) || 20));
    const safeDurationSec = Math.min(60, Math.max(1, parseInt(String(durationSec), 10) || 5));
    const safePattern = pickAllowed(trafficPattern, VALID_PATTERNS, "CONSTANT_LOAD");
    const safeVector = pickAllowed(attackVector, VALID_VECTORS, "STANDARD_FLOOD");
    const safeGeo = pickAllowed(geoRegion, VALID_GEOS, "GLOBAL_MIX");
    const parsedSla = parseFloat(String(targetSla));
    const safeSla = !Number.isNaN(parsedSla) && parsedSla >= 90 && parsedSla <= 99.999 ? parsedSla : 99.9;
    const safeMethod = pickAllowed(String(httpMethod).toUpperCase(), ["GET", "POST", "HEAD"] as const, "GET");

    if (typeof payload === "string" && payload.length > SCANNER_CONSTANTS.MAX_STRESS_PAYLOAD_BYTES) {
      return NextResponse.json(
        { error: `Custom payload exceeds ${SCANNER_CONSTANTS.MAX_STRESS_PAYLOAD_BYTES} character limit.` },
        { status: 413 }
      );
    }

    const result = await loadGenerator.execute({
      targetUrl: normalizedTarget,
      concurrency: safeConcurrency,
      durationSec: safeDurationSec,
      trafficPattern: safePattern,
      attackVector: safeVector,
      geoRegion: safeGeo,
      targetSla: safeSla,
      enableCacheBusting: enableCacheBusting || safeVector === "CACHE_BUST_ORIGIN",
      httpMethod: safeMethod,
      headers: sanitizeStressHeaders(headers),
      payload: typeof payload === "string" ? payload : undefined,
      mockMode: true,
      wafEvasion,
      baselineResult: sanitizeBaselineResult(baselineResult),
    });

    return NextResponse.json({ ...result, evidenceMode: "MODELLED" });
  } catch {
    return NextResponse.json(
      { error: "Stress test execution failed" },
      { status: 500 }
    );
  }
}

import { NextResponse } from "next/server";
import { loadGenerator } from "@/lib/stress/loadGenerator";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { TrafficPattern, AdvancedAttackVector, GeoRegion, StressTestResult } from "@/lib/stress/types";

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
        { status: 429 }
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

    let normalizedTarget = targetUrl.trim();
    if (!normalizedTarget.startsWith("http://") && !normalizedTarget.startsWith("https://")) {
      normalizedTarget = `https://${normalizedTarget}`;
    }

    // SSRF validation for live stress & threat probes
    if (!mockMode) {
      const ssrfCheck = await validateSsrfTarget(normalizedTarget);
      if (!ssrfCheck.valid) {
        return NextResponse.json(
          { error: `SSRF Security Violation: ${ssrfCheck.error}` },
          { status: 403 }
        );
      }
    }

    const safeConcurrency = Math.min(100, Math.max(1, parseInt(String(concurrency), 10) || 20));
    const safeDurationSec = Math.min(60, Math.max(1, parseInt(String(durationSec), 10) || 5));

    const validPatterns: readonly TrafficPattern[] = ["CONSTANT_LOAD", "SPIKE_BURST", "STEP_RAMP_UP", "CHAOS_JITTER"];
    const safePattern: TrafficPattern =
      typeof trafficPattern === "string" && validPatterns.includes(trafficPattern as TrafficPattern)
        ? (trafficPattern as TrafficPattern)
        : "CONSTANT_LOAD";

    const validVectors: readonly AdvancedAttackVector[] = [
      "STANDARD_FLOOD",
      "SQLI_INJECTION_FLOOD",
      "XSS_POLYGLOT_STORM",
      "BRUTE_FORCE_CREDENTIAL_STUFFING",
      "PORT_SCAN_RECON_FLOOD",
      "CACHE_BUST_ORIGIN",
      "SLOWLORIS_CONNECTION_DRAIN",
      "HTTP2_RAPID_RESET_EMULATION",
    ];
    const safeVector: AdvancedAttackVector =
      typeof attackVector === "string" && validVectors.includes(attackVector as AdvancedAttackVector)
        ? (attackVector as AdvancedAttackVector)
        : "STANDARD_FLOOD";

    const validGeos: readonly GeoRegion[] = ["US_EAST", "EU_WEST", "AP_SOUTH", "GLOBAL_MIX"];
    const safeGeo: GeoRegion =
      typeof geoRegion === "string" && validGeos.includes(geoRegion as GeoRegion)
        ? (geoRegion as GeoRegion)
        : "GLOBAL_MIX";

    const parsedSla = parseFloat(String(targetSla));
    const safeSla = !isNaN(parsedSla) && parsedSla >= 90 && parsedSla <= 99.999 ? parsedSla : 99.9;

    const validMethods = ["GET", "POST", "HEAD"];
    const safeMethod = validMethods.includes(String(httpMethod).toUpperCase())
      ? (String(httpMethod).toUpperCase() as "GET" | "POST" | "HEAD")
      : "GET";

    const sanitizedHeaders =
      typeof headers === "object" && headers !== null && !Array.isArray(headers)
        ? (headers as Record<string, string>)
        : undefined;
    const sanitizedBaseline =
      typeof baselineResult === "object" && baselineResult !== null && !Array.isArray(baselineResult)
        ? (baselineResult as StressTestResult)
        : undefined;

    const result = await loadGenerator.execute({
      targetUrl: normalizedTarget,
      concurrency: safeConcurrency,
      durationSec: safeDurationSec,
      trafficPattern: safePattern,
      attackVector: safeVector,
      geoRegion: safeGeo,
      targetSla: safeSla,
      enableCacheBusting: Boolean(enableCacheBusting || safeVector === "CACHE_BUST_ORIGIN"),
      httpMethod: safeMethod,
      headers: sanitizedHeaders,
      payload: typeof payload === "string" ? payload : undefined,
      mockMode: Boolean(mockMode),
      wafEvasion: Boolean(wafEvasion),
      baselineResult: sanitizedBaseline,
    });

    return NextResponse.json(result);
  } catch {
    return NextResponse.json(
      { error: "Stress test execution failed" },
      { status: 500 }
    );
  }
}

import { NextResponse } from "next/server";
import { loadGenerator } from "@/lib/stress/loadGenerator";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";

export async function POST(req: Request) {
  try {
    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`stress_${clientIp}`, 15, 60000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Stress engine rate limit exceeded. Retry in ${rl.resetSeconds}s.` },
        { status: 429 }
      );
    }

    const body = await req.json();
    const { targetUrl, concurrency = 20, durationSec = 5, mockMode = true, wafEvasion = false } = body;

    if (!targetUrl || typeof targetUrl !== "string" || !targetUrl.trim()) {
      return NextResponse.json({ error: "targetUrl is required" }, { status: 400 });
    }

    let normalizedTarget = targetUrl.trim();
    if (!normalizedTarget.startsWith("http://") && !normalizedTarget.startsWith("https://")) {
      normalizedTarget = `https://${normalizedTarget}`;
    }

    // Authentication & SSRF validation for live stress traffic
    if (!mockMode) {
      const auth = await validateRequestAuth(req);
      if (!auth.authenticated) {
        return NextResponse.json(
          { error: "Unauthorized: Live traffic simulation requires internal session or valid API token." },
          { status: 401 }
        );
      }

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

    const result = await loadGenerator.execute({
      targetUrl: normalizedTarget,
      concurrency: safeConcurrency,
      durationSec: safeDurationSec,
      mockMode: Boolean(mockMode),
      wafEvasion: Boolean(wafEvasion),
    });

    return NextResponse.json(result);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Stress test execution failed", details: (error as Error).message },
      { status: 500 }
    );
  }
}

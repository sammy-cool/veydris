import { NextResponse } from "next/server";
import { OastManager } from "@/lib/scanner/oastManager";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";

export async function GET(req: Request) {
  try {
    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`oast_${clientIp}`, 60, 60000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Rate limit exceeded. Retry in ${rl.resetSeconds}s.` },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    const url = new URL(req.url);
    const token = (url.searchParams.get("token") || "").trim();

    if (!token || token.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(token)) {
      return NextResponse.json({ error: "Missing or invalid OAST token" }, { status: 400 });
    }

    const SENSITIVE_CALLBACK_HEADERS = new Set([
      "authorization",
      "cookie",
      "set-cookie",
      "x-api-key",
      "x-veydris-key",
    ]);
    const sanitizedHeaders = Object.fromEntries(
      Array.from(req.headers.entries()).filter(([k]) => !SENSITIVE_CALLBACK_HEADERS.has(k.toLowerCase()))
    );

    const recorded = OastManager.recordInteraction(
      token,
      "HTTP",
      req.headers.get("x-forwarded-for") || undefined,
      sanitizedHeaders
    );

    return NextResponse.json({
      status: recorded ? "ACK" : "TOKEN_UNKNOWN_OR_EXPIRED",
      tokenId: token,
      timestamp: new Date().toISOString(),
    });
  } catch {
    return NextResponse.json({ error: "Failed to record OAST callback" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  return GET(req);
}

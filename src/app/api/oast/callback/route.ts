import { NextResponse } from "next/server";
import { OastManager } from "@/lib/scanner/oastManager";

export async function GET(req: Request) {
  const url = new URL(req.url);
  const token = url.searchParams.get("token") || "";

  if (!token) {
    return NextResponse.json({ error: "Missing OAST token" }, { status: 400 });
  }

  const recorded = OastManager.recordInteraction(
    token,
    "HTTP",
    req.headers.get("x-forwarded-for") || undefined,
    Object.fromEntries(req.headers.entries())
  );

  return NextResponse.json({
    status: recorded ? "ACK" : "TOKEN_UNKNOWN_OR_EXPIRED",
    tokenId: token,
    timestamp: new Date().toISOString(),
  });
}

export async function POST(req: Request) {
  return GET(req);
}

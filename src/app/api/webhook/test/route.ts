import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { pausedWebhookTest } from "@/lib/notifications/webhookPolicy";

/** Compatibility endpoint: never saves settings, resolves DNS or delivers a payload. */
export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) return rbac.errorResponse!;
    return NextResponse.json(pausedWebhookTest(), { status: 409, headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ success: false, error: "Failed to check webhook availability" }, { status: 500 });
  }
}

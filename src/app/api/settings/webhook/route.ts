import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateTargetRegistration } from "@/lib/security/ssrfValidator";
import { describePausedWebhook, isWebhookPreferenceInput, parseWebhookEndpoint } from "@/lib/notifications/webhookPolicy";
import { parseJsonBody } from "@/lib/api/apiResponse";
import {
  getOrCreateWebhookConfig,
  upsertWebhookConfigAtomic,
} from "@/lib/repositories/settingsRepository";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const config = await getOrCreateWebhookConfig(rbac.auth.workspaceId);
    return NextResponse.json(describePausedWebhook(config), { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "Failed to load webhook configuration" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    if (!isWebhookPreferenceInput(parsedBody.data)) {
      return NextResponse.json({ error: "Webhook preferences must use a string URL and boolean flags." }, { status: 400 });
    }
    const { url, enabled, notifyOnCritical, notifyOnHigh } = parsedBody.data;
    const trimmedUrl = typeof url === "string" ? url.trim() : undefined;
    if (trimmedUrl && (!parseWebhookEndpoint(trimmedUrl) || !validateTargetRegistration(trimmedUrl).valid)) {
      return NextResponse.json({ error: "Invalid HTTPS webhook endpoint metadata." }, { status: 400 });
    }

    const result = await upsertWebhookConfigAtomic({
      workspaceId: rbac.auth.workspaceId,
      trimmedUrl,
      enabled: typeof enabled === "boolean" ? enabled : undefined,
      notifyOnCritical: typeof notifyOnCritical === "boolean" ? notifyOnCritical : undefined,
      notifyOnHigh: typeof notifyOnHigh === "boolean" ? notifyOnHigh : undefined,
    });

    if ("missingUrlError" in result && result.missingUrlError) {
      return NextResponse.json({ error: result.missingUrlError }, { status: 400 });
    }

    return NextResponse.json(describePausedWebhook(result.config), { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "Failed to update webhook configuration" }, { status: 500 });
  }
}

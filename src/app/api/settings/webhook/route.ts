import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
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
    return NextResponse.json(config);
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
    const { url, enabled = true, notifyOnCritical = true, notifyOnHigh = true } = parsedBody.data;
    const trimmedUrl = typeof url === "string" ? url.trim() : undefined;

    if (trimmedUrl && trimmedUrl.length > 0) {
      const ssrfCheck = await validateSsrfTarget(trimmedUrl);
      if (!ssrfCheck.valid) {
        return NextResponse.json(
          { error: `Invalid Webhook URL: ${ssrfCheck.error}` },
          { status: 400 }
        );
      }
    }

    const result = await upsertWebhookConfigAtomic({
      workspaceId: rbac.auth.workspaceId,
      trimmedUrl,
      enabled: Boolean(enabled),
      notifyOnCritical: Boolean(notifyOnCritical),
      notifyOnHigh: Boolean(notifyOnHigh),
    });

    if ("missingUrlError" in result && result.missingUrlError) {
      return NextResponse.json({ error: result.missingUrlError }, { status: 400 });
    }

    return NextResponse.json(result.config);
  } catch {
    return NextResponse.json({ error: "Failed to update webhook configuration" }, { status: 500 });
  }
}

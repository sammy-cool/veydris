import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { url } = parsedBody.data;

    const trimmedUrl = typeof url === "string" ? url.trim() : "";
    if (!trimmedUrl || !/^https?:\/\//i.test(trimmedUrl)) {
      return NextResponse.json({ success: false, error: "A valid HTTP/HTTPS webhook URL is required" }, { status: 400 });
    }

    // SSRF Prevention Filter
    const ssrfCheck = await validateSsrfTarget(trimmedUrl);
    if (!ssrfCheck.valid) {
      return NextResponse.json({
        success: false,
        error: `SSRF Security Violation: ${ssrfCheck.error}`,
      }, { status: 403 });
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);

    const startTime = Date.now();
    let res: Response;
    try {
      res = await fetch(trimmedUrl, {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": `${BRAND.name}-Webhook-Dispatcher/1.0`,
        },
        body: JSON.stringify({
          text: `🔔 [${BRAND.name} SecOps] Test alert payload delivery verification.`,
          content: `🔔 [${BRAND.name} SecOps] Test alert payload delivery verification.`,
          event: `${BRAND.name.toLowerCase()}.test_ping`,
          timestamp: new Date().toISOString(),
          platform: `${BRAND.name} Security Operations Platform`,
          message: "Test alert payload delivery verification.",
          sampleFinding: {
            title: "Sample Security Notification (Test Ping)",
            severity: "HIGH",
            cvss: 7.5,
          },
        }),
        signal: controller.signal,
      });
    } catch (fetchErr: unknown) {
      const msg = fetchErr instanceof Error ? fetchErr.message : "Connection timed out";
      return NextResponse.json({
        success: false,
        error: `Network dispatch failed: ${msg}`,
      }, { status: 502 });
    } finally {
      clearTimeout(timeoutId);
    }

    await res.body?.cancel().catch(() => {});
    const latencyMs = Date.now() - startTime;

    return NextResponse.json({
      success: res.ok,
      status: res.status,
      statusText: res.statusText,
      latencyMs,
      message: res.ok
        ? `Delivered test webhook payload with HTTP ${res.status} OK in ${latencyMs}ms!`
        : `Webhook server responded with HTTP ${res.status} ${res.statusText}`,
    });
  } catch {
    return NextResponse.json(
      { success: false, error: "Failed to test webhook" },
      { status: 500 }
    );
  }
}

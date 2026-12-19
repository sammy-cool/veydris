import { describe, it, expect, beforeAll, vi } from "vitest";
import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { encryptSecretAtRest } from "@/lib/security/secretBox";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { GET as eventsGet } from "@/app/api/events/route";
import { POST as streamScanPost } from "@/app/api/scans/stream/route";
import { POST as verifyVulnPost } from "@/app/api/vulnerabilities/verify/route";
import { GET as sonarSettingsGet, POST as sonarSettingsPost, PUT as sonarSettingsPut } from "@/app/api/settings/sonar/route";
import { POST as sonarWebhookPost } from "@/app/api/sonar/webhook/route";
import { POST as webhookTestPost } from "@/app/api/webhook/test/route";
import { GET as rulesGet, POST as rulesPost } from "@/app/api/settings/rules/route";
import { GET as teamGet, POST as teamPost, PATCH as teamPatch, DELETE as teamDelete } from "@/app/api/settings/team/route";
import { POST as codeAnalysisPost, GET as codeAnalysisGet, DELETE as codeAnalysisDelete } from "@/app/api/code-analysis/route";
import { systemEventBus } from "@/lib/events/systemEventBus";

// Mock DNS instead of the SSRF validator, including for mocked HTTP requests.
vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (hostname === "webhook.example.test") {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

describe("Deep API Routes Integration & Edge Case Suite", () => {
  let adminToken: string;
  let operatorToken: string;
  let auditorToken: string;

  beforeAll(async () => {
    adminToken = await createSignedSessionToken({
      email: "deep-admin@veydris.test",
      name: "Deep Admin",
      role: "ADMIN",
      wid: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    });
    operatorToken = await createSignedSessionToken({
      email: "deep-op@veydris.test",
      name: "Deep Operator",
      role: "OPERATOR",
      wid: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    });
    auditorToken = await createSignedSessionToken({
      email: "deep-auditor@veydris.test",
      name: "Deep Auditor",
      role: "AUDITOR",
      wid: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    });
  });

  it("streams SSE events strictly scoped to authenticated workspace and cleans up on cancel", async () => {
    const unauth = await eventsGet(new Request("http://localhost/api/events"));
    expect(unauth.status).toBe(401);

    const ac = new AbortController();
    const res = await eventsGet(
      new Request("http://localhost/api/events", {
        headers: { cookie: `veydris_session=${auditorToken}` },
        signal: ac.signal,
      })
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");

    const reader = res.body!.getReader();
    const first = await reader.read();
    const text = new TextDecoder().decode(first.value);
    expect(text).toContain("event: connected");

    systemEventBus.emit("system_event", {
      type: "TARGET_UPDATED",
      workspaceId: "ws_other_tenant",
      timestamp: new Date().toISOString(),
      payload: { secret: "should-not-leak" },
    });
    systemEventBus.emit("system_event", {
      type: "TARGET_UPDATED",
      workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
      timestamp: new Date().toISOString(),
      payload: { targetId: "t-123" },
    });

    const second = await reader.read();
    const eventText = new TextDecoder().decode(second.value);
    expect(eventText).toContain("event: target_updated");
    expect(eventText).toContain("t-123");
    expect(eventText).not.toContain("should-not-leak");

    await reader.cancel();
  });

  it("handles /api/scans/stream validation, SSRF protection, and SSE scan streaming in mockMode", async () => {
    const unauth = await streamScanPost(
      new Request("http://localhost/api/scans/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetUrl: "https://example.com" }),
      })
    );
    expect(unauth.status).toBe(401);

    const badUrl = await streamScanPost(
      new Request("http://localhost/api/scans/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({ targetUrl: "not-a-valid-url" }),
      })
    );
    expect([400, 403]).toContain(badUrl.status);

    const ssrfRes = await streamScanPost(
      new Request("http://localhost/api/scans/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({ targetUrl: "http://169.254.169.254/latest", mockMode: false }),
      })
    );
    expect(ssrfRes.status).toBe(403);

    const streamRes = await streamScanPost(
      new Request("http://localhost/api/scans/stream?wait=true", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({
          targetUrl: `https://stream-e2e-${Date.now()}.example.com`,
          profile: "FAST_RECON",
          mockMode: true,
        }),
      })
    );
    expect(streamRes.status).toBe(200);
    expect(streamRes.headers.get("content-type")).toContain("text/event-stream");
    const reader = streamRes.body!.getReader();
    let collected = "";
    for (let i = 0; i < 30; i++) {
      const { value, done } = await reader.read();
      if (value) collected += new TextDecoder().decode(value);
      if (done || collected.includes('"COMPLETE"')) break;
    }
    await reader.cancel();
    expect(collected).toContain('"START"');
    expect(collected).toContain('"COMPLETE"');
    expect(collected).toContain('"status":"SIMULATED"');
    expect(collected).toContain('"newSecurityScore":null');
  });

  it("handles /api/code-analysis POST, GET filtering, and DELETE RBAC lifecycle", async () => {
    const emptyCode = await codeAnalysisPost(
      new NextRequest("http://localhost/api/code-analysis", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({ code: "   " }),
      })
    );
    expect(emptyCode.status).toBe(400);

    const createdRes = await codeAnalysisPost(
      new NextRequest("http://localhost/api/code-analysis", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({
          code: 'export const x = eval("1 + 1");',
          fileName: "evalCase.ts",
          language: "typescript",
        }),
      })
    );
    expect(createdRes.status).toBe(201);
    const created = await createdRes.json();
    expect(created.id).toBeDefined();

    const listRes = await codeAnalysisGet(
      new NextRequest("http://localhost/api/code-analysis", {
        headers: { cookie: `veydris_session=${auditorToken}` },
      })
    );
    expect(listRes.status).toBe(200);
    const listData = await listRes.json();
    expect(listData.analyses.length).toBeGreaterThan(0);

    const delDenied = await codeAnalysisDelete(
      new NextRequest(`http://localhost/api/code-analysis?id=${created.id}`, {
        method: "DELETE",
        headers: { cookie: `veydris_session=${operatorToken}` },
      })
    );
    expect(delDenied.status).toBe(403);

    const delOk = await codeAnalysisDelete(
      new NextRequest(`http://localhost/api/code-analysis?id=${created.id}`, {
        method: "DELETE",
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(delOk.status).toBe(200);
  });

  it("validates Sonar settings and signed Sonar webhook ingestion", async () => {
    const getRes = await sonarSettingsGet(
      new Request("http://localhost/api/settings/sonar", {
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(getRes.status).toBe(200);

    const ssrfSonar = await sonarSettingsPost(
      new NextRequest("http://localhost/api/settings/sonar", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ serverUrl: "http://127.0.0.1:9000", token: "sonar_secret_123" }),
      })
    );
    expect(ssrfSonar.status).toBe(403);

    await prisma.sonarConfig.upsert({
      where: { workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID },
      create: {
        workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
        serverUrl: "https://sonarcloud.io",
        token: encryptSecretAtRest("sonar-hmac-test-secret"),
      },
      update: {
        token: encryptSecretAtRest("sonar-hmac-test-secret"),
      },
    });

    const putSsrf = await sonarSettingsPut(
      new NextRequest("http://localhost/api/settings/sonar", {
        method: "PUT",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ serverUrl: "http://127.0.0.1:9000", token: "x" }),
      })
    );
    expect(putSsrf.status).toBe(403);

    const webhookBody = JSON.stringify({
      project: { key: "veydris-core", name: "Veydris Core" },
      branch: { name: "main" },
      qualityGate: {
        status: "OK",
        conditions: [{ metric: "bugs", status: "OK", value: "0" }],
      },
      analysedAt: "2026-12-01T12:00:00Z",
    });

    const badSig = await sonarWebhookPost(
      new NextRequest("http://localhost/api/sonar/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sonar-webhook-hmac-sha256": "invalid" },
        body: webhookBody,
      })
    );
    expect(badSig.status).toBe(401);

    const sig = crypto
      .createHmac("sha256", "sonar-hmac-test-secret")
      .update(webhookBody)
      .digest("hex");
    const goodWebhook = await sonarWebhookPost(
      new NextRequest("http://localhost/api/sonar/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sonar-webhook-hmac-sha256": sig },
        body: webhookBody,
      })
    );
    expect(goodWebhook.status).toBe(200);
    const webhookJson = await goodWebhook.json();
    expect(webhookJson.qualityGate).toBe("PASSED");
  });

  it("enforces custom rules CRUD, team RBAC validation, paused webhook delivery, and vulnerability verification", async () => {
    const rulesList = await rulesGet(
      new Request("http://localhost/api/settings/rules", {
        headers: { cookie: `veydris_session=${auditorToken}` },
      })
    );
    expect(rulesList.status).toBe(200);

    const redosRule = await rulesPost(
      new Request("http://localhost/api/settings/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({
          action: "create",
          rule: {
            name: "ReDoS Pattern",
            severity: "HIGH",
            matchType: "body_contains",
            pattern: "(a+)+",
          },
        }),
      })
    );
    expect(redosRule.status).toBe(400);

    const createRule = await rulesPost(
      new Request("http://localhost/api/settings/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({
          action: "create",
          rule: {
            name: "Strict XFO",
            severity: "MEDIUM",
            matchType: "header_missing",
            targetHeader: "x-frame-options",
          },
        }),
      })
    );
    expect(createRule.status).toBe(201);

    const badWebhook = await webhookTestPost(
      new Request("http://localhost/api/webhook/test", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ url: "ftp://example.com" }),
      })
    );
    expect(badWebhook.status).toBe(409);

    const ssrfWebhook = await webhookTestPost(
      new Request("http://localhost/api/webhook/test", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ url: "http://127.0.0.1:8080/hook" }),
      })
    );
    expect(ssrfWebhook.status).toBe(409);

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), { status: 200 })
    );
    try {
      const pausedWebhook = await webhookTestPost(
        new Request("http://localhost/api/webhook/test", {
          method: "POST",
          headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
          body: JSON.stringify({ url: "https://webhook.example.test/webhook" }),
        })
      );
      expect(pausedWebhook.status).toBe(409);
      expect((await pausedWebhook.json()).delivered).toBe(false);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }

    // Vulnerability verification (SBOM, SAST, and protocol-relative SSRF block)
    const target = await prisma.target.create({
      data: {
        workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
        name: "Verify Test App",
        url: `https://verify-${Date.now()}.example.com`,
      },
    });
    const sbomVuln = await prisma.vulnerability.create({
      data: {
        targetId: target.id,
        title: "Vulnerable lodash in package.json",
        severity: "HIGH",
        cvssScore: 7.5,
        affectedUrl: "package.json",
        httpMethod: "SBOM",
        description: "Old version",
        remediation: "Upgrade",
      },
    });
    const sbomVerify = await verifyVulnPost(
      new Request("http://localhost/api/vulnerabilities/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({ id: sbomVuln.id }),
      })
    );
    expect(sbomVerify.status).toBe(409);
    expect((await sbomVerify.json()).resolved).toBe(false);

    // HTTP verification blocking protocol-relative SSRF URL (//169.254.169.254)
    const ssrfVuln = await prisma.vulnerability.create({
      data: {
        targetId: target.id,
        title: "Missing Content-Security-Policy Header",
        severity: "MEDIUM",
        cvssScore: 5.3,
        affectedUrl: "//169.254.169.254/latest",
        httpMethod: "GET",
        description: "Missing CSP",
        remediation: "Add CSP",
      },
    });
    const ssrfVerify = await verifyVulnPost(
      new Request("http://localhost/api/vulnerabilities/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
        body: JSON.stringify({ id: ssrfVuln.id }),
      })
    );
    const ssrfVerifyData = await ssrfVerify.json();
    expect(ssrfVerify.status).toBe(409);
    expect(ssrfVerifyData.resolved).toBe(false);
    expect(ssrfVerifyData.verificationStatus).toBe("NOT_VERIFIED");

    // Team GET/POST validation
    const teamList = await teamGet(
      new Request("http://localhost/api/settings/team", {
        headers: { cookie: `veydris_session=${auditorToken}` },
      })
    );
    expect(teamList.status).toBe(200);

    const invalidInvite = await teamPost(
      new Request("http://localhost/api/settings/team", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ name: "Bob", email: "not-an-email", role: "AUDITOR" }),
      })
    );
    expect(invalidInvite.status).toBe(400);

    const patchMissing = await teamPatch(
      new Request("http://localhost/api/settings/team", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ action: "update_role", userId: "nonexistent", role: "AUDITOR" }),
      })
    );
    expect(patchMissing.status).toBe(404);

    const deleteMissing = await teamDelete(
      new NextRequest("http://localhost/api/settings/team?id=nonexistent", {
        method: "DELETE",
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(deleteMissing.status).toBe(404);
  });
});

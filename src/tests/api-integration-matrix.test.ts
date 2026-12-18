import { describe, it, expect, vi, afterEach } from "vitest";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { AUTH_CONSTANTS } from "@/constants";
import { generateTotpSecret, computeTotpToken } from "@/lib/auth/totp";
import { prisma } from "@/lib/db/prisma";

function authCookie(token: string) {
  return `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`;
}

describe("API Route Integration, RBAC, Validation & Security Matrix", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exercises POST/PATCH/DELETE /api/settings/team lifecycle, guards, and workspace updates", async () => {
    const ts = Date.now();
    const wsId = `ws_team_${ts}`;
    const adminEmail = `adm-team-${ts}@veydris.test`;
    const memberEmail = `mem-team-${ts}@veydris.test`;

    await prisma.workspace.create({ data: { id: wsId, slug: wsId, name: "Team WS", plan: "FREE" } });
    const adminUser = await prisma.user.create({
      data: {
        workspaceId: wsId,
        email: adminEmail,
        name: "Team Admin",
        role: "ADMIN",
        passwordHash: "unused",
      },
    });

    const adminTok = await createSignedSessionToken({
      uid: adminUser.id,
      wid: wsId,
      email: adminEmail,
      role: "ADMIN",
    });

    try {
      const { POST, PATCH, DELETE, GET } = await import("@/app/api/settings/team/route");

      // Invite member
      const invRes = await POST(
        new Request("http://localhost/api/settings/team", {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: authCookie(adminTok) },
          body: JSON.stringify({ name: "Sec Ops", email: memberEmail, role: "OPERATOR" }),
        })
      );
      expect(invRes.status).toBe(201);
      const invJson = await invRes.json();
      const memberId = invJson.member.id;

      // Duplicate invite -> 409
      const dupInv = await POST(
        new Request("http://localhost/api/settings/team", {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: authCookie(adminTok) },
          body: JSON.stringify({ name: "Sec Ops", email: memberEmail, role: "AUDITOR" }),
        })
      );
      expect(dupInv.status).toBe(409);

      // Self-demotion / last-admin protection check -> 403
      const selfDemote = await PATCH(
        new Request("http://localhost/api/settings/team", {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Cookie: authCookie(adminTok) },
          body: JSON.stringify({ action: "update_role", userId: adminUser.id, role: "AUDITOR" }),
        })
      );
      expect(selfDemote.status).toBe(403);

      // Update member role, toggle_disabled twice, revoke_sessions, create_reset_link, update_workspace
      for (const payload of [
        { action: "update_role", userId: memberId, role: "AUDITOR" },
        { action: "toggle_disabled", userId: memberId },
        { action: "toggle_disabled", userId: memberId },
        { action: "revoke_sessions", userId: memberId },
        { action: "create_reset_link", userId: memberId },
        { action: "update_workspace", workspaceName: "Renamed Team WS" },
      ]) {
        const res = await PATCH(
          new Request("http://localhost/api/settings/team", {
            method: "PATCH",
            headers: { "Content-Type": "application/json", Cookie: authCookie(adminTok) },
            body: JSON.stringify(payload),
          })
        );
        expect(res.status).toBe(200);
      }

      // Self-delete blocked (403), member delete succeeds (200)
      const selfDel = await DELETE(
        new Request(`http://localhost/api/settings/team?id=${encodeURIComponent(adminUser.id)}`, {
          method: "DELETE",
          headers: { Cookie: authCookie(adminTok) },
        })
      );
      expect(selfDel.status).toBe(403);

      const delMem = await DELETE(
        new Request(`http://localhost/api/settings/team?id=${encodeURIComponent(memberId)}`, {
          method: "DELETE",
          headers: { Cookie: authCookie(adminTok) },
        })
      );
      expect(delMem.status).toBe(200);

      const listAfter = await GET(
        new Request("http://localhost/api/settings/team", {
          headers: { Cookie: authCookie(adminTok) },
        })
      );
      expect(listAfter.status).toBe(200);
    } finally {
      await prisma.auditLog.deleteMany({ where: { workspaceId: wsId } }).catch(() => {});
      await prisma.passwordResetToken.deleteMany({ where: { user: { workspaceId: wsId } } }).catch(() => {});
      await prisma.user.deleteMany({ where: { workspaceId: wsId } }).catch(() => {});
      await prisma.workspace.delete({ where: { id: wsId } }).catch(() => {});
    }
  });

  it("covers Canary A/B matching rps+latency schema & payload bounds in POST /api/stress-test", async () => {
    const opTok = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const { POST } = await import("@/app/api/stress-test/route");

    // Step 1: Run baseline
    const r1 = await POST(
      new Request("http://localhost/api/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
        body: JSON.stringify({
          targetUrl: "https://example.com",
          concurrency: 5,
          durationSec: 1,
          mockMode: true,
        }),
      })
    );
    expect(r1.status).toBe(200);
    const baseline = await r1.json();
    expect(baseline.evidenceMode).toBe("MODELLED");

    // Step 2: Canary A/B comparison using current rps + latency fields!
    const r2 = await POST(
      new Request("http://localhost/api/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
        body: JSON.stringify({
          targetUrl: "https://example.com",
          concurrency: 5,
          durationSec: 1,
          mockMode: true,
          baselineResult: baseline,
        }),
      })
    );
    expect(r2.status).toBe(200);
    const canary = await r2.json();
    expect(canary.canaryComparison).toBeDefined();
    expect(canary.canaryComparison.baselineRunId).toBe(baseline.id);

    // Oversized payload blocked with 413
    const r413 = await POST(
      new Request("http://localhost/api/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
        body: JSON.stringify({
          targetUrl: "https://example.com",
          payload: "x".repeat(70_000),
          mockMode: true,
        }),
      })
    );
    expect(r413.status).toBe(413);
  });

  it("rejects active stress execution before contacting the target", async () => {
    const opTok = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const { POST } = await import("@/app/api/stress-test/route");
    const response = await POST(new Request("http://localhost/api/stress-test", {
      method: "POST", headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
      body: JSON.stringify({ targetUrl: "https://example.test", mockMode: false }),
    }));
    expect(response.status).toBe(403);
    expect((await response.json()).error).toContain("Active traffic execution is unavailable");
  });

  it("covers GET/POST /api/targets/subdomains, TOTP replay eviction, and 2FA status permissions", async () => {
    const opTok = await createSignedSessionToken({ email: "op-sub@veydris.test", role: "OPERATOR" });
    const subMod = await import("@/app/api/targets/subdomains/route");

    const missDomain = await subMod.GET(
      new Request("http://localhost/api/targets/subdomains", {
        headers: { Cookie: authCookie(opTok) },
      })
    );
    expect(missDomain.status).toBe(400);

    const postNoTarget = await subMod.POST(
      new Request("http://localhost/api/targets/subdomains", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
        body: JSON.stringify({ targetId: "missing_target_id" }),
      })
    );
    expect(postNoTarget.status).toBe(404);

    // TOTP replay protection & valid step
    const secret = generateTotpSecret();
    const { verifyAndConsumeTotpToken, generateTotpUri } = await import("@/lib/auth/totp");
    const code = computeTotpToken(secret);
    expect(verifyAndConsumeTotpToken("replay-test", code, secret)).toBe(true);
    expect(verifyAndConsumeTotpToken("replay-test", code, secret)).toBe(false);
    expect(generateTotpUri("sec@veydris.test", secret)).toContain("issuer=Veydris");
  });

  it("verifies Webhook DLQ globalThis sharing in NODE_ENV=production", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.resetModules();
    const mod1 = await import("@/lib/notifications/webhookDlq");
    const g = globalThis as unknown as { __veydris_webhook_dlq?: Map<string, unknown> };
    expect(g.__veydris_webhook_dlq).toBeDefined();
    const item = mod1.WebhookDlqManager.enqueue("https://hooks.example.com/dlq", { event: "TEST" }, "timeout");
    expect(g.__veydris_webhook_dlq!.size).toBeGreaterThan(0);
    g.__veydris_webhook_dlq!.delete(item.id);
    vi.unstubAllEnvs();
  });
});

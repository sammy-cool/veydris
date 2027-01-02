import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { NextRequest } from "next/server";
import { middleware } from "@/middleware";
import { POST as sessionPost, DELETE as sessionDelete } from "@/app/api/auth/session/route";
import { GET as scheduleGet, POST as schedulePost } from "@/app/api/settings/schedule/route";
import { POST as teamPost } from "@/app/api/settings/team/route";
import { POST as recoveryPost } from "@/app/api/auth/recovery/route";
import { GET as totpGet, POST as totpPost } from "@/app/api/auth/2fa/route";
import { POST as verifyVulnPost } from "@/app/api/vulnerabilities/verify/route";
import { GET as statsGet } from "@/app/api/stats/route";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";
import { SECURITY_GLOSSARY } from "@/config/glossary";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { hashPassword } from "@/lib/auth/password";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(process.cwd(), relPath), "utf8");
}

describe("UI Navigation, Auth Cookies & API Contract Alignment", () => {
  it("prevents Router Cache auth loops: public /dashboard links disable prefetch and auth pages use full navigation", () => {
    const pageSource = readRepoFile("src/components/landing/LandingPage.tsx");
    const navbarSource = readRepoFile("src/components/layout/Navbar.tsx");
    const registerSource = readRepoFile("src/app/register/page.tsx");
    const loginSource = readRepoFile("src/app/login/page.tsx");
    const resetSource = readRepoFile("src/app/reset-password/page.tsx");

    expect(pageSource).not.toMatch(/<Link\s+href="\/dashboard[^"]*"(?![^>]*prefetch=\{false\})/);
    expect(navbarSource).not.toMatch(/<Link\s+href="\/dashboard[^"]*"(?![^>]*prefetch=\{false\})/);

    expect(registerSource).toContain('requested === "/dashboard/review" || requested === SITE_CHECK_PATH');
    expect(registerSource).toContain('const destination = returnPath ?? "/dashboard"');
    expect(registerSource).toContain("window.location.assign(destination)");
    expect(readRepoFile("src/app/review/page.tsx")).toContain('href="/dashboard/review" prefetch={false}');
    expect(registerSource).not.toContain('router.push("/dashboard")');

    expect(loginSource).toContain("window.location.assign(dest)");
    expect(loginSource).not.toContain("router.push(dest)");

    expect(resetSource).toContain('window.location.assign("/dashboard")');
    expect(resetSource).not.toContain('router.push("/dashboard")');
  });

  it("sets Cache-Control: no-store, private on middleware auth redirects", async () => {
    const req = new NextRequest("http://localhost:3000/dashboard");
    const res = await middleware(req);
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toContain("/login?from=%2Fdashboard");
    expect(res.headers.get("cache-control")).toBe("no-store, private");
  });

  it("allows newly registered public user cookie to immediately access /dashboard through middleware without redirecting to /login", async () => {
    const uniqueEmail = `e2e-reg-${Date.now()}@example.com`;
    const regReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "register",
        name: "Public Test User",
        workspaceName: "Public Test WS",
        email: uniqueEmail,
        password: "StrongPassword!2026",
      }),
    });

    const regRes = await sessionPost(regReq);
    expect(regRes.status).toBe(200);
    const regBody = await regRes.json();
    expect(regBody.user?.role).toBe("ADMIN");
    expect(regBody.user?.workspaceId).toBeTruthy();

    const setCookie = regRes.headers.get("set-cookie") || "";
    expect(setCookie).toContain(`${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=`);
    const cookieToken = regBody.token as string;

    const dashReq = new NextRequest("http://localhost:3000/dashboard", {
      headers: {
        cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${encodeURIComponent(cookieToken)}`,
      },
    });
    const dashRes = await middleware(dashReq);
    expect(dashRes.status).toBe(200);
    expect(dashRes.headers.get("location")).toBeNull();

    // Verify localhost HTTP prod flag does not lock cookie behind HTTPS-only
    expect(setCookie.toLowerCase()).not.toContain("; secure");

    // Cleanup session & created workspace/user
    await sessionDelete(
      new Request("http://localhost:3000/api/auth/session", {
        method: "DELETE",
        headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${cookieToken}` },
      })
    );
    await prisma.user.deleteMany({ where: { email: uniqueEmail } });
    await prisma.workspace.deleteMany({ where: { id: regBody.user.workspaceId } });
  });

  it("supports 'manual' schedule option cleanly across POST -> GET /api/settings/schedule", async () => {
    const adminToken = await createSignedSessionToken({
      email: "admin-schedule@veydris.local",
      role: "ADMIN",
      wid: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    });

    const postRes = await schedulePost(
      new Request("http://localhost:3000/api/settings/schedule", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${adminToken}`,
        },
        body: JSON.stringify({ frequency: "manual", enabled: false }),
      })
    );
    expect(postRes.status).toBe(200);
    const postData = await postRes.json();
    expect(postData.success).toBe(true);
    expect(postData.schedule.enabled).toBe(false);

    const getRes = await scheduleGet(
      new Request("http://localhost:3000/api/settings/schedule", {
        headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${adminToken}` },
      })
    );
    expect(getRes.status).toBe(200);
    const getData = await getRes.json();
    expect(getData.frequency).toBe("manual");
    expect(getData.enabled).toBe(false);
  });

  it("rejects scheduled execution without changing saved preferences", async () => {
    const token = await createSignedSessionToken({
      email: "admin-schedule-paused@veydris.local",
      role: "ADMIN",
      wid: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    });
    const headers = { "Content-Type": "application/json", cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` };
    const getRequest = () => new Request("http://localhost:3000/api/settings/schedule", { headers });
    await scheduleGet(getRequest());
    const where = { workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID };
    const before = await prisma.scanSchedule.findUnique({ where });
    for (const body of [{ frequency: "daily", enabled: true }, { enabled: false, triggerNow: true }, { frequency: "manual", triggerNow: true }]) {
      const response = await schedulePost(new Request("http://localhost:3000/api/settings/schedule", {
        method: "POST", headers, body: JSON.stringify(body),
      }));
      expect(response.status).toBe(409);
      expect((await response.json()).code).toBe("SCHEDULE_EXECUTION_PAUSED");
    }
    const malformed = await schedulePost(new Request("http://localhost:3000/api/settings/schedule", {
      method: "POST", headers, body: JSON.stringify({ enabled: false, triggerNow: "true" }),
    }));
    expect(malformed.status).toBe(400);
    expect(await prisma.scanSchedule.findUnique({ where })).toEqual(before);
    const response = await scheduleGet(getRequest());
    expect(await response.json()).toMatchObject({ enabled: false, executionAvailable: false, reason: "SCHEDULE_EXECUTION_PAUSED" });
  });

  it("returns workspace claims in /api/auth/recovery session response for invited/reset users", async () => {
    const email = `recovery-ws-${Date.now()}@example.com`;
    const workspace = await prisma.workspace.create({
      data: {
        name: "Recovery Test Tenant",
        slug: `recovery-test-${Date.now()}`,
        plan: "FREE",
      },
    });
    const admin = await prisma.user.create({
      data: {
        workspaceId: workspace.id,
        email: `owner-${Date.now()}@example.com`,
        name: "Owner",
        passwordHash: hashPassword("OwnerPass!2026"),
        role: "ADMIN",
      },
    });

    const adminToken = await createSignedSessionToken({
      uid: admin.id,
      wid: workspace.id,
      tv: admin.tokenVersion,
      email: admin.email,
      role: "ADMIN",
    });

    const inviteRes = await teamPost(
      new Request("http://localhost:3000/api/settings/team", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${adminToken}`,
        },
        body: JSON.stringify({ name: "Teammate", email, role: "OPERATOR" }),
      })
    );
    expect(inviteRes.status).toBe(201);
    const inviteJson = await inviteRes.json();
    const rawToken = new URL(`http://localhost:3000${inviteJson.inviteUrl}`).searchParams.get("token");
    expect(rawToken).toBeTruthy();

    const redeemRes = await recoveryPost(
      new Request("http://localhost:3000/api/auth/recovery", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rawToken, password: "NewTeammatePassword!2026" }),
      })
    );
    expect(redeemRes.status).toBe(200);
    const redeemData = await redeemRes.json();
    expect(redeemData.user.workspaceId).toBe(workspace.id);
    expect(redeemData.user.workspaceName).toBe("Recovery Test Tenant");
    expect(redeemData.user.plan).toBe("FREE");

    await prisma.user.deleteMany({ where: { workspaceId: workspace.id } });
    await prisma.workspace.delete({ where: { id: workspace.id } });
  });

  it("subscribes to named SSE frames (scan_progress, target_updated, vuln_status_changed)", () => {
    const listeners = new Map<string, (e: MessageEvent) => void>();
    let closed = false;
    class MockEventSource {
      onmessage: ((e: MessageEvent) => void) | null = null;
      addEventListener(name: string, cb: (e: MessageEvent) => void) {
        listeners.set(name, cb);
      }
      close() {
        closed = true;
      }
    }

    const origWindow = globalThis.window;
    const origEventSource = globalThis.EventSource;
    Object.assign(globalThis, {
      window: globalThis,
      EventSource: MockEventSource,
    });

    let triggerCount = 0;
    const unsubscribe = subscribeWorkspaceEvents(() => {
      triggerCount++;
    });

    listeners.get("scan_progress")?.(
      new MessageEvent("scan_progress", { data: JSON.stringify({ type: "SCAN_PROGRESS" }) })
    );
    listeners.get("target_updated")?.(
      new MessageEvent("target_updated", { data: JSON.stringify({ type: "TARGET_UPDATED" }) })
    );
    listeners.get("vuln_status_changed")?.(
      new MessageEvent("vuln_status_changed", { data: JSON.stringify({ type: "VULN_STATUS_CHANGED" }) })
    );

    expect(triggerCount).toBe(3);
    listeners.get("connected")?.(new MessageEvent("connected"));
    expect(triggerCount).toBe(3);
    listeners.get("connected")?.(new MessageEvent("connected"));
    expect(triggerCount).toBe(4);
    unsubscribe();
    expect(closed).toBe(true);

    Object.assign(globalThis, {
      window: origWindow,
      EventSource: origEventSource,
    });
  });

  it("passes ?confirm=true when clearing all historical code-analysis audits from the UI", () => {
    const codeAnalysisSource = readRepoFile("src/app/dashboard/code-analysis/page.tsx");
    const errorSource = readRepoFile("src/app/error.tsx");
    const notFoundSource = readRepoFile("src/app/not-found.tsx");
    const loginSource = readRepoFile("src/app/login/page.tsx");
    const sidebarSource = readRepoFile("src/components/layout/Sidebar.tsx");

    expect(codeAnalysisSource).toContain('/api/code-analysis?confirm=true');
    expect(codeAnalysisSource).toContain("<TopHeader");
    expect(codeAnalysisSource).toContain('<option value="dockerfile">Dockerfile</option>');
    expect(codeAnalysisSource).not.toContain("getIssueCvssScore");
    expect(codeAnalysisSource).toContain("Review manually before creating a finding record.");

    expect(errorSource).not.toMatch(/<Link\s+href="\/dashboard[^"]*"(?![^>]*prefetch=\{false\})/);
    expect(notFoundSource).not.toMatch(/<Link\s+href="\/dashboard[^"]*"(?![^>]*prefetch=\{false\})/);
    expect(loginSource).toContain("window.location.origin");
    expect(sidebarSource).toContain("window.location.assign(\"/login\")");
  });

  it("blocks cross-workspace ADMIN 2FA inspection & enrollment across tenants", async () => {
    const ts = Date.now();
    const wsA = await prisma.workspace.create({ data: { name: "Tenant A", slug: `ws-a-${ts}`, plan: "FREE" } });
    const wsB = await prisma.workspace.create({ data: { name: "Tenant B", slug: `ws-b-${ts}`, plan: "FREE" } });

    const adminA = await prisma.user.create({
      data: {
        workspaceId: wsA.id,
        email: `admin-a-${ts}@example.com`,
        name: "Admin A",
        passwordHash: hashPassword("AdminAPass!2026"),
        role: "ADMIN",
      },
    });
    const victimB = await prisma.user.create({
      data: {
        workspaceId: wsB.id,
        email: `victim-b-${ts}@example.com`,
        name: "Victim B",
        passwordHash: hashPassword("VictimBPass!2026"),
        role: "ADMIN",
      },
    });

    const tokenA = await createSignedSessionToken({
      uid: adminA.id,
      wid: wsA.id,
      tv: adminA.tokenVersion,
      email: adminA.email,
      role: "ADMIN",
    });

    try {
      const getCross = await totpGet(
        new Request(`http://localhost:3000/api/auth/2fa?status=true&email=${encodeURIComponent(victimB.email)}`, {
          headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${tokenA}` },
        })
      );
      expect(getCross.status).toBe(403);

      const postCross = await totpPost(
        new Request("http://localhost:3000/api/auth/2fa", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${tokenA}`,
          },
          body: JSON.stringify({
            email: victimB.email,
            secret: "JBSWY3DPEHPK3PXP",
            token: "123456",
          }),
        })
      );
      expect(postCross.status).toBe(403);
    } finally {
      await prisma.user.deleteMany({ where: { workspaceId: { in: [wsA.id, wsB.id] } } });
      await prisma.workspace.deleteMany({ where: { id: { in: [wsA.id, wsB.id] } } });
    }
  });

  it("returns paused verification for SBOM findings", async () => {
    const ts = Date.now();
    const ws = await prisma.workspace.create({ data: { name: "Verify WS", slug: `verify-ws-${ts}`, plan: "FREE" } });
    const target = await prisma.target.create({
      data: { workspaceId: ws.id, name: "Verify Target", url: `https://verify-${ts}.example.com`, environment: "production" },
    });
    const vuln = await prisma.vulnerability.create({
      data: {
        targetId: target.id,
        title: "Vulnerable npm dependency lodash",
        severity: "HIGH",
        cvssScore: 7.5,
        status: "OPEN",
        affectedUrl: "package.json",
        httpMethod: "SBOM",
        description: "Test SBOM dependency vulnerability",
      },
    });
    const token = await createSignedSessionToken({ wid: ws.id, email: `op-${ts}@example.com`, role: "OPERATOR" });

    try {
      const res = await verifyVulnPost(
        new Request("http://localhost:3000/api/vulnerabilities/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`,
          },
          body: JSON.stringify({ id: vuln.id }),
        })
      );
      expect(res.status).toBe(409);
      const data = await res.json();
      expect(data.resolved).toBe(false);
      expect(data.verificationStatus).toBe("NOT_VERIFIED");
    } finally {
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } });
      await prisma.target.deleteMany({ where: { id: target.id } });
      await prisma.workspace.deleteMany({ where: { id: ws.id } });
    }
  });

  it("defaults new workspace ScanSchedule to manual/disabled and supports scoped /api/stats?targetId= filtering", async () => {
    const ts = Date.now();
    const ws = await prisma.workspace.create({ data: { name: "Scoped Stats WS", slug: `scope-ws-${ts}`, plan: "FREE" } });
    const targetA = await prisma.target.create({
      data: { workspaceId: ws.id, name: "App Alpha", url: `https://alpha-${ts}.example.com`, environment: "production" },
    });
    const targetB = await prisma.target.create({
      data: { workspaceId: ws.id, name: "App Beta", url: `https://beta-${ts}.example.com`, environment: "staging" },
    });
    await prisma.vulnerability.createMany({
      data: [
        {
          targetId: targetA.id,
          title: "Critical Header Missing",
          severity: "CRITICAL",
          cvssScore: 9.1,
          status: "OPEN",
          affectedUrl: targetA.url,
          httpMethod: "GET",
          description: "Target A vuln",
        },
        {
          targetId: targetB.id,
          title: "Low Info Leakage",
          severity: "LOW",
          cvssScore: 2.0,
          status: "OPEN",
          affectedUrl: targetB.url,
          httpMethod: "GET",
          description: "Target B vuln",
        },
      ],
    });
    const token = await createSignedSessionToken({ wid: ws.id, email: `scope-${ts}@example.com`, role: "OPERATOR" });

    try {
      const schedRes = await scheduleGet(
        new Request("http://localhost:3000/api/settings/schedule", {
          headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` },
        })
      );
      expect(schedRes.status).toBe(200);
      const sched = await schedRes.json();
      expect(sched.frequency).toBe("manual");
      expect(sched.enabled).toBe(false);

      const scopedRes = await statsGet(
        new Request(`http://localhost:3000/api/stats?targetId=${targetA.id}`, {
          headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` },
        })
      );
      expect(scopedRes.status).toBe(200);
      const scopedStats = await scopedRes.json();
      expect(scopedStats.scopedTarget?.id).toBe(targetA.id);
      expect(scopedStats.criticalVulnerabilities).toBe(1);
      expect(scopedStats.lowVulnerabilities).toBe(0);
      expect(scopedStats.codeQuality.totalAudits).toBe(0);
      expect(scopedStats.codeQuality.qualityGatePassRate).toBeNull();
      expect(scopedStats.codeQuality.overallGateStatus).toBe("NOT_CONFIGURED");

      const invalidScope = await statsGet(
        new Request("http://localhost:3000/api/stats?targetId=nonexistent-target-id", {
          headers: { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` },
        })
      );
      expect(invalidScope.status).toBe(404);
    } finally {
      await prisma.scanSchedule.deleteMany({ where: { workspaceId: ws.id } });
      await prisma.vulnerability.deleteMany({ where: { targetId: { in: [targetA.id, targetB.id] } } });
      await prisma.target.deleteMany({ where: { id: { in: [targetA.id, targetB.id] } } });
      await prisma.workspace.deleteMany({ where: { id: ws.id } });
    }
  });

  it("enforces UX clarity glossary tooltips, onboarding controls, on-demand TopHeader notifications & safe email prefill", () => {
    expect(Object.keys(SECURITY_GLOSSARY)).toEqual(
      expect.arrayContaining(["devsecops", "dast", "sast", "sbom", "asm", "nextjs"])
    );

    const onboardingSource = readRepoFile("src/components/dashboard/OnboardingModal.tsx");
    const topHeaderSource = readRepoFile("src/components/layout/TopHeader.tsx");
    const loginSource = readRepoFile("src/app/login/page.tsx");
    const registerSource = readRepoFile("src/app/register/page.tsx");

    expect(onboardingSource).toContain("Remind Me Later");
    expect(onboardingSource).toContain("Show Automatically");
    expect(topHeaderSource).toContain("subscribeWorkspaceEvents");
    expect(topHeaderSource).toContain("createNotificationRefresh(setNoticeState)");
    expect(topHeaderSource).toContain("noticeState.snapshot.findings");
    expect(loginSource).toContain('localStorage.getItem("veydris_last_email")');
    expect(loginSource).toContain('autoComplete="current-password"');
    expect(registerSource).toContain('localStorage.getItem("veydris_last_email")');
    expect(registerSource).toContain('autoComplete="new-password"');
    // Never store raw passwords in localStorage
    expect(loginSource).not.toMatch(/localStorage\.setItem\([^)]*password/i);
    expect(registerSource).not.toMatch(/localStorage\.setItem\([^)]*password/i);
  });
});

import { describe, it, expect, beforeAll } from "vitest";
import { NextRequest } from "next/server";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { middleware } from "@/middleware";
import { GET as getTargets, PATCH as patchTargets } from "@/app/api/targets/route";
import { POST as subdomainsPost } from "@/app/api/targets/subdomains/route";
import { GET as getVulns, PATCH as patchVuln, POST as postVuln, DELETE as deleteVuln } from "@/app/api/vulnerabilities/route";
import { POST as verifyVuln } from "@/app/api/vulnerabilities/verify/route";
import { POST as hotfixPost } from "@/app/api/remediation/hotfix/route";
import { POST as githubPrPost } from "@/app/api/remediation/github-pr/route";
import { GET as getCodeAnalysis, POST as postCodeAnalysis, DELETE as deleteCodeAnalysis } from "@/app/api/code-analysis/route";
import { POST as batchCodePost } from "@/app/api/code-analysis/batch/route";
import { GET as getCompliance } from "@/app/api/compliance/route";
import { GET as getReports } from "@/app/api/reports/route";
import { GET as getStats } from "@/app/api/stats/route";
import { GET as getScans, POST as postScan } from "@/app/api/scans/route";
import { POST as postScanStream } from "@/app/api/scans/stream/route";
import { GET as getEvents } from "@/app/api/events/route";
import { GET as getRules } from "@/app/api/settings/rules/route";
import { GET as getSchedule, POST as postSchedule } from "@/app/api/settings/schedule/route";
import { PUT as putSonarSettings } from "@/app/api/settings/sonar/route";
import { GET as getTeam } from "@/app/api/settings/team/route";
import { POST as webhookTestPost } from "@/app/api/webhook/test/route";
import { POST as githubPrCheckPost } from "@/app/api/github/pr-check/route";
import { POST as stressPost } from "@/app/api/stress-test/route";
import { POST as seedPost } from "@/app/api/seed/route";
import { executeLiveThreatProbes, calculateThreatScorecard, ThreatProbeTransport } from "@/lib/stress/threatSimulationEngine";
import { getTelemetryConfig } from "@/config/telemetry";
import nextConfig from "../../next.config.mjs";

describe("Zero-Trust API Access Control & RBAC Verification", () => {
  let auditorToken: string;

  beforeAll(async () => {
    auditorToken = await createSignedSessionToken({ email: "auditor@veydris.test", role: "AUDITOR" });
  });

  it("rejects unauthenticated calls with 401 across all protected API routes", async () => {
    const checks: Array<Promise<Response>> = [
      getTargets(new Request("http://localhost:3000/api/targets")),
      patchTargets(new Request("http://localhost:3000/api/targets", { method: "PATCH", body: "{}" })),
      subdomainsPost(new Request("http://localhost:3000/api/targets/subdomains", { method: "POST", body: "{}" })),
      getVulns(new Request("http://localhost:3000/api/vulnerabilities")),
      patchVuln(new Request("http://localhost:3000/api/vulnerabilities", { method: "PATCH", body: "{}" })),
      postVuln(new Request("http://localhost:3000/api/vulnerabilities", { method: "POST", body: "{}" })),
      deleteVuln(new Request("http://localhost:3000/api/vulnerabilities?id=fake", { method: "DELETE" })),
      verifyVuln(new Request("http://localhost:3000/api/vulnerabilities/verify", { method: "POST", body: "{}" })),
      hotfixPost(new Request("http://localhost:3000/api/remediation/hotfix", { method: "POST", body: "{}" })),
      githubPrPost(new Request("http://localhost:3000/api/remediation/github-pr", { method: "POST", body: "{}" })),
      getCodeAnalysis(new NextRequest("http://localhost:3000/api/code-analysis")),
      postCodeAnalysis(new NextRequest("http://localhost:3000/api/code-analysis", { method: "POST", body: "{}" })),
      deleteCodeAnalysis(new NextRequest("http://localhost:3000/api/code-analysis", { method: "DELETE" })),
      batchCodePost(new NextRequest("http://localhost:3000/api/code-analysis/batch", { method: "POST", body: "{}" })),
      getCompliance(new Request("http://localhost:3000/api/compliance")),
      getReports(new Request("http://localhost:3000/api/reports")),
      getStats(new Request("http://localhost:3000/api/stats")),
      getScans(new Request("http://localhost:3000/api/scans")),
      postScan(new Request("http://localhost:3000/api/scans", { method: "POST", body: "{}" })),
      postScanStream(new Request("http://localhost:3000/api/scans/stream", { method: "POST", body: "{}" })),
      getEvents(new Request("http://localhost:3000/api/events")),
      getRules(new Request("http://localhost:3000/api/settings/rules")),
      getSchedule(new Request("http://localhost:3000/api/settings/schedule")),
      postSchedule(new Request("http://localhost:3000/api/settings/schedule", { method: "POST", body: "{}" })),
      putSonarSettings(new NextRequest("http://localhost:3000/api/settings/sonar", { method: "PUT", body: "{}" })),
      getTeam(new Request("http://localhost:3000/api/settings/team")),
      webhookTestPost(new Request("http://localhost:3000/api/webhook/test", { method: "POST", body: "{}" })),
      githubPrCheckPost(new Request("http://localhost:3000/api/github/pr-check", { method: "POST", body: "{}" })),
      stressPost(new Request("http://localhost:3000/api/stress-test", { method: "POST", body: JSON.stringify({ targetUrl: "https://example.com", mockMode: true }) })),
      seedPost(new Request("http://localhost:3000/api/seed", { method: "POST" })),
    ];

    const responses = await Promise.all(checks);
    for (const res of responses) {
      expect(res.status).toBe(401);
    }
  });

  it("enforces least-privilege RBAC: AUDITOR can read dashboards/reports but gets 403 on mutations", async () => {
    const headers = { cookie: `veydris_session=${auditorToken}` };

    const readResponses = await Promise.all([
      getTargets(new Request("http://localhost:3000/api/targets", { headers })),
      getCompliance(new Request("http://localhost:3000/api/compliance", { headers })),
      getStats(new Request("http://localhost:3000/api/stats", { headers })),
      getScans(new Request("http://localhost:3000/api/scans", { headers })),
      getRules(new Request("http://localhost:3000/api/settings/rules", { headers })),
      getSchedule(new Request("http://localhost:3000/api/settings/schedule", { headers })),
      getTeam(new Request("http://localhost:3000/api/settings/team", { headers })),
    ]);

    for (const res of readResponses) {
      expect(res.status).toBe(200);
    }

    const forbiddenResponses = await Promise.all([
      patchTargets(new Request("http://localhost:3000/api/targets", { method: "PATCH", headers, body: "{}" })),
      subdomainsPost(new Request("http://localhost:3000/api/targets/subdomains", { method: "POST", headers, body: "{}" })),
      patchVuln(new Request("http://localhost:3000/api/vulnerabilities", { method: "PATCH", headers, body: "{}" })),
      deleteVuln(new Request("http://localhost:3000/api/vulnerabilities?id=fake", { method: "DELETE", headers })),
      hotfixPost(new Request("http://localhost:3000/api/remediation/hotfix", { method: "POST", headers, body: "{}" })),
      stressPost(new Request("http://localhost:3000/api/stress-test", { method: "POST", headers, body: "{}" })),
      postScan(new Request("http://localhost:3000/api/scans", { method: "POST", headers, body: "{}" })),
      postScanStream(new Request("http://localhost:3000/api/scans/stream", { method: "POST", headers, body: "{}" })),
      postSchedule(new Request("http://localhost:3000/api/settings/schedule", { method: "POST", headers, body: "{}" })),
      putSonarSettings(new NextRequest("http://localhost:3000/api/settings/sonar", { method: "PUT", headers, body: "{}" })),
      deleteCodeAnalysis(new NextRequest("http://localhost:3000/api/code-analysis", { method: "DELETE", headers })),
      seedPost(new Request("http://localhost:3000/api/seed", { method: "POST", headers })),
    ]);

    for (const res of forbiddenResponses) {
      expect(res.status).toBe(403);
    }
  });

  it("Edge Middleware blocks unauthenticated /api/* requests while keeping explicit public endpoints accessible", async () => {
    const blockedRes = await middleware(new NextRequest("http://localhost:3000/api/targets"));
    expect(blockedRes.status).toBe(401);

    const publicHealth = await middleware(new NextRequest("http://localhost:3000/api/health"));
    expect(publicHealth.status).toBe(200);

    const publicDocs = await middleware(new NextRequest("http://localhost:3000/api/docs"));
    expect(publicDocs.status).toBe(200);

    const publicOast = await middleware(new NextRequest("http://localhost:3000/api/oast/callback?token=test"));
    expect(publicOast.status).toBe(200);
  });
});

describe("Live Wire BAS Probes, CSP Headers & Telemetry Configuration", () => {
  it("dispatches live HTTP probes via ThreatProbeTransport and accurately classifies WAF, Rate-Limit, SQLi Leak & Live Scorecard", async () => {
    let probeCallCount = 0;
    const mockTransport: ThreatProbeTransport = {
      sendHttpProbe: async () => {
        probeCallCount++;
        if (probeCallCount === 1) {
          return {
            status: 403,
            latencyMs: 14,
            headers: { "cf-mitigated": "challenge" } as Record<string, string>,
            bodySnippet: "Blocked by WAF",
          };
        }
        if (probeCallCount === 2) {
          return {
            status: 429,
            latencyMs: 9,
            headers: {} as Record<string, string>,
            bodySnippet: "Too Many Requests",
          };
        }
        return {
          status: 200,
          latencyMs: 32,
          headers: {} as Record<string, string>,
          bodySnippet: "Warning: sqlite_error syntax near UNION",
        };
      },
      checkTcpPort: async () => ({ open: false, latencyMs: 5 }),
    };

    const audits = await executeLiveThreatProbes(
      "https://example.com/search",
      "SQLI_INJECTION_FLOOD",
      mockTransport,
      true
    );

    expect(probeCallCount).toBe(audits.length);
    expect(audits[0].threatVerdict).toBe("BLOCKED_BY_WAF");
    expect(audits[0].blocked).toBe(true);
    expect(audits[0].telemetryMode).toBe("LIVE_WIRE");

    expect(audits[1].threatVerdict).toBe("RATE_LIMITED_429");
    expect(audits[1].blocked).toBe(true);

    expect(audits[2].threatVerdict).toBe("POTENTIAL_EXPLOIT_LEAK");
    expect(audits[2].blocked).toBe(false);

    const scorecard = calculateThreatScorecard(audits);
    expect(scorecard.telemetryMode).toBe("LIVE_WIRE");
    expect(scorecard.blockedCount).toBe(2);
    expect(scorecard.bypassedCount).toBe(audits.length - 2);
  });

  it("evaluates live TCP port sweeps cleanly and detects exposed administrative ports", async () => {
    const mockTransport: ThreatProbeTransport = {
      sendHttpProbe: async () => ({ status: 200, latencyMs: 10, headers: {}, bodySnippet: "" }),
      checkTcpPort: async (_host, port) => ({
        open: port === 443 || port === 6379,
        latencyMs: 6,
      }),
    };

    const audits = await executeLiveThreatProbes(
      "https://example.com",
      "PORT_SCAN_RECON_FLOOD",
      mockTransport,
      true
    );

    // Index 0 (ports 443/80): 443 open => expected web ingress PROTECTED
    expect(audits[0].blocked).toBe(true);
    // Index 1 (8080/8443/3000): closed => PROTECTED
    expect(audits[1].blocked).toBe(true);
    // Index 2 (5432/6379/27017): 6379 open => EXPOSED
    expect(audits[2].blocked).toBe(false);
    expect(audits[2].threatVerdict).toBe("POTENTIAL_EXPLOIT_LEAK");
  });

  it("enforces SSRF protection inside executeLiveThreatProbes before outbound probes", async () => {
    await expect(
      executeLiveThreatProbes("http://127.0.0.1:8080", "SQLI_INJECTION_FLOOD")
    ).rejects.toThrow(/SSRF Security Violation/i);
  });

  it("includes hardened Content-Security-Policy header in next.config.mjs and resolves TelemetryConfig cleanly", async () => {
    const headerRules = await nextConfig.headers();
    const globalHeaders = headerRules[0].headers;
    const csp = globalHeaders.find((h: { key: string; value: string }) => h.key === "Content-Security-Policy");

    expect(csp).toBeDefined();
    expect(csp?.value).toContain("default-src 'self'");
    expect(csp?.value).toContain("frame-ancestors 'none'");
    expect(csp?.value).toContain("object-src 'none'");

    const prevFlag = process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
    try {
      delete process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
      const telemetry = getTelemetryConfig();
      expect(telemetry.enabled).toBe(true);
      expect(telemetry.serviceName).toBe("veydris");

      process.env.NEXT_PUBLIC_SENTINEL_ENABLED = "false";
      expect(getTelemetryConfig().enabled).toBe(false);
    } finally {
      if (prevFlag !== undefined) process.env.NEXT_PUBLIC_SENTINEL_ENABLED = prevFlag;
      else delete process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
    }
  });
});

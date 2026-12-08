import { describe, it, expect, vi, afterEach } from "vitest";
import http from "node:http";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { WebSocketSecurityPlugin } from "@/lib/scanner/plugins/websocket";
import { CorsExploitPocPlugin } from "@/lib/scanner/plugins/corsPoc";
import { CustomRulesScannerPlugin, hasNestedQuantifier } from "@/lib/scanner/customRulesEngine";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { enumerateSubdomains, extractDomain } from "@/lib/scanner/subdomainEnumerator";
import { exportResilienceDossierMarkdown } from "@/lib/stress/dossierExport";
import { LoadGenerator } from "@/lib/stress/loadGenerator";
import { register as registerInstrumentation } from "@/instrumentation";
import * as ssrfValidator from "@/lib/security/ssrfValidator";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Scanner, Stress Engine, Repositories & Instrumentation Coverage", () => {
  it("executes instrumentation register safely under test env without side effects", async () => {
    await expect(registerInstrumentation()).resolves.toBeUndefined();
  });

  it("evaluates DnsSecurityPlugin mock & local-host fast paths", async () => {
    const dns = new DnsSecurityPlugin();
    const mockRes = await dns.execute({
      targetUrl: "https://api.service.gov.in",
      mockMode: true,
    });
    expect(mockRes.findings.some((f) => f.title.includes("DMARC"))).toBe(true);
    expect(mockRes.findings[0].affectedUrl).toBe("dns://_dmarc.service.gov.in");

    const localRes = await dns.execute({
      targetUrl: "http://127.0.0.1:3000",
      mockMode: false,
    });
    expect(localRes.findings.length).toBe(0);
    expect(localRes.logs.some((l) => l.includes("IP/internal host"))).toBe(true);
  });

  it("evaluates WebSocketSecurityPlugin mock and live SSRF rejection paths", async () => {
    const ws = new WebSocketSecurityPlugin();
    const mockRes = await ws.execute({
      targetUrl: "https://realtime.example.com",
      mockMode: true,
    });
    expect(mockRes.findings[0].cweId).toBe("CWE-1385");

    const blockedRes = await ws.execute({
      targetUrl: "ws://169.254.169.254/socket",
      mockMode: false,
    });
    expect(blockedRes.findings.some((f) => f.title.includes("Cleartext"))).toBe(true);
    expect(blockedRes.logs.some((l) => l.includes("SSRF Security Violation") || l.includes("WebSocket"))).toBe(true);
  });

  it("evaluates CorsExploitPocPlugin wildcard and credential reflection detection", async () => {
    const cors = new CorsExploitPocPlugin();
    vi.spyOn(ssrfValidator, "validateSsrfTarget").mockResolvedValue({ valid: true });
    const wildcardSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("ok", {
        status: 200,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
        },
      })
    );
    const wildcardRes = await cors.execute({
      targetUrl: "https://example.com",
      mockMode: false,
    });
    wildcardSpy.mockRestore();
    expect(wildcardRes.findings.some((f) => f.title.includes("Wildcard"))).toBe(true);

    vi.spyOn(ssrfValidator, "validateSsrfTarget").mockResolvedValue({ valid: true });
    const credSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("secret", {
        status: 200,
        headers: {
          "access-control-allow-origin": "https://evil-attacker.example.com",
          "access-control-allow-credentials": "true",
        },
      })
    );
    const credRes = await cors.execute({
      targetUrl: "https://example.com",
      mockMode: false,
    });
    credSpy.mockRestore();
    expect(credRes.findings.some((f) => f.cweId === "CWE-942")).toBe(true);
  });

  it("validates customRulesEngine ReDoS protection and header/status/body evaluation", async () => {
    expect(hasNestedQuantifier("(a+)+")).toBe(true);
    expect(hasNestedQuantifier("admin-panel-[0-9]+")).toBe(false);

    const plugin = new CustomRulesScannerPlugin([
      {
        id: "r1",
        name: "Missing CSP",
        description: "Require CSP header",
        severity: "MEDIUM",
        matchType: "header_missing",
        targetHeader: "content-security-policy",
        pattern: "",
        remediation: "Set CSP",
        enabled: true,
      },
      {
        id: "r2",
        name: "Debug Header",
        description: "No debug header",
        severity: "LOW",
        matchType: "header_contains",
        targetHeader: "x-debug",
        pattern: "enabled",
        remediation: "Disable debug",
        enabled: true,
      },
      {
        id: "r3",
        name: "Server OK",
        description: "Catch 200 status",
        severity: "INFO",
        matchType: "status_code_equals",
        pattern: "200",
        remediation: "Review",
        enabled: true,
      },
      {
        id: "r4",
        name: "Body Stacktrace",
        description: "Detect stacktrace",
        severity: "HIGH",
        matchType: "body_contains",
        pattern: "TypeError:",
        remediation: "Hide trace",
        enabled: true,
      },
    ]);

    vi.spyOn(ssrfValidator, "validateSsrfTarget").mockResolvedValue({ valid: true });
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      new Response("TypeError: undefined property", {
        status: 200,
        headers: { "x-debug": "enabled-prod" },
      })
    );

    const res = await plugin.execute({
      targetUrl: "https://example.com",
      mockMode: false,
    });
    spy.mockRestore();
    expect(res.findings.map((f) => f.title)).toEqual([
      "[Policy] Missing CSP",
      "[Policy] Debug Header",
      "[Policy] Server OK",
      "[Policy] Body Stacktrace",
    ]);
  });

  it("handles tlsInspector SSRF/HTTP/invalid-URL cases and subdomain extraction edge cases", async () => {
    const invalidTls = await inspectTargetTlsAndHealth("://invalid-url");
    expect(invalidTls.sslStatus).toBe("Unreachable");

    const blockedTls = await inspectTargetTlsAndHealth("https://169.254.169.254/meta");
    expect(blockedTls.sslStatus).toBe("Unreachable");

    expect(extractDomain("https://api.staging.veydris.io")).toBe("veydris.io");
    expect(extractDomain("https://shop.portal.gov.in")).toBe("portal.gov.in");

    const subs = await enumerateSubdomains("http://localhost:3000");
    expect(Array.isArray(subs)).toBe(true);
    expect(subs.length).toBe(0);
  });

  it("executes LoadGenerator simulated & live loopback evasion modes and exports Markdown resilience dossier", async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(403, { "cf-mitigated": "challenge" });
      res.end("blocked by test waf");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as { port: number };

    try {
      const generator = new LoadGenerator();
      vi.spyOn(ssrfValidator, "validateSsrfTarget").mockResolvedValue({ valid: true });
      const liveRes = await generator.execute({
        targetUrl: `http://127.0.0.1:${addr.port}`,
        durationSec: 1,
        concurrency: 2,
        mockMode: false,
        wafEvasion: true,
        attackVector: "SQLI_INJECTION_FLOOD",
        trafficPattern: "SPIKE_BURST",
        geoRegion: "EU_WEST",
      });

      expect(liveRes.totalRequests).toBeGreaterThan(0);
      expect(liveRes.wafEvasionProbes).toBeDefined();
      expect(liveRes.threatScorecard).toBeDefined();
      expect(liveRes.diagnostics).toBeDefined();

      const markdown = exportResilienceDossierMarkdown(liveRes);
      expect(markdown).toContain("# Executive SRE Resilience & Stress Dossier");
      expect(markdown).toContain("## 4. HTTP Status Code Breakdown");
    } finally {
      server.close();
    }
  });
});

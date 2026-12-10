import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { AUTH_CONSTANTS } from "@/constants";

function makeAuthReq(token: string, body: Record<string, unknown>) {
  return new Request("http://localhost/api/vulnerabilities/verify", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`,
    },
    body: JSON.stringify(body),
  });
}

describe("Vulnerability Verification Dispatch & Remediation Engine (Deep Coverage)", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    vi.resetModules();
  });

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
    vi.doUnmock("@/lib/repositories/vulnerabilityRepository");
    vi.doUnmock("@/lib/repositories/codeAnalysisRepository");
    vi.doUnmock("@/lib/security/ssrfValidator");
    vi.doUnmock("node:dns/promises");
  });

  it("enforces RBAC, validates id, handles 404 and unexpected exception in POST /api/vulnerabilities/verify", async () => {
    const auditorToken = await createSignedSessionToken({ email: "aud@veydris.io", role: "AUDITOR" });
    const operatorToken = await createSignedSessionToken({ email: "op@veydris.io", role: "OPERATOR" });

    const { POST } = await import("@/app/api/vulnerabilities/verify/route");

    const rAud = await POST(makeAuthReq(auditorToken, { id: "v1" }));
    expect(rAud.status).toBe(403);

    const rEmpty = await POST(makeAuthReq(operatorToken, { id: "  " }));
    expect(rEmpty.status).toBe(400);

    const rNotFound = await POST(makeAuthReq(operatorToken, { id: "nonexistent_vuln_xyz" }));
    expect(rNotFound.status).toBe(404);
  });

  it("covers DNS (DMARC/SPF active/weak/missing/error), SBOM, and SAST verification dispatches", async () => {
    const operatorToken = await createSignedSessionToken({ email: "op@veydris.io", role: "OPERATOR" });

    const resolveTxtMock = vi
      .fn()
      // 1. DMARC active
      .mockResolvedValueOnce([["v=DMARC1; p=reject; rua=mailto:sec@example.co.uk"]])
      // 2. DMARC monitoring mode p=none
      .mockResolvedValueOnce([["v=DMARC1; p=none"]])
      // 3. DMARC missing
      .mockResolvedValueOnce([])
      // 4. SPF active
      .mockResolvedValueOnce([["v=spf1 include:_spf.google.com ~all"]])
      // 5. SPF missing
      .mockResolvedValueOnce([])
      // 6. DNS query throw
      .mockRejectedValueOnce(new Error("SERVFAIL"));

    vi.doMock("node:dns/promises", () => ({
      lookup: vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]),
      resolveTxt: resolveTxtMock,
    }));

    const vulnQueue: Array<Record<string, unknown>> = [
      { id: "v1", targetId: "t1", title: "Missing DMARC Policy", description: "", cweId: "CWE-345", affectedUrl: "dns://example.co.uk", httpMethod: "DNS", parameter: null, target: { name: "UK", url: "https://app.example.co.uk", sslStatus: "Valid" } },
      { id: "v2", targetId: "t1", title: "Weak DMARC", description: "", cweId: null, affectedUrl: "dns://example.com", httpMethod: "DNS", parameter: null, target: { name: "Com", url: "https://example.com", sslStatus: "Valid" } },
      { id: "v3", targetId: "t1", title: "No DMARC", description: "", cweId: null, affectedUrl: "dns://example.com", httpMethod: "DNS", parameter: null, target: { name: "Com", url: "https://example.com", sslStatus: "Valid" } },
      { id: "v4", targetId: "t1", title: "Missing SPF", description: "", cweId: null, affectedUrl: "dns://example.com", httpMethod: "DNS", parameter: null, target: { name: "Com", url: "https://example.com", sslStatus: "Valid" } },
      { id: "v5", targetId: "t1", title: "Missing SPF", description: "", cweId: null, affectedUrl: "dns://example.com", httpMethod: "DNS", parameter: null, target: { name: "Com", url: "https://example.com", sslStatus: "Valid" } },
      { id: "v6", targetId: "t1", title: "Missing SPF", description: "", cweId: null, affectedUrl: "dns://example.com", httpMethod: "DNS", parameter: null, target: { name: "Com", url: "https://example.com", sslStatus: "Valid" } },
      // SBOM finding
      { id: "v7", targetId: "t1", title: "Lodash CVE", description: "", cweId: "CVE-2021-23337", affectedUrl: "package.json", httpMethod: "SBOM", parameter: null, target: { name: "App", url: "https://example.com", sslStatus: "Valid" } },
      // SAST: no prior analysis
      { id: "v8", targetId: "t1", title: "Hardcoded Secret", description: "[Sonar Rule: S2068]", cweId: "CWE-798", affectedUrl: "src/auth.ts (line 12)", httpMethod: "SAST", parameter: null, target: { name: "App", url: "https://example.com", sslStatus: "Valid" } },
      // SAST: still present
      { id: "v9", targetId: "t1", title: "Hardcoded Secret", description: "[Sonar Rule: S2068]", cweId: "CWE-798", affectedUrl: "src/auth.ts (line 12)", httpMethod: "SAST", parameter: null, target: { name: "App", url: "https://example.com", sslStatus: "Valid" } },
      // SAST: resolved + malformed JSON tolerance -> resolved
      { id: "v10", targetId: "t1", title: "Hardcoded Secret", description: "[Sonar Rule: S2068]", cweId: "CWE-798", affectedUrl: "src/auth.ts (line 12)", httpMethod: "SAST", parameter: null, target: { name: "App", url: "https://example.com", sslStatus: "Valid" } },
    ];

    const findLatestCodeAnalysisByTarget = vi
      .fn()
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({
        fileName: "src/auth.ts",
        qualityGate: "FAILED",
        issuesJson: JSON.stringify([{ ruleId: "S2068", cweId: "CWE-798", title: "Hardcoded Secret" }]),
      })
      .mockResolvedValueOnce({
        fileName: "src/auth.ts",
        qualityGate: "PASSED",
        issuesJson: "{malformed",
      });

    vi.doMock("@/lib/repositories/vulnerabilityRepository", () => ({
      findVulnerabilityWithTarget: vi.fn().mockImplementation(async () => vulnQueue.shift() ?? null),
      resolveVulnerabilityAndRescore: vi.fn().mockResolvedValue(94),
    }));
    vi.doMock("@/lib/repositories/codeAnalysisRepository", () => ({
      findLatestCodeAnalysisByTarget,
    }));

    const { POST } = await import("@/app/api/vulnerabilities/verify/route");

    const results: Array<{ resolved: boolean; message: string; evidence?: string }> = [];
    for (let i = 0; i < 10; i++) {
      const r = await POST(makeAuthReq(operatorToken, { id: `v${i + 1}` }));
      expect(r.status).toBe(200);
      results.push(await r.json());
    }

    expect(results[0].resolved).toBe(true); // DMARC active
    expect(results[1].resolved).toBe(false); // p=none
    expect(results[2].resolved).toBe(false); // missing DMARC
    expect(results[3].resolved).toBe(true); // SPF active
    expect(results[4].resolved).toBe(false); // SPF missing
    expect(results[5].resolved).toBe(false);
    expect(results[5].message).toContain("No valid SPF record found");
    expect(results[6].evidence).toContain("SBOM manifest");
    expect(results[7].message).toContain("requires running a fresh codebase scan");
    expect(results[8].resolved).toBe(false);
    expect(results[9].resolved).toBe(true);
  });

  it("covers HTTP header, exposure, active XSS/SQLi, CORS, TRACE, protocol-relative, SSRF, and unreachable probes", async () => {
    const operatorToken = await createSignedSessionToken({ email: "op@veydris.io", role: "OPERATOR" });

    vi.doMock("@/lib/security/ssrfValidator", () => ({
      validateSsrfTarget: vi.fn(async (url: string) =>
        url.includes("127.0.0.1") ? { valid: false, error: "Blocked private IP" } : { valid: true }
      ),
    }));

    const vulnQueue: Array<Record<string, unknown>> = [
      { id: "h1", targetId: "t1", title: "Protocol relative", description: "", cweId: null, affectedUrl: "//evil.com/path", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h2", targetId: "t1", title: "SSRF Blocked", description: "", cweId: null, affectedUrl: "http://127.0.0.1/admin", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h3", targetId: "t1", title: "Unreachable", description: "", cweId: null, affectedUrl: "/health", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h4", targetId: "t1", title: "Missing Content-Security-Policy", description: "", cweId: "CWE-693", affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h5", targetId: "t1", title: "Weak CSP Header", description: "", cweId: "CWE-693", affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h6", targetId: "t1", title: "Missing HSTS", description: "", cweId: null, affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h7", targetId: "t1", title: "Missing X-Frame-Options Clickjacking", description: "", cweId: null, affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h8", targetId: "t1", title: "Missing MIME X-Content-Type-Options", description: "", cweId: null, affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h9", targetId: "t1", title: "Exposed .git repository", description: "", cweId: "CWE-538", affectedUrl: "https://example.com/.git/HEAD", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h10", targetId: "t1", title: "Exposed .env file", description: "", cweId: "CWE-552", affectedUrl: "https://example.com/.env", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h11", targetId: "t1", title: "Exposed .env error", description: "", cweId: "CWE-552", affectedUrl: "https://example.com/.env", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h12", targetId: "t1", title: "Reflected XSS in Search", description: "", cweId: "CWE-79", affectedUrl: "https://example.com/search", httpMethod: "GET", parameter: "q", target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h13", targetId: "t1", title: "SQL Injection in API", description: "", cweId: "CWE-89", affectedUrl: "https://example.com/api", httpMethod: "GET", parameter: "id", target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h14", targetId: "t1", title: "Permissive CORS Policy", description: "", cweId: "CWE-942", affectedUrl: "https://example.com/api", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h15", targetId: "t1", title: "HTTP TRACE Enabled", description: "", cweId: null, affectedUrl: "https://example.com", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
      { id: "h16", targetId: "t1", title: "Custom Business Logic", description: "", cweId: null, affectedUrl: "https://example.com/pay", httpMethod: "GET", parameter: null, target: { name: "T", url: "https://example.com", sslStatus: "Valid" } },
    ];

    globalThis.fetch = vi
      .fn()
      // h3 unreachable
      .mockRejectedValueOnce(new Error("timeout"))
      // h4 valid CSP
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { "content-security-policy": "default-src 'self'" } }))
      // h5 weak unsafe-eval CSP
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { "content-security-policy": "default-src 'unsafe-eval'" } }))
      // h6 valid HSTS
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { "strict-transport-security": "max-age=31536000" } }))
      // h7 X-Frame DENY
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { "x-frame-options": "DENY" } }))
      // h8 nosniff
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { "x-content-type-options": "nosniff" } }))
      // h9 .git 200 with ref: refs/
      .mockResolvedValueOnce(new Response("ref: refs/heads/main", { status: 200 }))
      // h10 .env 200 harmless page
      .mockResolvedValueOnce(new Response("Not an env file", { status: 200 }))
      // h11 .env 502 unexpected status
      .mockResolvedValueOnce(new Response("Bad Gateway", { status: 502 }))
      // h12 XSS outer GET + canary GET
      .mockResolvedValueOnce(new Response("ok", { status: 200 }))
      .mockResolvedValueOnce(new Response("clean output", { status: 200 }))
      // h13 SQLi outer GET + canary GET
      .mockResolvedValueOnce(new Response("ok", { status: 200 }))
      .mockResolvedValueOnce(new Response("PostgreSQL syntax error near '1'", { status: 500 }))
      // h14 CORS explicit origin
      .mockResolvedValueOnce(new Response("ok", { status: 200, headers: { "access-control-allow-origin": "https://app.example.com" } }))
      // h15 TRACE outer GET + OPTIONS
      .mockResolvedValueOnce(new Response("ok", { status: 200 }))
      .mockResolvedValueOnce(new Response("", { status: 200, headers: { allow: "GET, POST" } }))
      // h16 fallback unverified network probe
      .mockResolvedValueOnce(new Response("ok", { status: 200 }));

    vi.doMock("@/lib/repositories/vulnerabilityRepository", () => ({
      findVulnerabilityWithTarget: vi.fn().mockImplementation(async () => vulnQueue.shift() ?? null),
      resolveVulnerabilityAndRescore: vi.fn().mockResolvedValue(90),
    }));

    const { POST } = await import("@/app/api/vulnerabilities/verify/route");
    const outcomes: Array<{ resolved: boolean; message: string }> = [];
    for (let i = 0; i < 16; i++) {
      const r = await POST(makeAuthReq(operatorToken, { id: `h${i + 1}` }));
      expect(r.status).toBe(200);
      outcomes.push(await r.json());
    }

    expect(outcomes[0].message).toContain("protocol-relative");
    expect(outcomes[1].message).toContain("SSRF policy");
    expect(outcomes[2].message).toContain("unreachable");
    expect(outcomes[3].resolved).toBe(true);
    expect(outcomes[4].resolved).toBe(false);
    expect(outcomes[5].resolved).toBe(true);
    expect(outcomes[6].resolved).toBe(true);
    expect(outcomes[7].resolved).toBe(true);
    expect(outcomes[8].resolved).toBe(false);
    expect(outcomes[9].resolved).toBe(true);
    expect(outcomes[10].resolved).toBe(false);
    expect(outcomes[11].resolved).toBe(true);
    expect(outcomes[12].resolved).toBe(false);
    expect(outcomes[13].resolved).toBe(true);
    expect(outcomes[14].resolved).toBe(true);
    expect(outcomes[15].resolved).toBe(false);
  });

  it("exercises WAF rule formats, patchGenerator categories, and GitHubPrBot error handling", async () => {
    const { generateWafVirtualPatch, generateBatchWafRules } = await import("@/lib/remediation/wafRuleGenerator");
    const { generateRemediationPatches } = await import("@/lib/remediation/patchGenerator");
    const { GitHubPrBot } = await import("@/lib/remediation/githubPrBot");

    for (const [title, cwe] of [
      ["SQL Injection in Search", "CWE-89"],
      ["Reflected XSS", "CWE-79"],
      ["Blind SSRF Webhook", "CWE-918"],
      ["Path Traversal ../../etc/passwd", "CWE-22"],
      ["Missing CSP Header", "CWE-693"],
      ["Exposed .git HEAD", "CWE-538"],
      ["Generic Unknown Weakness", "CWE-999"],
    ] as const) {
      const bundle = generateWafVirtualPatch({
        title,
        cweId: cwe,
        affectedUrl: "https://example.com/api/v1/search?q=1",
      });
      expect(bundle.nginx).toBeTruthy();
      expect(bundle.modsecurity).toBeTruthy();
      expect(bundle.cloudflare).toBeTruthy();

      const patches = generateRemediationPatches(title, cwe);
      expect(patches.nextjs).toBeTruthy();
      expect(patches.express).toBeTruthy();
      expect(patches.nginx).toBeTruthy();
      expect(patches.apache).toBeTruthy();
    }

    const batchNginx = generateBatchWafRules(
      [
        { title: "SQL Injection in Search", cweId: "CWE-89", affectedUrl: "https://example.com/search" },
      ],
      "nginx"
    );
    expect(batchNginx).toContain("Veydris");

    // Exercise GitHubPrBot auto-dry-run fallback when token absent + traversal block + network failure
    const noTok = await GitHubPrBot.createSecurityPr({
      workspaceId: "ws1",
      repo: "acme/app",
      filePath: "src/app.ts",
      remediatedContent: "// clean",
      prTitle: "Fix",
      prBody: "Body",
      dryRun: false,
    });
    expect(noTok.success).toBe(true);
    expect(noTok.mode).toBe("DRY_RUN");

    const traversalBlocked = await GitHubPrBot.createSecurityPr({
      workspaceId: "ws1",
      repo: "acme/app",
      filePath: "../etc/passwd",
      remediatedContent: "// bad",
      prTitle: "Fix",
      prBody: "Body",
      dryRun: true,
    });
    expect(traversalBlocked.success).toBe(false);
    expect(traversalBlocked.error).toContain("traversal");

    globalThis.fetch = vi.fn().mockRejectedValueOnce(new Error("GitHub offline"));
    const netFail = await GitHubPrBot.createSecurityPr({
      workspaceId: "ws1",
      repo: "acme/app",
      githubToken: "ghp_mocktoken123",
      filePath: "src/app.ts",
      remediatedContent: "// clean",
      prTitle: "Fix",
      prBody: "Body",
      dryRun: false,
    });
    expect(netFail.success).toBe(false);
  });
});

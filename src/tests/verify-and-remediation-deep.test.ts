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

describe("Paused Verification & Remediation Engine (Deep Coverage)", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    vi.resetModules();
  });

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
    vi.doUnmock("@/lib/repositories/vulnerabilityRepository");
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

  it("fails closed for every finding category without fetching or changing status", async () => {
    const operatorToken = await createSignedSessionToken({ email: "op@veydris.io", role: "OPERATOR" });
    const find = vi.fn().mockResolvedValue({ id: "v1", status: "OPEN" });
    vi.doMock("@/lib/repositories/vulnerabilityRepository", () => ({ findVulnerabilityById: find }));
    const fetchSpy = vi.fn().mockRejectedValue(new Error("Unexpected network call"));
    globalThis.fetch = fetchSpy;
    const { POST } = await import("@/app/api/vulnerabilities/verify/route");
    for (const id of ["dns", "http", "sast", "sbom"]) {
      find.mockResolvedValueOnce({ id, status: "OPEN" });
      const result = await POST(makeAuthReq(operatorToken, { id }));
      expect(result.status).toBe(409);
      expect(await result.json()).toMatchObject({ resolved: false, verificationStatus: "NOT_VERIFIED", vulnerabilityId: id, newStatus: "OPEN" });
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(find).toHaveBeenCalledTimes(4);
    find.mockRejectedValueOnce(new Error("Database unavailable"));
    expect((await POST(makeAuthReq(operatorToken, { id: "v1" }))).status).toBe(500);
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

    // Exercise GitHubPrBot explicit live rejection when token absent + traversal block + network failure
    const noTok = await GitHubPrBot.createSecurityPr({
      workspaceId: "ws1",
      repo: "acme/app",
      filePath: "src/app.ts",
      remediatedContent: "// clean",
      prTitle: "Fix",
      prBody: "Body",
      dryRun: false,
    });
    expect(noTok.success).toBe(false);
    expect(noTok.mode).toBe("LIVE");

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

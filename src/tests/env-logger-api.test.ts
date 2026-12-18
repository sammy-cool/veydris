import { describe, it, expect, vi, afterEach } from "vitest";
import { BRAND, getEnv, getEnvAudit } from "@/config";
import { logger } from "@/lib/logger";
import {
  withApiHandler,
  apiSuccess,
  parseJsonBody,
  isPrismaNotFoundError,
  clampPaginationLimit,
} from "@/lib/api/apiResponse";
import { parseNucleiStyleTemplate } from "@/lib/scanner/customRulesEngine";
import { isPrivateOrReservedIp, validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { safeScannerFetch } from "@/lib/scanner/safeFetch";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { verifyTotpToken } from "@/lib/auth/totp";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { enumerateSubdomains } from "@/lib/scanner/subdomainEnumerator";
import { GET as oastCallbackGet } from "@/app/api/oast/callback/route";
import { POST as batchAnalysisPost } from "@/app/api/code-analysis/batch/route";
import { DELETE as keysDelete } from "@/app/api/keys/route";
import { POST as schedulePost } from "@/app/api/settings/schedule/route";
import { POST as webhookPost } from "@/app/api/settings/webhook/route";
import { POST as rulesPost } from "@/app/api/settings/rules/route";
import { POST as backupPost } from "@/app/api/backup/route";
import { POST as teamPost } from "@/app/api/settings/team/route";
import { GET as healthGet } from "@/app/api/health/route";
import { DELETE as codeAnalysisDelete } from "@/app/api/code-analysis/route";
import { POST as supplyChainPost } from "@/app/api/supply-chain/route";
import { POST as subdomainsPost } from "@/app/api/targets/subdomains/route";
import { POST as sonarSyncPost } from "@/app/api/sonar/sync/route";
import { POST as totpPost } from "@/app/api/auth/2fa/route";
import { generateTotpSecret, computeTotpToken } from "@/lib/auth/totp";
import { safeParseJsonArray, safeParseJsonObject, formatDateTime, copyTextToClipboard } from "@/lib/utils";
import { analyzeDockerfileSecurity } from "@/lib/sonar/dockerfileAnalyzer";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { POST as wafPost } from "@/app/api/remediation/waf/route";
import { POST as prCheckPost } from "@/app/api/github/pr-check/route";
import { POST as githubPrPost } from "@/app/api/remediation/github-pr/route";
import { POST as scansPost } from "@/app/api/scans/route";
import { POST as scansStreamPost } from "@/app/api/scans/stream/route";
import { GET as sessionGet } from "@/app/api/auth/session/route";
import { PATCH as vulnPatch } from "@/app/api/vulnerabilities/route";
import { PUT as sonarSettingsPut } from "@/app/api/settings/sonar/route";
import { OastManager } from "@/lib/scanner/oastManager";
import { encryptSecretAtRest, decryptSecretAtRest } from "@/lib/security/secretBox";
import { getClientIp } from "@/lib/security/rateLimiter";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { createTargetSchema, triggerScanSchema, updateVulnerabilitySchema } from "@/schemas";

describe("Centralized Env Config, Redacting Logger & API Handler", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete process.env.MAX_CONCURRENT_SCANS;
  });

  it("parses and validates MAX_CONCURRENT_SCANS with safe fallback via getEnv()", () => {
    process.env.MAX_CONCURRENT_SCANS = "5";
    expect(getEnv().MAX_CONCURRENT_SCANS).toBe(5);

    process.env.MAX_CONCURRENT_SCANS = "invalid-num";
    expect(getEnv().MAX_CONCURRENT_SCANS).toBe(2);
  });

  it("redacts sensitive credentials and secrets in structured JSON error logs", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    logger.error("Auth check failed", {
      userEmail: "ops@veydris.local",
      password: "super-secret-password",
      apiKey: "vyd_live_123456",
      nested: { totpSecret: "JBSWY3DPEHPK3PXP" },
    });

    expect(spy).toHaveBeenCalledTimes(1);
    const loggedJson = JSON.parse(spy.mock.calls[0][0] as string);
    expect(loggedJson.service).toBe(BRAND.name.toLowerCase());
    expect(loggedJson.userEmail).toBe("ops@veydris.local");
    expect(loggedJson.password).toBe("[REDACTED]");
    expect(loggedJson.apiKey).toBe("[REDACTED]");
    expect(loggedJson.nested.totpSecret).toBe("[REDACTED]");
  });

  it("propagates X-Request-Id and catches unhandled errors cleanly in withApiHandler", async () => {
    const okHandler = withApiHandler(async (_req, ctx) => {
      return apiSuccess({ ok: true, id: ctx.requestId }, 200, ctx.requestId);
    });
    const okRes = await okHandler(
      new Request("http://localhost/api/test", { headers: { "x-request-id": "req-abc-123" } })
    );
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("X-Request-Id")).toBe("req-abc-123");

    vi.spyOn(console, "error").mockImplementation(() => {});
    const failHandler = withApiHandler(
      async () => {
        throw new Error("Simulated failure");
      },
      { errorMessage: "Safe error message" }
    );
    const failRes = await failHandler(new Request("http://localhost/api/fail"));
    expect(failRes.status).toBe(500);
    expect(failRes.headers.get("X-Request-Id")).toBeTruthy();
    const body = await failRes.json();
    expect(body.error).toBe("Safe error message");
    expect(body.requestId).toBeTruthy();
  });

  it("validates shared Zod schemas from @/schemas barrel", () => {
    const validTarget = createTargetSchema.safeParse({
      name: "Edge API",
      url: "https://api.example.com",
    });
    expect(validTarget.success).toBe(true);

    const invalidTarget = createTargetSchema.safeParse({ name: "", url: "" });
    expect(invalidTarget.success).toBe(false);

    expect(triggerScanSchema.safeParse({ targetId: "t-1" }).success).toBe(true);
    expect(
      updateVulnerabilitySchema.safeParse({ id: "v-1", status: "RESOLVED" }).success
    ).toBe(true);
  });

  it("audits system environment variables without leaking secret values or duplicate alias warnings", () => {
    const prevSecret = process.env.SESSION_SECRET;
    const prevTursoUrl = process.env.TURSO_DATABASE_URL;
    const prevTursoToken = process.env.TURSO_AUTH_TOKEN;
    const prevRenderUrl = process.env.RENDER_EXTERNAL_URL;
    try {
      delete process.env.SESSION_SECRET;
      process.env.TURSO_DATABASE_URL = "libsql://example.turso.io";
      process.env.TURSO_AUTH_TOKEN = "dummy-token";
      process.env.RENDER_EXTERNAL_URL = "https://veydris.onrender.com";

      const audit = getEnvAudit();
      expect(audit.missingCritical).toContain("SESSION_SECRET");
      expect(audit.totalVars).toBeGreaterThanOrEqual(10);
      expect(audit.missingOptional).not.toContain("TURSO_TOKEN");
      expect(audit.missingOptional).not.toContain("DATABASE_URL");
      expect(audit.missingOptional).not.toContain("APP_URL");
      expect(audit.missingOptional).not.toContain("NEXT_PUBLIC_APP_URL");
      expect(audit.missingOptional.includes("NEXT_PUBLIC_SENTINEL_PROJECT_ID")).toBe(
        !process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID?.trim()
      );
      expect(JSON.stringify(audit)).not.toContain("dev_2026");
    } finally {
      if (prevSecret !== undefined) process.env.SESSION_SECRET = prevSecret;
      else delete process.env.SESSION_SECRET;
      if (prevTursoUrl !== undefined) process.env.TURSO_DATABASE_URL = prevTursoUrl;
      else delete process.env.TURSO_DATABASE_URL;
      if (prevTursoToken !== undefined) process.env.TURSO_AUTH_TOKEN = prevTursoToken;
      else delete process.env.TURSO_AUTH_TOKEN;
      if (prevRenderUrl !== undefined) process.env.RENDER_EXTERNAL_URL = prevRenderUrl;
      else delete process.env.RENDER_EXTERNAL_URL;
    }
  });

  it("safely parses malformed JSON arrays and objects without throwing", () => {
    expect(safeParseJsonArray("{bad-json")).toEqual([]);
    expect(safeParseJsonArray('["ok"]')).toEqual(["ok"]);
    expect(safeParseJsonObject("{bad-json", { fallback: true })).toEqual({ fallback: true });
    expect(safeParseJsonObject('{"ok":1}', { fallback: true })).toEqual({ ok: 1 });
  });

  it("parseJsonBody returns 400 on malformed JSON or non-object payloads", async () => {
    const badReq = new Request("http://localhost:3000/api/test", {
      method: "POST",
      body: "{not-json",
    });
    const res1 = await parseJsonBody(badReq);
    expect(res1.ok).toBe(false);
    if (!res1.ok) expect(res1.response.status).toBe(400);

    const arrReq = new Request("http://localhost:3000/api/test", {
      method: "POST",
      body: "[1, 2, 3]",
    });
    const res2 = await parseJsonBody(arrReq);
    expect(res2.ok).toBe(false);
    if (!res2.ok) expect(res2.response.status).toBe(400);

    const okReq = new Request("http://localhost:3000/api/test", {
      method: "POST",
      body: JSON.stringify({ targetId: "t-1" }),
    });
    const res3 = await parseJsonBody<{ targetId: string }>(okReq);
    expect(res3.ok).toBe(true);
    if (res3.ok) expect(res3.data.targetId).toBe("t-1");
  });

  it("clamps pagination limits and detects Prisma P2025 errors", () => {
    expect(clampPaginationLimit("-10", 50, 200)).toBe(50);
    expect(clampPaginationLimit("0", 50, 200)).toBe(50);
    expect(clampPaginationLimit("9999", 50, 200)).toBe(200);
    expect(clampPaginationLimit("25", 50, 200)).toBe(25);
    expect(isPrismaNotFoundError({ code: "P2025" })).toBe(true);
    expect(isPrismaNotFoundError({ code: "P2002" })).toBe(false);
    expect(isPrismaNotFoundError(null)).toBe(false);
  });

  it("throws a descriptive error on malformed Nuclei JSON templates", () => {
    expect(() => parseNucleiStyleTemplate("{bad-json")).toThrow(/Invalid Nuclei JSON template/);
  });

  it("blocks expanded IPv6, IPv4-mapped IPv6, bracketed IPv6, and ULA/link-local SSRF targets", async () => {
    expect(isPrivateOrReservedIp("[::1]")).toBe(true);
    expect(isPrivateOrReservedIp("0:0:0:0:0:0:0:1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("0:0:0:0:0:ffff:7f00:0001")).toBe(true);
    expect(isPrivateOrReservedIp("fc01::1")).toBe(true);
    expect(isPrivateOrReservedIp("fe90::1")).toBe(true);
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);

    const v6Loopback = await validateSsrfTarget("https://[::1]:8080/admin");
    expect(v6Loopback.valid).toBe(false);
    const v4Mapped = await validateSsrfTarget("https://[::ffff:169.254.169.254]/latest/meta-data/");
    expect(v4Mapped.valid).toBe(false);
  });

  it("defaults omitted session token roles to least-privilege AUDITOR", async () => {
    const token = await createSignedSessionToken({ email: "user@veydris.local" });
    const verified = await verifySignedSessionToken(token);
    expect(verified.valid).toBe(true);
    expect(verified.user?.role).toBe("AUDITOR");
  });

  it("blocks SSRF destinations in safeScannerFetch before issuing network requests", async () => {
    await expect(safeScannerFetch("https://127.0.0.1/secret")).rejects.toThrow(/SSRF Security Violation/);
    await expect(safeScannerFetch("https://169.254.169.254/latest/meta-data/")).rejects.toThrow(/SSRF Security Violation/);
  });

  it("dead-letters SSRF-blocked webhook DLQ items on processRetries", async () => {
    const item = WebhookDlqManager.enqueue("https://127.0.0.1/webhook", { event: "test" }, "init");
    item.nextRetryAt = Date.now() - 1000;
    const result = await WebhookDlqManager.processRetries();
    expect(result.deadLettered).toBeGreaterThanOrEqual(1);
    expect(item.status).toBe("DEAD_LETTER");
  });

  it("rejects multi-byte UTF-8 TOTP tokens and short secrets without throwing", () => {
    expect(verifyTotpToken("12345é", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")).toBe(false);
    expect(verifyTotpToken("123456", "SHORT")).toBe(false);
  });

  it("handles malformed percent-encoded session cookies without throwing URIError", async () => {
    const req = new Request("https://localhost/api/targets", {
      headers: { cookie: "veydris_session=%E0%A4%A" },
    });
    const auth = await validateRequestAuth(req);
    expect(auth.authenticated).toBe(false);
  });

  it("blocks internal .localhost, .lan, and .home.arpa domains in enumerateSubdomains", async () => {
    await expect(enumerateSubdomains("app.localhost")).resolves.toEqual([]);
    await expect(enumerateSubdomains("router.lan")).resolves.toEqual([]);
    await expect(enumerateSubdomains("nas.home.arpa")).resolves.toEqual([]);
  });

  it("validates OAST callback tokens, batch code-analysis schemas, and 404 key revocations", async () => {
    const badOast = await oastCallbackGet(
      new Request("https://localhost/api/oast/callback?token=../bad!")
    );
    expect(badOast.status).toBe(400);

    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });
    const badBatch = await batchAnalysisPost(
      new Request("https://localhost/api/code-analysis/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ files: [{ path: 123, content: "const x = 1;" }] }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(badBatch.status).toBe(400);

    const missingKey = await keysDelete(
      new Request("https://localhost/api/keys?id=nonexistent-key-id", {
        method: "DELETE",
        headers: { Cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(missingKey.status).toBe(404);
  });

  it("serializes Date metadata as ISO strings and redacts Bearer tokens in logger", () => {
    const spy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const ts = new Date("2026-11-28T00:00:00.000Z");
    logger.warn("Audit event", {
      occurredAt: ts,
      header: "Bearer secret_jwt_token_123",
    });
    expect(spy).toHaveBeenCalledTimes(1);
    const logged = JSON.parse(spy.mock.calls[0][0] as string);
    expect(logged.occurredAt).toBe("2026-11-28T00:00:00.000Z");
    expect(logged.header).toBe("Bearer [REDACTED]");
  });

  it("enforces validation on schedule frequency, enabled webhook URL, backup restore checksum, team email, and 404 rule delete", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });
    const headers = { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` };

    const badSchedule = await schedulePost(
      new Request("https://localhost/api/settings/schedule", {
        method: "POST",
        headers,
        body: JSON.stringify({ frequency: "hourly" }),
      })
    );
    expect(badSchedule.status).toBe(400);

    const badWebhook = await webhookPost(
      new Request("https://localhost/api/settings/webhook", {
        method: "POST",
        headers,
        body: JSON.stringify({ enabled: true, url: "" }),
      })
    );
    expect(badWebhook.status).toBe(400);

    const badBackup = await backupPost(
      new Request("https://localhost/api/backup", {
        method: "POST",
        headers,
        body: JSON.stringify({ action: "restore", data: { targets: [], customRules: [] } }),
      })
    );
    expect(badBackup.status).toBe(400);

    const missingRule = await rulesPost(
      new Request("https://localhost/api/settings/rules", {
        method: "POST",
        headers,
        body: JSON.stringify({ action: "delete", ruleId: "nonexistent-rule-id" }),
      })
    );
    expect(missingRule.status).toBe(404);

    const badTeamEmail = await teamPost(
      new Request("https://localhost/api/settings/team", {
        method: "POST",
        headers,
        body: JSON.stringify({ name: "Test User", email: "not-an-email" }),
      })
    );
    expect(badTeamEmail.status).toBe(400);
  });

  it("gates detailed /api/health telemetry to ADMIN and enforces 400/403/404 guards on bulk delete, supply-chain, subdomains, sonar sync, and 2FA", async () => {
    const publicHealthRes = await healthGet(new Request("https://localhost/api/health"));
    expect(publicHealthRes.status).toBe(200);
    const publicHealthData = await publicHealthRes.json();
    expect(publicHealthData.status).toBe("healthy");
    expect(publicHealthData.environmentAudit).toBeUndefined();
    expect(publicHealthData.system).toBeUndefined();

    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });
    const headers = { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` };

    const adminHealthRes = await healthGet(
      new Request("https://localhost/api/health", { headers: { Cookie: `veydris_session=${adminToken}` } })
    );
    expect(adminHealthRes.status).toBe(200);
    const adminHealthData = await adminHealthRes.json();
    expect(adminHealthData.environmentAudit).toBeDefined();
    expect(adminHealthData.system).toBeDefined();

    const unconfirmedDelete = await codeAnalysisDelete(
      new Request("https://localhost/api/code-analysis", {
        method: "DELETE",
        headers: { Cookie: `veydris_session=${adminToken}` },
      }) as unknown as import("next/server").NextRequest
    );
    expect(unconfirmedDelete.status).toBe(400);

    const missingSubdomainTarget = await subdomainsPost(
      new Request("https://localhost/api/targets/subdomains", {
        method: "POST",
        headers,
        body: JSON.stringify({ targetId: "nonexistent-target-id" }),
      })
    );
    expect(missingSubdomainTarget.status).toBe(404);

    const missingSonarTarget = await sonarSyncPost(
      new Request("https://localhost/api/sonar/sync", {
        method: "POST",
        headers,
        body: JSON.stringify({ targetId: "nonexistent-target-id", projectKey: "demo" }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(missingSonarTarget.status).toBe(404);

    const missingSupplyTarget = await supplyChainPost(
      new Request("https://localhost/api/supply-chain", {
        method: "POST",
        headers,
        body: JSON.stringify({
          projectName: "demo",
          manifestContent: JSON.stringify({
            name: "demo",
            dependencies: { lodash: "4.17.15" },
          }),
          promoteToBacklog: true,
          targetId: "nonexistent-target-id",
        }),
      })
    );
    expect(missingSupplyTarget.status).toBe(404);

    const secret = generateTotpSecret();
    const token = computeTotpToken(secret);
    const missing2faUser = await totpPost(
      new Request("https://localhost/api/auth/2fa", {
        method: "POST",
        headers,
        body: JSON.stringify({
          email: "does-not-exist@veydris.local",
          secret,
          token,
        }),
      })
    );
    expect(missing2faUser.status).toBe(404);
  });

  it("detects USER 0 in Dockerfile analyzer, formats date+time in formatDateTime, and normalizes target environment", () => {
    const dockerIssues = analyzeDockerfileSecurity("FROM node:20-alpine\nUSER 0\nRUN echo ok\n");
    expect(dockerIssues.some((i) => i.id === "DOCKER-ROOT-USER")).toBe(true);

    const formatted = formatDateTime("2026-11-28T14:35:00.000Z");
    expect(formatted).toMatch(/\d{1,2}:\d{2}/);

    const normalized = createTargetSchema.safeParse({
      name: "Prod API",
      url: "https://api.example.com",
      environment: "PRODUCTION",
    });
    expect(normalized.success).toBe(true);
    if (normalized.success) {
      expect(normalized.data.environment).toBe("production");
    }

    const badProtocol = createTargetSchema.safeParse({
      name: "Bad",
      url: "javascript:alert(1)",
    });
    expect(badProtocol.success).toBe(false);
  });

  it("caps OastManager interactions per canary token and prunes expired tokens", () => {
    const expired = OastManager.createCanaryToken("SSRF", "https://example.com", -1);
    const active = OastManager.createCanaryToken("SSRF", "https://example.com", 300);

    expect(OastManager.recordInteraction(expired.tokenId, "HTTP")).toBe(false);

    for (let i = 0; i < 110; i++) {
      expect(OastManager.recordInteraction(active.tokenId, "HTTP", "198.51.100.10")).toBe(true);
    }
    const verified = OastManager.verifyCallback(active.tokenId);
    expect(verified.verified).toBe(true);
    expect(verified.interactionCount).toBe(100);
  });

  it("validates IP headers in getClientIp and applies Unreachable TLS penalty in calculateSecurityScore", async () => {
    const spoofedReq = new Request("https://localhost/api/health", {
      headers: { "x-forwarded-for": "not-an-ip, 10.0.0.1", "x-real-ip": "invalid" },
    });
    expect(getClientIp(spoofedReq)).toBe("127.0.0.1");

    const validReq = new Request("https://localhost/api/health", {
      headers: { "x-forwarded-for": "203.0.113.45, 10.0.0.1" },
    });
    expect(getClientIp(validReq)).toBe("203.0.113.45");

    expect(calculateSecurityScore([], "Unreachable")).toBe(85);

    const tsStripped = CodeQualityAnalyzer.stripCommentsPreservingLayout(
      "class Vault { #token = 1; } // comment",
      "typescript"
    );
    expect(tsStripped).toContain("#token = 1;");
    expect(tsStripped).not.toContain("comment");

    const pyStripped = CodeQualityAnalyzer.stripCommentsPreservingLayout(
      "x = 1 # secret comment",
      "python"
    );
    expect(pyStripped).not.toContain("secret comment");

    const auditorToken = await createSignedSessionToken({ email: "auditor@veydris.local", role: "AUDITOR" });
    const auditorWafRes = await wafPost(
      new Request("https://localhost/api/remediation/waf", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${auditorToken}` },
        body: JSON.stringify({ format: "nginx" }),
      })
    );
    expect(auditorWafRes.status).toBe(403);

    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });
    const headers = { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` };

    const tooManyPrFiles = await prCheckPost(
      new Request("https://localhost/api/github/pr-check", {
        method: "POST",
        headers,
        body: JSON.stringify({
          repo: "owner/repo",
          files: Array.from({ length: 51 }, (_, i) => ({ filename: `f${i}.ts`, content: "const x = 1;" })),
        }),
      })
    );
    expect(tooManyPrFiles.status).toBe(413);

    const badPrRepo = await githubPrPost(
      new Request("https://localhost/api/remediation/github-pr", {
        method: "POST",
        headers,
        body: JSON.stringify({ repo: "owner/repo/extra" }),
      })
    );
    expect(badPrRepo.status).toBe(400);

    const badScanProfile = await scansPost(
      new Request("https://localhost/api/scans", {
        method: "POST",
        headers,
        body: JSON.stringify({ targetUrl: "https://example.com", profile: "INVALID_PROFILE", mockMode: true }),
      })
    );
    expect(badScanProfile.status).toBe(400);

    const badStreamProfile = await scansStreamPost(
      new Request("https://localhost/api/scans/stream", {
        method: "POST",
        headers,
        body: JSON.stringify({ targetUrl: "https://example.com", profile: "INVALID_PROFILE", mockMode: true }),
      })
    );
    expect(badStreamProfile.status).toBe(400);

    const malformedSessionRes = await sessionGet(
      new Request("https://localhost/api/auth/session", {
        headers: { cookie: "veydris_session=%E0%A4%A" },
      })
    );
    expect(malformedSessionRes.status).toBe(401);

    const missingVulnPatch = await vulnPatch(
      new Request("https://localhost/api/vulnerabilities", {
        method: "PATCH",
        headers,
        body: JSON.stringify({ id: "nonexistent-vuln-id", status: "RESOLVED" }),
      })
    );
    expect(missingVulnPatch.status).toBe(404);

    const ssrfSonarRes = await sonarSettingsPut(
      new Request("https://localhost/api/settings/sonar", {
        method: "PUT",
        headers,
        body: JSON.stringify({ serverUrl: "http://127.0.0.1:9000", token: "tok" }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(ssrfSonarRes.status).toBe(403);

    await expect(copyTextToClipboard("test-token")).resolves.toBe(false);
  });

  it("encrypts and decrypts secrets at rest via AES-256-GCM while preserving legacy plaintext compatibility", () => {
    const prevEnc = process.env.ENCRYPTION_KEY;
    const prevSess = process.env.SESSION_SECRET;
    try {
      process.env.ENCRYPTION_KEY = "unit-test-encryption-key-material";
      const cipher = encryptSecretAtRest("JBSWY3DPEHPK3PXP");
      expect(cipher.startsWith("enc:v1:")).toBe(true);
      expect(cipher).not.toContain("JBSWY3DPEHPK3PXP");
      expect(encryptSecretAtRest(cipher)).toBe(cipher);
      expect(decryptSecretAtRest(cipher)).toBe("JBSWY3DPEHPK3PXP");
      expect(decryptSecretAtRest("legacy-plaintext-token")).toBe("legacy-plaintext-token");
      expect(decryptSecretAtRest("enc:v1:00:11:22")).toBe("");
      expect(decryptSecretAtRest("enc:v1:invalid")).toBe("");

      delete process.env.ENCRYPTION_KEY;
      delete process.env.SESSION_SECRET;
      expect(encryptSecretAtRest("plain-when-no-key")).toBe("plain-when-no-key");
      expect(decryptSecretAtRest(cipher)).toBe("");
    } finally {
      if (prevEnc === undefined) delete process.env.ENCRYPTION_KEY;
      else process.env.ENCRYPTION_KEY = prevEnc;
      if (prevSess === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSess;
    }
  });
});

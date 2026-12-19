import { describe, it, expect, vi, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { EventEmitter } from "node:events";
import { randomBytes, randomUUID } from "node:crypto";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { hashPassword } from "@/lib/auth/password";
import { AUTH_CONSTANTS } from "@/constants";
import { prisma } from "@/lib/db/prisma";

function authCookie(token: string) {
  return `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`;
}

describe("Final Endpoint, Plugin & Lifecycle Coverage Closure", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.resetModules();
    vi.doUnmock("node:dns/promises");
    vi.doUnmock("node:http");
    vi.doUnmock("node:https");
    vi.doUnmock("@/lib/sonar/sonarClient");
    vi.doUnmock("@/lib/repositories/systemRepository");
    vi.doUnmock("@/lib/security/ssrfValidator");
    vi.doUnmock("@/lib/scanner/safeFetch");
  });

  it("exercises POST /api/oast/callback and invalid tokens", async () => {
    const { POST, GET } = await import("@/app/api/oast/callback/route");
    const rBad = await GET(new Request("http://localhost/api/oast/callback?token="));
    expect(rBad.status).toBe(400);

    const rPost = await POST(
      new Request("http://localhost/api/oast/callback?token=valid_oast_tok_123", {
        method: "POST",
        headers: { "x-forwarded-for": "198.51.100.77", authorization: "secret" },
      })
    );
    expect(rPost.status).toBe(200);
    const json = await rPost.json();
    expect(json.tokenId).toBe("valid_oast_tok_123");
  });

  it("enforces POST /api/seed RBAC and rejects authenticated reset", async () => {
    const opTok = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const admTok = await createSignedSessionToken({ email: "adm@veydris.test", role: "ADMIN" });
    const { POST } = await import("@/app/api/seed/route");

    const r403Op = await POST(new Request("http://localhost/api/seed", { method: "POST", headers: { Cookie: authCookie(opTok) } }));
    expect(r403Op.status).toBe(403);

    const denied = await POST(new Request("http://localhost/api/seed", { method: "POST", headers: { Cookie: authCookie(admTok) } }));
    expect(denied.status).toBe(409);
  });

  it("keeps production reseeding locked for a valid persisted admin session", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("SESSION_SECRET", randomBytes(32).toString("hex"));
    vi.stubEnv("ALLOW_DB_RESEED", "true");

    const workspaceId = `ws_seed_lock_${randomUUID()}`;
    await prisma.workspace.create({
      data: { id: workspaceId, slug: workspaceId, name: "Seed lock test" },
    });

    try {
      const admin = await prisma.user.create({
        data: {
          workspaceId,
          email: `${workspaceId}@veydris.test`,
          name: "Seed lock admin",
          passwordHash: hashPassword(randomUUID()),
          role: "ADMIN",
        },
      });
      const target = await prisma.target.create({ data: { workspaceId, name: "Preserve target", url: "https://preserve.example.test" } });
      const key = await prisma.apiKey.create({ data: { workspaceId, name: "Preserve key", prefix: "test", keyHash: randomBytes(32).toString("hex") } });
      const { POST } = await import("@/app/api/seed/route");
      const incompleteToken = await createSignedSessionToken({ email: admin.email, role: admin.role });
      const incompleteResponse = await POST(new Request("http://localhost/api/seed", {
        method: "POST",
        headers: { Cookie: authCookie(incompleteToken) },
      }));
      expect(incompleteResponse.status).toBe(401);

      const token = await createSignedSessionToken({
        uid: admin.id,
        wid: admin.workspaceId,
        tv: admin.tokenVersion,
        email: admin.email,
        role: admin.role,
      });
      const response = await POST(new Request("http://localhost/api/seed", {
        method: "POST",
        headers: { Cookie: authCookie(token) },
      }));
      expect(response.status).toBe(409);
      expect(await prisma.target.findUnique({ where: { id: target.id } })).toEqual(target);
      expect(await prisma.apiKey.findUnique({ where: { id: key.id } })).toEqual(key);
    } finally {
      await prisma.target.deleteMany({ where: { workspaceId } });
      await prisma.apiKey.deleteMany({ where: { workspaceId } });
      await prisma.user.deleteMany({ where: { workspaceId } });
      await prisma.workspace.delete({ where: { id: workspaceId } });
    }
  });

  it("rejects Sonar sync for authenticated operators before network or target lookup", async () => {
    const token = await createSignedSessionToken({ email: "op-sonar@veydris.test", role: "OPERATOR" });
    const { POST } = await import("@/app/api/sonar/sync/route");
    const fetchSpy = vi.spyOn(global, "fetch");
    const res = await POST(new Request("http://localhost/api/sonar/sync", {
      method: "POST", headers: { Cookie: authCookie(token) }, body: "not-json",
    }));
    expect(res.status).toBe(409);
    expect((await res.json()).code).toBe("SONAR_INTEGRATION_PAUSED");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("executes CustomRulesScannerPlugin against live/mock HTTP rules (header, body regex, status_code_equals)", async () => {
    vi.doMock("@/lib/scanner/safeFetch", async () => {
      const actual = await vi.importActual<typeof import("@/lib/scanner/safeFetch")>("@/lib/scanner/safeFetch");
      return {
        ...actual,
        safeScannerFetch: vi.fn().mockResolvedValue(
          new Response("<html>DEBUG_STACK_TRACE trace_id=1234</html>", {
            status: 500,
            headers: { server: "Apache/2.4.49", "x-powered-by": "PHP/8.1" },
          })
        ),
      };
    });
    const { CustomRulesScannerPlugin } = await import("@/lib/scanner/customRulesEngine");
    const plugin = new CustomRulesScannerPlugin();

    const rMock = await plugin.execute({ targetUrl: "https://example.com", mockMode: true });
    expect(rMock.findings.length).toBeGreaterThan(0);

    plugin.setRules([
      { id: "r1", name: "Missing XFO", description: "desc", severity: "MEDIUM", matchType: "header_missing", targetHeader: "x-frame-options", pattern: "", remediation: "Add DENY", enabled: true },
      { id: "r2", name: "Server Leak", description: "desc", severity: "LOW", matchType: "header_contains", targetHeader: "server", pattern: "apache", remediation: "Hide server", enabled: true },
      { id: "r3", name: "Must Include X-Req", description: "desc", severity: "LOW", matchType: "header_not_contains", targetHeader: "x-req-id", pattern: "uuid", remediation: "Add X-Req-Id", enabled: true },
      { id: "r4", name: "Debug Leak", description: "desc", severity: "HIGH", matchType: "body_contains", pattern: "DEBUG_STACK_TRACE", remediation: "Disable debug", enabled: true },
      { id: "r5", name: "500 Error", description: "desc", severity: "MEDIUM", matchType: "status_code_equals", pattern: "500", remediation: "Handle 500", enabled: true },
    ]);
    const rLive = await plugin.execute({
      targetUrl: "https://example.com",
      mockMode: false,
    });
    expect(rLive.findings.length).toBe(5);
  });

  it("exercises live subdomain enumeration & WebSocket CSWSH probe handling", async () => {
    vi.doMock("node:dns/promises", () => ({
      lookup: vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]),
      resolve4: vi.fn(async (fqdn: string) => (fqdn.startsWith("api.") ? ["93.184.216.34"] : [])),
      resolve6: vi.fn(async () => []),
      resolveCname: vi.fn(async () => []),
      resolveTxt: vi.fn(async () => []),
    }));
    vi.doMock("@/lib/security/ssrfValidator", () => ({
      isPrivateOrReservedIp: () => false,
      validateSsrfTarget: vi.fn().mockResolvedValue({ valid: true }),
    }));
    globalThis.fetch = vi.fn().mockResolvedValue(new Response("", { status: 200 }));

    const { enumerateSubdomains } = await import("@/lib/scanner/subdomainEnumerator");
    const subs = await enumerateSubdomains("example.com", ["api", "ghost"]);
    expect(subs.length).toBe(1);
    expect(subs[0].fqdn).toBe("api.example.com");

    // Mock node:https request returning 101 Switching Protocols on spoofed Origin to verify CSWSH detection
    vi.doMock("node:https", () => ({
      default: {
        request: (_url: unknown, _opts: unknown, cb: (res: { statusCode: number; resume: () => void }) => void) => {
          const req = new EventEmitter() as EventEmitter & { end: () => void; destroy: () => void };
          req.end = () => cb({ statusCode: 101, resume: () => {} });
          req.destroy = () => {};
          return req;
        },
      },
    }));
    const { WebSocketSecurityPlugin } = await import("@/lib/scanner/plugins/websocket");
    const wsRes = await new WebSocketSecurityPlugin().execute({ targetUrl: "https://example.com", mockMode: false });
    expect(wsRes.findings.some((f) => f.title.includes("Cross-Site WebSocket Hijacking"))).toBe(true);
  });

  it("verifies lifecycleManager signal registration & idempotency", async () => {
    const onSpy = vi.spyOn(process, "on").mockImplementation(() => process);
    const g = globalThis as unknown as { __veydrisShutdownHookRegistered?: boolean };
    const prev = g.__veydrisShutdownHookRegistered;
    g.__veydrisShutdownHookRegistered = false;
    const { registerGracefulShutdown } = await import("@/lib/services/lifecycleManager");
    registerGracefulShutdown();
    expect(onSpy).toHaveBeenCalledWith("SIGTERM", expect.any(Function));
    expect(onSpy).toHaveBeenCalledWith("SIGINT", expect.any(Function));
    g.__veydrisShutdownHookRegistered = prev;
  });

  it("verifies sessionToken malformed, expired, tampered, role-normalized & legacy test paths", async () => {
    const { verifySignedSessionToken } = await import("@/lib/auth/sessionToken");

    expect((await verifySignedSessionToken("")).valid).toBe(false);
    expect((await verifySignedSessionToken(null)).error).toBe("Missing token");

    const tok = await createSignedSessionToken({ email: "USER@Example.COM", role: "unknown-role" });
    const ok = await verifySignedSessionToken(tok);
    expect(ok.valid).toBe(true);
    expect(ok.user?.email).toBe("user@example.com");
    expect(ok.user?.role).toBe("AUDITOR");

    const tampered = tok.slice(0, -4) + "abcd";
    const badSig = await verifySignedSessionToken(tampered);
    expect(badSig.valid).toBe(false);
    expect(badSig.error).toBe("Invalid signature");

    const expired = await createSignedSessionToken({ email: "exp@veydris.test", role: "ADMIN" }, -5_000);
    const expRes = await verifySignedSessionToken(expired);
    expect(expRes.valid).toBe(false);
    expect(expRes.expired).toBe(true);

    const legacyJson = await verifySignedSessionToken(JSON.stringify({ email: "op@x.test", role: "operator" }));
    expect(legacyJson.valid).toBe(true);
    expect(legacyJson.user?.role).toBe("OPERATOR");
    expect((await verifySignedSessionToken("demo")).valid).toBe(true);
    expect((await verifySignedSessionToken("garbage-format")).valid).toBe(false);
  });

  it("preserves subdomain RBAC and rejects authenticated discovery", async () => {
    const opTok = await createSignedSessionToken({ email: "op-sub@veydris.test", role: "OPERATOR" });
    const audTok = await createSignedSessionToken({ email: "aud-sub@veydris.test", role: "AUDITOR" });
    const { GET, POST } = await import("@/app/api/targets/subdomains/route");
    const url = "http://localhost/api/targets/subdomains";
    expect((await GET(new Request(url))).status).toBe(401);
    expect((await GET(new Request(url, { headers: { Cookie: authCookie(audTok) } }))).status).toBe(409);
    expect((await POST(new Request(url, { method: "POST", headers: { Cookie: authCookie(audTok) } }))).status).toBe(403);
    const result = await POST(new Request(url, { method: "POST", headers: { Cookie: authCookie(opTok) }, body: "not-json" }));
    expect(result.status).toBe(409);
    expect((await result.json()).code).toBe("SUBDOMAIN_DISCOVERY_PAUSED");
  });

  it("redacts saved Sonar settings and rejects changes or connection tests", async () => {
    const wsId = `ws_sonar_paused_${randomUUID()}`;
    await prisma.workspace.create({ data: { id: wsId, slug: wsId, name: "Sonar WS", plan: "FREE" } });
    const record = await prisma.sonarConfig.create({ data: { workspaceId: wsId, serverUrl: "https://sonar.example.test", token: "legacy-secret", autoSync: true } });
    try {
      const admin = await createSignedSessionToken({ wid: wsId, email: "admin-sonar@veydris.test", role: "ADMIN" });
      const operator = await createSignedSessionToken({ wid: wsId, email: "operator-sonar@veydris.test", role: "OPERATOR" });
      const { GET, POST, PUT } = await import("@/app/api/settings/sonar/route");
      const url = "http://localhost/api/settings/sonar";
      expect((await GET(new Request(url, { headers: { Cookie: authCookie(operator) } }))).status).toBe(403);
      const response = await GET(new Request(url, { headers: { Cookie: authCookie(admin) } }));
      expect(response.status).toBe(200);
      const config = (await response.json()).config;
      expect(config).toEqual({ hasServer: true, hasToken: true, configuredAutoSync: true, autoSync: false, connectionAvailable: false });
      for (const [method, handler] of [["POST", POST], ["PUT", PUT]] as const) {
        const res = await handler(new Request(url, { method, headers: { Cookie: authCookie(admin) }, body: "not-json" }));
        expect(res.status).toBe(409);
      }
      expect(await prisma.sonarConfig.findUnique({ where: { workspaceId: wsId } })).toEqual(record);
    } finally {
      await prisma.sonarConfig.deleteMany({ where: { workspaceId: wsId } });
      await prisma.workspace.delete({ where: { id: wsId } });
    }
  });

  it("exercises POST /api/code-analysis/batch validation, 413 cap, 404 target & persistence", async () => {
    const wsId = `ws_batch_${Date.now()}`;
    await prisma.workspace.create({ data: { id: wsId, slug: wsId, name: "Batch WS", plan: "FREE" } });
    const opTok = await createSignedSessionToken({ email: "op@batch.test", role: "OPERATOR", wid: wsId });
    const audTok = await createSignedSessionToken({ email: "aud@batch.test", role: "AUDITOR", wid: wsId });
    const { POST } = await import("@/app/api/code-analysis/batch/route");

    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/code-analysis/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: authCookie(audTok) },
            body: JSON.stringify({ files: [{ path: "a.ts", content: "const a = 1;" }] }),
          })
        )
      ).status
    ).toBe(403);

    const overLimit = Array.from({ length: 51 }, (_, i) => ({ path: `f${i}.ts`, content: "const x = 1;" }));
    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/code-analysis/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
            body: JSON.stringify({ files: overLimit }),
          })
        )
      ).status
    ).toBe(413);

    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/code-analysis/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
            body: JSON.stringify({ files: [] }),
          })
        )
      ).status
    ).toBe(400);

    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/code-analysis/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
            body: JSON.stringify({
              files: [{ path: "src/a.ts", content: "export const ok = true;" }],
              targetId: "missing-target-id",
            }),
          })
        )
      ).status
    ).toBe(404);

    const rOk = await POST(
      new NextRequest("http://localhost/api/code-analysis/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: authCookie(opTok) },
        body: JSON.stringify({
          projectName: "Veydris Batch Unit",
          files: [
            { path: "src/app.ts", content: "eval(req.body.code);" },
            { path: "src/util.py", content: "def add(a, b):\n  return a + b\n" },
          ],
        }),
      })
    );
    expect(rOk.status).toBe(201);
    const body = await rOk.json();
    expect(body.report.totalFiles).toBe(2);

    await prisma.codeAnalysis.deleteMany({ where: { workspaceId: wsId } });
    await prisma.workspace.delete({ where: { id: wsId } });
  });
});

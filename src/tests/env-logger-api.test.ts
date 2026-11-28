import { describe, it, expect, vi, afterEach } from "vitest";
import { BRAND, getEnv, getEnvAudit } from "@/config";
import { logger } from "@/lib/logger";
import { withApiHandler, apiSuccess } from "@/lib/api/apiResponse";
import { safeParseJsonArray, safeParseJsonObject } from "@/lib/utils";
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

  it("audits system environment variables without leaking secret values", () => {
    const prevSecret = process.env.SESSION_SECRET;
    delete process.env.SESSION_SECRET;
    const audit = getEnvAudit();
    expect(audit.missingCritical).toContain("SESSION_SECRET");
    expect(audit.totalVars).toBeGreaterThanOrEqual(10);
    expect(JSON.stringify(audit)).not.toContain("dev_2026");

    if (prevSecret !== undefined) process.env.SESSION_SECRET = prevSecret;
  });

  it("safely parses malformed JSON arrays and objects without throwing", () => {
    expect(safeParseJsonArray("{bad-json")).toEqual([]);
    expect(safeParseJsonArray('["ok"]')).toEqual(["ok"]);
    expect(safeParseJsonObject("{bad-json", { fallback: true })).toEqual({ fallback: true });
    expect(safeParseJsonObject('{"ok":1}', { fallback: true })).toEqual({ ok: 1 });
  });
});

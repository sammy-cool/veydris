import { afterEach, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import * as backup from "@/app/api/backup/route";
import * as codeAnalysis from "@/app/api/code-analysis/route";
import * as codeAnalysisBatch from "@/app/api/code-analysis/batch/route";
import * as settingsTeam from "@/app/api/settings/team/route";
import * as settingsSonar from "@/app/api/settings/sonar/route";
import * as settingsSchedule from "@/app/api/settings/schedule/route";
import * as settingsWebhook from "@/app/api/settings/webhook/route";
import * as settingsRules from "@/app/api/settings/rules/route";
import * as keys from "@/app/api/keys/route";
import * as stats from "@/app/api/stats/route";
import * as reports from "@/app/api/reports/route";
import * as vulnerabilities from "@/app/api/vulnerabilities/route";
import * as supplyChain from "@/app/api/supply-chain/route";
import * as twoFactor from "@/app/api/auth/2fa/route";
import * as targetsConsent from "@/app/api/targets/consent/route";
import * as targetsControl from "@/app/api/targets/control/route";
import * as auditLogs from "@/app/api/audit-logs/route";

vi.mock("@/lib/auth/apiKeyValidator", () => ({ validateRequestAuth: vi.fn() }));
const auth = vi.mocked(validateRequestAuth);
afterEach(() => {
  auth.mockReset();
  vi.unstubAllEnvs();
});

const endpoints = [
  ["GET", "backup", backup.GET],
  ["POST", "backup", backup.POST],
  ["POST", "code-analysis", codeAnalysis.POST],
  ["GET", "code-analysis", codeAnalysis.GET],
  ["DELETE", "code-analysis", codeAnalysis.DELETE],
  ["POST", "code-analysis/batch", codeAnalysisBatch.POST],
  ["GET", "settings/team", settingsTeam.GET],
  ["POST", "settings/team", settingsTeam.POST],
  ["PATCH", "settings/team", settingsTeam.PATCH],
  ["DELETE", "settings/team", settingsTeam.DELETE],
  ["GET", "settings/sonar", settingsSonar.GET],
  ["GET", "settings/schedule", settingsSchedule.GET],
  ["POST", "settings/schedule", settingsSchedule.POST],
  ["GET", "settings/webhook", settingsWebhook.GET],
  ["POST", "settings/webhook", settingsWebhook.POST],
  ["GET", "settings/rules", settingsRules.GET],
  ["POST", "settings/rules", settingsRules.POST],
  ["GET", "keys", keys.GET],
  ["POST", "keys", keys.POST],
  ["DELETE", "keys", keys.DELETE],
  ["GET", "stats", stats.GET],
  ["GET", "reports", reports.GET],
  ["GET", "vulnerabilities", vulnerabilities.GET],
  ["PATCH", "vulnerabilities", vulnerabilities.PATCH],
  ["POST", "vulnerabilities", vulnerabilities.POST],
  ["DELETE", "vulnerabilities", vulnerabilities.DELETE],
  ["GET", "supply-chain", supplyChain.GET],
  ["POST", "supply-chain", supplyChain.POST],
  ["GET", "auth/2fa", twoFactor.GET],
  ["POST", "auth/2fa", twoFactor.POST],
  ["GET", "targets/consent", targetsConsent.GET],
  ["POST", "targets/consent", targetsConsent.POST],
  ["GET", "targets/control", targetsControl.GET],
  ["POST", "targets/control", targetsControl.POST],
  ["GET", "audit-logs", auditLogs.GET],
] as const;

it.each(endpoints)("%s /%s denies a missing session before parsing a malformed body", async (method, path, handle) => {
  auth.mockResolvedValue({ authenticated: false, workspaceId: "", source: "unauthenticated" });
  const response = await handle(new NextRequest("https://app.invalid/api/" + path, {
    method, headers: { origin: "https://app.invalid" }, body: method === "GET" ? undefined : "{",
  }));
  expect(response.status).toBe(path.startsWith("targets/") ? 403 : 401);
  expect(response.headers.has("set-cookie")).toBe(false);
  expect(await response.json()).toMatchObject({ error: expect.any(String) });
});

it.each(endpoints)("%s /%s fails closed on session storage failure in production", async (method, path, handle) => {
  vi.stubEnv("NODE_ENV", "production");
  auth.mockRejectedValue(new Error("private-storage-reference"));
  const response = await handle(new NextRequest("https://app.invalid/api/" + path, { method, headers: { origin: "https://app.invalid" } }));
  expect(response.status).toBe(500);
  expect(response.headers.has("set-cookie")).toBe(false);
  const payload = await response.json();
  expect(payload.error).toBeTruthy();
  expect(JSON.stringify(payload)).not.toContain("private-storage-reference");
});

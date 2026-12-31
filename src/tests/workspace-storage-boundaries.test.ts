import { afterEach, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { prisma } from "@/lib/db/prisma";
import * as users from "@/lib/repositories/userRepository";
import * as settings from "@/lib/repositories/settingsRepository";
import * as targets from "@/lib/repositories/targetRepository";
import { findLatestCodeAnalysisByTarget } from "@/lib/repositories/codeAnalysisRepository";
import * as code from "@/app/api/code-analysis/route";
import * as rules from "@/app/api/settings/rules/route";
import * as auth from "@/lib/auth/apiKeyValidator";

const a = "store-" + crypto.randomUUID();
const b = "other-" + crypto.randomUUID();
const where = { workspaceId: { in: [a,b] } };
const principal = { authenticated: true, source: "internal_session", userId: "owner", userRole: "ADMIN",
  userEmail: "owner@example.test", workspaceId: a } as const;
function post(body: object, path = "settings/rules") {
  return new NextRequest("https://app.invalid/api/" + path, { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}
function remove(query: string) {
  return code.DELETE(new NextRequest("https://app.invalid/api/code-analysis?" + query, { method: "DELETE" }));
}
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  await prisma.$transaction([
    prisma.codeAnalysis.deleteMany({ where }), prisma.auditLog.deleteMany({ where }),
    prisma.target.deleteMany({ where }), prisma.user.deleteMany({ where }),
    prisma.customRule.deleteMany({ where }), prisma.sonarConfig.deleteMany({ where }),
  ]);
});
const target = (workspaceId: string) => prisma.target.create({ data: { workspaceId, name: "Cart", url: "https://cart.invalid" } });

it("keeps imported history, single deletes and confirmed purge bound to their workspace", async () => {
  vi.spyOn(auth, "validateRequestAuth").mockResolvedValue(principal);
  const cart = await target(a);
  const foreign = await target(b);
  const imported = await settings.createSonarWebhookAnalysisRecord({
    workspaceId: a, targetId: cart.id, fileName: "checkout", qualityGate: "FAILED",
    securityRating: "C", reliabilityRating: "B", maintainabilityRating: "B", hotspotsRating: "A",
    bugsCount: 1, vulnsCount: 0, smellsCount: 0, hotspotsCount: 0, issuesJson: "[]", analyzedAt: new Date(),
  });
  const retained = await prisma.codeAnalysis.create({ data: { workspaceId: b, targetId: foreign.id } });
  expect(await findLatestCodeAnalysisByTarget(cart.id, a)).toMatchObject({ id: imported.id, language: "sonar-project" });
  expect(await findLatestCodeAnalysisByTarget(cart.id, b)).toBeNull();
  expect((await remove("id=" + retained.id)).status).toBe(404);
  expect((await remove("confirm=false")).status).toBe(400);
  expect(await prisma.codeAnalysis.count({ where })).toBe(2);
  expect((await remove("confirm=true")).status).toBe(200);
  expect(await prisma.codeAnalysis.findMany({ where })).toEqual([retained]);
  const audit = await prisma.auditLog.findFirstOrThrow({ where: { workspaceId: a, action: "CODE_ANALYSIS_PURGED" } });
  expect(JSON.parse(audit.details)).toEqual({ deletedCount: 1 });
});
it("checks target ownership and single-file limits before storing the report", async () => {
  vi.spyOn(auth, "validateRequestAuth").mockResolvedValue(principal);
  const foreign = await target(b);
  expect((await code.POST(post({ code: "x".repeat(500001) }, "code-analysis"))).status).toBe(413);
  expect((await code.POST(post({ code: "const quantity = 1;", targetId: foreign.id }, "code-analysis"))).status).toBe(404);
  expect(await prisma.codeAnalysis.count({ where })).toBe(0);
});
it("isolates changes to targets with identical names and URLs and honors an explicit zero", async () => {
  const current = await target(a);
  const other = await target(b);
  expect((await targets.findTargetByNameOrUrlMatch("Cart", "unmatched", b))?.id).toBe(other.id);
  await expect(targets.updateTargetHealthAndScore(other.id, "Invalid", 0, a)).rejects.toThrow(/active workspace/);
  expect((await targets.updateTargetHealthAndScore(current.id, "Invalid", 0, a)).securityScore).toBe(0);
  const updated = await targets.updateTargetHealthAndScore(current.id, "Valid", undefined, a);
  expect(updated.securityScore).toBe(100);
  expect(await prisma.target.findUnique({ where: { id: other.id } })).toEqual(other);
  expect(await settings.countTargetsDueBefore(new Date(), a)).toBe(1);
});
it("preserves stored integration configuration on edits and applies deliberate replacement", async () => {
  const config = { workspaceId: a, serverUrl: "https://quality.invalid", organization: null, defaultGate: "review", autoSync: false };
  const first = crypto.randomUUID();
  const second = crypto.randomUUID();
  await settings.upsertSonarConfigAtomic({ ...config, encryptedToken: first });
  await settings.upsertSonarConfigAtomic({ ...config, organization: "orders" });
  expect((await settings.findSonarConfig(a))?.token).toBe(first);
  await settings.upsertSonarConfigAtomic({ ...config, encryptedToken: second });
  expect((await settings.findSonarConfig(a))?.token).toBe(second);
  expect(await settings.findSonarConfig(b)).toBeNull();
});
it("prevents unauthorized rule changes and records the owner's deletion", async () => {
  vi.spyOn(auth, "validateRequestAuth").mockResolvedValue(principal);
  const input = { name: "Store response", description: "", severity: "LOW", matchType: "status_code_equals",
    targetHeader: null, pattern: "200", remediation: "Check expected status" };
  const own = await settings.createCustomRuleRecord({ ...input, workspaceId: a });
  const other = await settings.createCustomRuleRecord({ ...input, workspaceId: b });
  for (const action of ["toggle", "delete"]) {
    expect((await rules.POST(post({ action, ruleId: other.id }))).status).toBe(404);
  }
  expect((await rules.POST(post({ action: "toggle", ruleId: own.id }))).status).toBe(200);
  expect((await settings.listCustomRules(a))[0].enabled).toBe(false);
  expect((await rules.POST(post({ action: "delete", ruleId: own.id }))).status).toBe(200);
  expect(await settings.listCustomRules(a)).toEqual([]);
  expect(await settings.listCustomRules(b)).toEqual([other]);
  expect(await prisma.auditLog.count({ where: { workspaceId: a, action: "CUSTOM_RULE_DELETED" } })).toBe(1);
});
it("reports malformed rules and failed writes without leaking repository errors", async () => {
  vi.spyOn(auth, "validateRequestAuth").mockResolvedValue(principal);
  const create = vi.spyOn(settings, "createCustomRuleRecord").mockRejectedValue(new Error("private storage"));
  vi.spyOn(settings, "deleteCustomRuleById").mockRejectedValue(new Error("private storage"));
  expect((await rules.POST(post({ action: "create", rule: { name: "" } }))).status).toBe(400);
  expect((await rules.POST(post({ action: "unknown" }))).status).toBe(400);
  expect(create).not.toHaveBeenCalled();
  for (const body of [{ action: "create", rule: { name: "Review" } }, { action: "delete", ruleId: "one" }]) {
    const response = await rules.POST(post(body));
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain("private storage");
  }
});
it("updates session versions by both identifiers without altering another administrator", async () => {
  const email = a + "@example.test";
  const admin = await prisma.user.create({ data: { workspaceId: a, name: "Admin", email, passwordHash: crypto.randomUUID() } });
  expect(await users.countActiveAdmins(a)).toBe(1);
  expect(await users.countActiveAdmins(a, admin.id)).toBe(0);
  expect(await users.countActiveAdmins(b)).toBe(0);
  expect(await users.findActiveUserSessionState({})).toBeNull();
  expect(await users.incrementUserTokenVersion(admin.id)).toBe(admin.tokenVersion + 1);
  await users.incrementUserTokenVersionByEmail(email);
  await users.updateUserRecoveryCodesHash(admin.id, "[]");
  expect(await users.findUserById(admin.id)).toMatchObject({ tokenVersion: admin.tokenVersion + 2, recoveryCodesHash: "[]" });
  expect(await users.registerUserAtomic({ allowProductionPublicRegistration: false, email: b + "@example.test", password: crypto.randomUUID() })).toMatchObject({ status: 403 });
  expect(await users.resetAdminViaCli({ email: b + "@example.test", newPassword: crypto.randomUUID() })).toBeNull();
});
it("treats unavailable revocation records as revoked in production", async () => {
  vi.stubEnv("NODE_ENV", "production");
  vi.spyOn(prisma.revokedSession, "findUnique").mockRejectedValueOnce(new Error("Unavailable"));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  expect(await users.isSessionJtiRevoked("example")).toBe(true);
});

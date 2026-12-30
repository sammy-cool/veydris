import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, expect, it } from "vitest";
import { prisma } from "@/lib/db/prisma";
import {
  createCustomRuleRecord, deleteCustomRuleById, listCustomRules, toggleCustomRuleById,
  getOrCreateSonarConfig, upsertSonarConfigAtomic,
  upsertScanScheduleAtomic, upsertWebhookConfigAtomic,
} from "@/lib/repositories/settingsRepository";

let scope: string;
let other: string;

beforeEach(() => {
  scope = `settings-${randomUUID()}`;
  other = `${scope}-other`;
});

afterEach(async () => {
  const where = { workspaceId: { in: [scope, other] } };
  await prisma.$transaction([
    prisma.customRule.deleteMany({ where }), prisma.sonarConfig.deleteMany({ where }),
    prisma.scanSchedule.deleteMany({ where }), prisma.webhookConfig.deleteMany({ where }),
  ]);
});

it("updates a rule only within its recorded workspace", async () => {
  const rule = await createCustomRuleRecord({
    workspaceId: scope, name: "Catalog response header note", description: "Fixture rule",
    severity: "INFO", matchType: "header_missing", targetHeader: "permissions-policy",
    pattern: "", remediation: "Review response headers.",
  });
  await expect(toggleCustomRuleById(rule.id, other)).resolves.toBeNull();
  await expect(deleteCustomRuleById(rule.id, other)).rejects.toThrow("Custom rule not found in workspace");
  expect(await toggleCustomRuleById(rule.id, scope)).toEqual([expect.objectContaining({ id: rule.id, enabled: false })]);
  expect(await listCustomRules(other)).toEqual([]);
});

it("preserves schedule frequency when only the enabled flag is changed", async () => {
  await upsertScanScheduleAtomic({ workspaceId: scope, frequency: "weekly", enabled: true });
  await upsertScanScheduleAtomic({ workspaceId: other, frequency: "daily", enabled: true });
  expect(await upsertScanScheduleAtomic({ workspaceId: scope, enabled: false }))
    .toMatchObject({ workspaceId: scope, frequency: "weekly", enabled: false });
  expect(await prisma.scanSchedule.findUnique({ where: { workspaceId: other } }))
    .toMatchObject({ workspaceId: other, frequency: "daily", enabled: true });
});

it("rejects an absent webhook endpoint without creating an enabled record", async () => {
  expect(await upsertWebhookConfigAtomic({ workspaceId: scope, trimmedUrl: undefined, enabled: true }))
    .toHaveProperty("missingUrlError");
  expect(await prisma.webhookConfig.findFirst({ where: { workspaceId: scope } })).toBeNull();
  const saved = await upsertWebhookConfigAtomic({
    workspaceId: scope, trimmedUrl: "https://notifications.example.test/fixture", enabled: false, notifyOnHigh: false,
  });
  expect(saved.config).toMatchObject({ workspaceId: scope, enabled: false, notifyOnHigh: false });
  expect(await prisma.webhookConfig.findFirst({ where: { workspaceId: other } })).toBeNull();
});

it("preserves the stored Sonar credential when omitted and isolates the adjacent workspace", async () => {
  const input = { workspaceId: scope, serverUrl: "https://sonar.example.test", organization: "fixture", defaultGate: "Repository policy", autoSync: false };
  expect(await getOrCreateSonarConfig(other)).toMatchObject({ workspaceId: other, token: "", autoSync: false });
  await upsertSonarConfigAtomic({ ...input, encryptedToken: "opaque-stored-test-value" });
  expect(await upsertSonarConfigAtomic({ ...input, defaultGate: "Updated fixture policy" }))
    .toMatchObject({ workspaceId: scope, token: "opaque-stored-test-value", defaultGate: "Updated fixture policy" });
  expect(await getOrCreateSonarConfig(other)).toMatchObject({ workspaceId: other, token: "", defaultGate: "Sonar way" });
});

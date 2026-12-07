import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesDefaults";

export async function listApiKeys(workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID) {
  return prisma.apiKey.findMany({
    where: { workspaceId },
    orderBy: { createdAt: "desc" },
  });
}

export async function createApiKeyRecord(data: {
  workspaceId?: string;
  name: string;
  prefix: string;
  keyHash: string;
  role?: "ADMIN" | "OPERATOR" | "AUDITOR";
  expiresAt?: Date | null;
}) {
  return prisma.apiKey.create({
    data: {
      workspaceId: data.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
      name: data.name,
      prefix: data.prefix,
      keyHash: data.keyHash,
      role: data.role || "OPERATOR",
      expiresAt: data.expiresAt ?? null,
    },
  });
}

export async function deleteApiKeyById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const owned = await prisma.apiKey.findFirst({
    where: { id, workspaceId },
    select: { id: true },
  });
  if (!owned) {
    throw new Error("API key not found in workspace");
  }
  return prisma.apiKey.delete({ where: { id } });
}

export async function ensureDefaultCustomRules(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
): Promise<void> {
  const count = await prisma.customRule.count({ where: { workspaceId } });
  if (count === 0) {
    await prisma.customRule.createMany({
      data: DEFAULT_ENTERPRISE_RULES.map((rule) => ({
        id:
          workspaceId === AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
            ? rule.id
            : `${workspaceId}_${rule.id}`,
        workspaceId,
        name: rule.name,
        description: rule.description,
        severity: rule.severity,
        matchType: rule.matchType,
        targetHeader: rule.targetHeader || null,
        pattern: rule.pattern,
        remediation: rule.remediation,
        enabled: rule.enabled,
      })),
    });
  }
}

export async function listCustomRules(workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID) {
  return prisma.customRule.findMany({
    where: { workspaceId },
    orderBy: { createdAt: "desc" },
  });
}

export async function toggleCustomRuleById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.$transaction(async (tx) => {
    const existing = await tx.customRule.findFirst({ where: { id, workspaceId } });
    if (!existing) return null;
    await tx.customRule.update({
      where: { id },
      data: { enabled: !existing.enabled },
    });
    return tx.customRule.findMany({ where: { workspaceId }, orderBy: { createdAt: "desc" } });
  });
}

export async function deleteCustomRuleById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const existing = await prisma.customRule.findFirst({
    where: { id, workspaceId },
    select: { id: true },
  });
  if (!existing) {
    throw new Error("Custom rule not found in workspace");
  }
  await prisma.customRule.delete({ where: { id } });
}

export async function createCustomRuleRecord(data: {
  workspaceId?: string;
  name: string;
  description: string;
  severity: string;
  matchType: string;
  targetHeader: string | null;
  pattern: string;
  remediation: string;
}) {
  return prisma.customRule.create({
    data: {
      ...data,
      workspaceId: data.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
      enabled: true,
    },
  });
}

export async function listTeamMembers() {
  return prisma.teamMember.findMany({ orderBy: { createdAt: "asc" } });
}

export async function findTeamMemberByEmail(email: string) {
  return prisma.teamMember.findUnique({ where: { email } });
}

export async function findTeamMemberById(id: string) {
  return prisma.teamMember.findUnique({ where: { id } });
}

export async function createTeamMemberRecord(data: {
  name: string;
  email: string;
  role: string;
  roleBadge: string;
  status: string;
}) {
  return prisma.teamMember.create({ data });
}

export async function deleteTeamMemberById(id: string) {
  return prisma.teamMember.delete({ where: { id } });
}

export async function getOrCreateWebhookConfig(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const existing = await prisma.webhookConfig.findFirst({ where: { workspaceId } });
  if (existing) return existing;
  return prisma.webhookConfig.create({
    data: {
      workspaceId,
      url: "",
      enabled: false,
      notifyOnCritical: true,
      notifyOnHigh: true,
    },
  });
}

export async function upsertWebhookConfigAtomic(params: {
  workspaceId?: string;
  trimmedUrl: string | undefined;
  enabled: boolean;
  notifyOnCritical: boolean;
  notifyOnHigh: boolean;
}) {
  const { trimmedUrl, enabled, notifyOnCritical, notifyOnHigh } = params;
  const workspaceId = params.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
  return prisma.$transaction(async (tx) => {
    const current = await tx.webhookConfig.findFirst({ where: { workspaceId } });
    const effectiveUrl = trimmedUrl !== undefined ? trimmedUrl : (current?.url ?? "");

    if (enabled && !effectiveUrl) {
      return {
        missingUrlError: "Webhook URL is required when webhook notifications are enabled." as const,
      };
    }

    if (current) {
      const config = await tx.webhookConfig.update({
        where: { id: current.id },
        data: {
          url: trimmedUrl !== undefined ? trimmedUrl : current.url,
          enabled,
          notifyOnCritical,
          notifyOnHigh,
        },
      });
      return { config };
    }

    const config = await tx.webhookConfig.create({
      data: {
        workspaceId,
        url: trimmedUrl ?? "",
        enabled,
        notifyOnCritical,
        notifyOnHigh,
      },
    });
    return { config };
  });
}

export async function getOrCreateScanSchedule(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const existing = await prisma.scanSchedule.findFirst({ where: { workspaceId } });
  if (existing) return existing;
  // Opt-in manual default protects shared Free-Tier pods from unbounded background scans across public workspaces
  return prisma.scanSchedule.create({
    data: { workspaceId, frequency: "manual", enabled: false },
  });
}

export async function upsertScanScheduleAtomic(params: {
  workspaceId?: string;
  frequency?: "6h" | "daily" | "weekly";
  enabled: boolean;
}) {
  const { frequency, enabled } = params;
  const workspaceId = params.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
  return prisma.$transaction(async (tx) => {
    const existing = await tx.scanSchedule.findFirst({ where: { workspaceId } });
    if (existing) {
      return tx.scanSchedule.update({
        where: { id: existing.id },
        data: {
          frequency: frequency || existing.frequency,
          enabled,
        },
      });
    }
    return tx.scanSchedule.create({
      data: {
        workspaceId,
        frequency: frequency || "daily",
        enabled,
      },
    });
  });
}

export async function countTargetsDueBefore(
  cutoffTime: Date,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
): Promise<number> {
  return prisma.target.count({
    where: {
      workspaceId,
      OR: [
        { lastScannedAt: null },
        { lastScannedAt: { lt: cutoffTime } },
      ],
    },
  });
}

export async function findSonarConfig(workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID) {
  return prisma.sonarConfig.findFirst({ where: { workspaceId } });
}

export async function getOrCreateSonarConfig(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const existing = await prisma.sonarConfig.findFirst({ where: { workspaceId } });
  if (existing) return existing;
  return prisma.sonarConfig.create({
    data: {
      workspaceId,
      serverUrl: "https://sonarcloud.io",
      token: "",
      organization: "",
      defaultGate: "Sonar way",
      autoSync: false,
    },
  });
}

export async function upsertSonarConfigAtomic(params: {
  workspaceId?: string;
  serverUrl: string;
  encryptedToken?: string;
  organization: string | null;
  defaultGate: string;
  autoSync: boolean;
}) {
  const { serverUrl, encryptedToken, organization, defaultGate, autoSync } = params;
  const workspaceId = params.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
  return prisma.$transaction(async (tx) => {
    const current = await tx.sonarConfig.findFirst({ where: { workspaceId } });
    if (current) {
      const updateData: {
        serverUrl: string;
        organization: string | null;
        defaultGate: string;
        autoSync: boolean;
        token?: string;
      } = {
        serverUrl,
        organization,
        defaultGate,
        autoSync,
      };
      if (encryptedToken) {
        updateData.token = encryptedToken;
      }
      return tx.sonarConfig.update({
        where: { id: current.id },
        data: updateData,
      });
    }
    return tx.sonarConfig.create({
      data: {
        workspaceId,
        serverUrl,
        token: encryptedToken || "",
        organization,
        defaultGate,
        autoSync,
      },
    });
  });
}

export async function createSonarWebhookAnalysisRecord(data: {
  workspaceId?: string;
  targetId: string | null;
  fileName: string;
  qualityGate: string;
  securityRating: string;
  reliabilityRating: string;
  maintainabilityRating: string;
  hotspotsRating: string;
  bugsCount: number;
  vulnsCount: number;
  smellsCount: number;
  hotspotsCount: number;
  issuesJson: string;
  analyzedAt: Date;
}) {
  return prisma.codeAnalysis.create({
    data: {
      ...data,
      workspaceId: data.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
      language: "sonar-project",
      linesOfCode: 0,
      cyclomaticComplexity: 0,
      cognitiveComplexity: 0,
      technicalDebtMin: 0,
    },
  });
}

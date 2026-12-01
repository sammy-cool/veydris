import { prisma } from "@/lib/db/prisma";
import { BRAND } from "@/config/brand";
import { DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesDefaults";

const DEFAULT_TEAM = [
  {
    name: "Security Admin",
    email: BRAND.defaultAdminEmail,
    role: "Owner / SecOps",
    roleBadge: "bg-brand-500/10 text-brand-400 border-brand-500/20",
    status: "Active",
  },
  {
    name: "DevOps CI Automation",
    email: "ci-bot@veydris.local",
    role: "Service Account",
    roleBadge: "bg-slate-800 text-slate-300 border-slate-700",
    status: "Active",
  },
  {
    name: "Lead Security Researcher",
    email: "research@veydris.local",
    role: "Security Auditor",
    roleBadge: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
    status: "Active",
  },
] as const;

export async function listApiKeys() {
  return prisma.apiKey.findMany({ orderBy: { createdAt: "desc" } });
}

export async function createApiKeyRecord(data: {
  name: string;
  prefix: string;
  keyHash: string;
}) {
  return prisma.apiKey.create({ data });
}

export async function deleteApiKeyById(id: string) {
  return prisma.apiKey.delete({ where: { id } });
}

export async function ensureDefaultCustomRules(): Promise<void> {
  const count = await prisma.customRule.count();
  if (count === 0) {
    await prisma.customRule.createMany({
      data: DEFAULT_ENTERPRISE_RULES.map((rule) => ({
        id: rule.id,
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

export async function listCustomRules() {
  return prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
}

export async function toggleCustomRuleById(id: string) {
  return prisma.$transaction(async (tx) => {
    const existing = await tx.customRule.findUnique({ where: { id } });
    if (!existing) return null;
    await tx.customRule.update({
      where: { id },
      data: { enabled: !existing.enabled },
    });
    return tx.customRule.findMany({ orderBy: { createdAt: "desc" } });
  });
}

export async function deleteCustomRuleById(id: string) {
  await prisma.customRule.delete({ where: { id } });
}

export async function createCustomRuleRecord(data: {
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
      enabled: true,
    },
  });
}

export async function ensureDefaultTeamMembers(): Promise<void> {
  const count = await prisma.teamMember.count();
  if (count === 0) {
    await prisma.teamMember.createMany({
      data: DEFAULT_TEAM.map((member) => ({ ...member })),
    });
  }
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

export async function getOrCreateWebhookConfig() {
  const existing = await prisma.webhookConfig.findFirst();
  if (existing) return existing;
  return prisma.webhookConfig.create({
    data: {
      url: "",
      enabled: false,
      notifyOnCritical: true,
      notifyOnHigh: true,
    },
  });
}

export async function upsertWebhookConfigAtomic(params: {
  trimmedUrl: string | undefined;
  enabled: boolean;
  notifyOnCritical: boolean;
  notifyOnHigh: boolean;
}) {
  const { trimmedUrl, enabled, notifyOnCritical, notifyOnHigh } = params;
  return prisma.$transaction(async (tx) => {
    const current = await tx.webhookConfig.findFirst();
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
        url: trimmedUrl ?? "",
        enabled,
        notifyOnCritical,
        notifyOnHigh,
      },
    });
    return { config };
  });
}

export async function getOrCreateScanSchedule() {
  const existing = await prisma.scanSchedule.findFirst();
  if (existing) return existing;
  return prisma.scanSchedule.create({
    data: { frequency: "daily", enabled: true },
  });
}

export async function upsertScanScheduleAtomic(params: {
  frequency?: "6h" | "daily" | "weekly";
  enabled: boolean;
}) {
  const { frequency, enabled } = params;
  return prisma.$transaction(async (tx) => {
    const existing = await tx.scanSchedule.findFirst();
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
        frequency: frequency || "daily",
        enabled,
      },
    });
  });
}

export async function countTargetsDueBefore(cutoffTime: Date): Promise<number> {
  return prisma.target.count({
    where: {
      OR: [
        { lastScannedAt: null },
        { lastScannedAt: { lt: cutoffTime } },
      ],
    },
  });
}

export async function findSonarConfig() {
  return prisma.sonarConfig.findFirst();
}

export async function getOrCreateSonarConfig() {
  const existing = await prisma.sonarConfig.findFirst();
  if (existing) return existing;
  return prisma.sonarConfig.create({
    data: {
      serverUrl: "https://sonarcloud.io",
      token: "",
      organization: "",
      defaultGate: "Sonar way",
      autoSync: false,
    },
  });
}

export async function upsertSonarConfigAtomic(params: {
  serverUrl: string;
  encryptedToken?: string;
  organization: string | null;
  defaultGate: string;
  autoSync: boolean;
}) {
  const { serverUrl, encryptedToken, organization, defaultGate, autoSync } = params;
  return prisma.$transaction(async (tx) => {
    const current = await tx.sonarConfig.findFirst();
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
      language: "sonar-project",
      linesOfCode: 0,
      cyclomaticComplexity: 0,
      cognitiveComplexity: 0,
      technicalDebtMin: 0,
    },
  });
}

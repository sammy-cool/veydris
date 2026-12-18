import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { UNASSESSED_TARGET } from "@/lib/domain/targetAssessment";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { Severity, VulnerabilityStatus } from "@/types";

const TARGET_SUMMARY_INCLUDE = {
  _count: {
    select: { vulnerabilities: true, scanJobs: true, codeAnalyses: true },
  },
  codeAnalyses: {
    orderBy: { analyzedAt: "desc" as const },
    take: 1,
    select: {
      id: true,
      qualityGate: true,
      securityRating: true,
      reliabilityRating: true,
      maintainabilityRating: true,
      hotspotsRating: true,
      technicalDebtMin: true,
      bugsCount: true,
      vulnsCount: true,
      smellsCount: true,
      analyzedAt: true,
    },
  },
};

export async function listTargetsWithSummary(
  page = 1,
  limit = 100,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const safePage = Math.max(1, Math.trunc(page) || 1);
  const safeLimit = Math.min(250, Math.max(1, Math.trunc(limit) || 100));
  const where = { workspaceId };
  const [total, items] = await Promise.all([
    prisma.target.count({ where }),
    prisma.target.findMany({
      where,
      orderBy: { createdAt: "desc" },
      skip: (safePage - 1) * safeLimit,
      take: safeLimit,
      include: TARGET_SUMMARY_INCLUDE,
    }),
  ]);
  return { total, items };
}

export async function findTargetByNameOrUrlMatch(
  projectName: string,
  projectKey: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.target.findFirst({
    where: {
      workspaceId,
      OR: [
        { name: { contains: projectName } },
        { url: { contains: projectKey } },
      ],
    },
  });
}

export async function findTargetScores(
  targetId?: string | null,
  workspaceId?: string
) {
  return prisma.target.findMany({
    where: targetId
      ? { id: targetId, ...(workspaceId ? { workspaceId } : {}) }
      : { workspaceId: workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID },
    select: { securityScore: true, sslStatus: true },
  });
}

export async function countTargets(workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID): Promise<number> {
  return prisma.target.count({ where: { workspaceId } });
}

export async function targetExistsById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
): Promise<boolean> {
  const found = await prisma.target.findFirst({
    where: { id, workspaceId },
    select: { id: true },
  });
  return Boolean(found);
}

export async function findTargetById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.target.findFirst({ where: { id, workspaceId } });
}

export async function findTargetByUrl(
  url: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.target.findFirst({ where: { workspaceId, url } });
}

export async function createTargetRecord(data: {
  workspaceId?: string;
  name: string;
  url: string;
  environment: string;
  securityScore: number;
  sslStatus: string;
}) {
  return prisma.target.create({
    data: {
      ...data,
      workspaceId: data.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    },
  });
}

/**
 * Recalculates and persists a target's security score from its vulnerabilities and TLS posture.
 */
export async function recalculateTargetSecurityScore(
  targetId: string,
  sslStatusOverride?: string | null,
  txClient?: Prisma.TransactionClient
): Promise<number> {
  const run = async (tx: Prisma.TransactionClient): Promise<number> => {
    const [targetVulns, target] = await Promise.all([
      tx.vulnerability.findMany({
        where: { targetId },
        select: { severity: true, status: true },
      }),
      sslStatusOverride === undefined
        ? tx.target.findUnique({ where: { id: targetId }, select: { sslStatus: true } })
        : Promise.resolve({ sslStatus: sslStatusOverride }),
    ]);

    // Findings can still be recorded, but inventory alone does not establish posture.
    const newScore = target?.sslStatus === UNASSESSED_TARGET.sslStatus ? UNASSESSED_TARGET.securityScore : calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      })),
      target?.sslStatus ?? undefined
    );

    await tx.target.update({
      where: { id: targetId },
      data: { securityScore: newScore },
    });

    return newScore;
  };

  return txClient ? run(txClient) : prisma.$transaction(run);
}

export async function updateTargetHealthAndScore(
  id: string,
  sslStatus: string,
  securityScore?: number,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.$transaction(async (tx) => {
    const owned = await tx.target.findFirst({
      where: { id, workspaceId },
      select: { id: true },
    });
    if (!owned) {
      throw new Error("Target not found in active workspace");
    }

    const finalScore =
      securityScore !== undefined
        ? securityScore
        : await recalculateTargetSecurityScore(id, sslStatus, tx);

    return tx.target.update({
      where: { id },
      data: { sslStatus, securityScore: finalScore },
      include: TARGET_SUMMARY_INCLUDE,
    });
  });
}

export async function deleteTargetById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const result = await prisma.target.deleteMany({
    where: { id, workspaceId },
  });
  if (result.count === 0) {
    throw new Error("Target not found in active workspace");
  }
  return result;
}

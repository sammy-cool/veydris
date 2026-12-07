import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";

export interface CreateCodeAnalysisInput {
  workspaceId?: string;
  targetId: string | null;
  fileName: string;
  language: string;
  linesOfCode: number;
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  technicalDebtMin: number;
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
}

export async function createCodeAnalysisRecord(data: CreateCodeAnalysisInput) {
  return prisma.codeAnalysis.create({
    data: {
      ...data,
      workspaceId: data.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
    },
  });
}

export async function listCodeAnalyses(
  targetId?: string | null,
  take = 20,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.codeAnalysis.findMany({
    where: {
      workspaceId,
      ...(targetId ? { targetId } : {}),
    },
    include: {
      target: {
        select: {
          id: true,
          name: true,
          url: true,
        },
      },
    },
    orderBy: { analyzedAt: "desc" },
    take,
  });
}

export async function deleteCodeAnalysisById(
  id: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const existing = await prisma.codeAnalysis.findFirst({
    where: { id, workspaceId },
    select: { id: true },
  });
  if (!existing) {
    throw new Error("Code analysis record not found in workspace");
  }
  return prisma.codeAnalysis.delete({ where: { id } });
}

export async function purgeAllCodeAnalyses(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.codeAnalysis.deleteMany({ where: { workspaceId } });
}

export async function findLatestCodeAnalysisByTarget(
  targetId: string,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.codeAnalysis.findFirst({
    where: { targetId, workspaceId },
    orderBy: { analyzedAt: "desc" },
  });
}

export async function listCodeAnalysesSummary(
  targetId?: string | null,
  take = 1000,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.codeAnalysis.findMany({
    where: {
      workspaceId,
      ...(targetId && targetId !== "ALL" ? { targetId } : {}),
    },
    select: {
      qualityGate: true,
      linesOfCode: true,
      technicalDebtMin: true,
    },
    orderBy: { analyzedAt: "desc" },
    take,
  });
}

export async function getCodeAnalysisAggregateStats(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
  targetId?: string
) {
  const where = targetId ? { workspaceId, targetId } : { workspaceId };
  const [codeTotals, gateGroups] = await Promise.all([
    prisma.codeAnalysis.aggregate({
      where,
      _count: { _all: true },
      _sum: {
        linesOfCode: true,
        technicalDebtMin: true,
        vulnsCount: true,
        bugsCount: true,
        smellsCount: true,
        hotspotsCount: true,
      },
    }),
    prisma.codeAnalysis.groupBy({
      where,
      by: ["qualityGate"],
      _count: { _all: true },
    }),
  ]);

  return { codeTotals, gateGroups };
}

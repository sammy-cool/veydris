import { prisma } from "@/lib/db/prisma";

export interface CreateCodeAnalysisInput {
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
  return prisma.codeAnalysis.create({ data });
}

export async function listCodeAnalyses(targetId?: string | null, take = 20) {
  return prisma.codeAnalysis.findMany({
    where: targetId ? { targetId } : undefined,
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

export async function deleteCodeAnalysisById(id: string) {
  return prisma.codeAnalysis.delete({ where: { id } });
}

export async function purgeAllCodeAnalyses() {
  return prisma.codeAnalysis.deleteMany({});
}

export async function findLatestCodeAnalysisByTarget(targetId: string) {
  return prisma.codeAnalysis.findFirst({
    where: { targetId },
    orderBy: { analyzedAt: "desc" },
  });
}

export async function listCodeAnalysesSummary(targetId?: string | null, take = 1000) {
  return prisma.codeAnalysis.findMany({
    where: targetId && targetId !== "ALL" ? { targetId } : {},
    select: {
      qualityGate: true,
      linesOfCode: true,
      technicalDebtMin: true,
    },
    orderBy: { analyzedAt: "desc" },
    take,
  });
}

export async function getCodeAnalysisAggregateStats() {
  const [codeTotals, gateGroups] = await Promise.all([
    prisma.codeAnalysis.aggregate({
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
      by: ["qualityGate"],
      _count: { _all: true },
    }),
  ]);

  return { codeTotals, gateGroups };
}

import { ensureSqlitePragmas, isTursoActive, prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";

export async function probeDatabaseLatencyMs(timeoutMs = 2500): Promise<number> {
  const startTime = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    await Promise.race([
      (async () => {
        await ensureSqlitePragmas();
        await prisma.$queryRaw`SELECT 1 FROM "Workspace" LIMIT 1`;
      })(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Database probe timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
    return Date.now() - startTime;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function getDatabaseDriverLabel(): string {
  return isTursoActive() ? "Turso (libSQL Cloud)" : "SQLite (WAL mode)";
}

export async function exportSystemBackupSnapshot(
  workspaceId: string
) {
  const [
    targets,
    vulnerabilities,
    scanJobs,
    customRules,
    complianceAudits,
    auditLogs,
  ] = await Promise.all([
    prisma.target.findMany({ where: { workspaceId }, take: 500 }),
    prisma.vulnerability.findMany({ where: { target: { workspaceId } }, take: 2000 }),
    prisma.scanJob.findMany({ where: { target: { workspaceId } }, take: 1000 }),
    prisma.customRule.findMany({ where: { workspaceId }, take: 500 }),
    prisma.complianceAudit.findMany({ where: { target: { workspaceId } }, take: 500 }),
    prisma.auditLog.findMany({ where: { workspaceId }, take: 500, orderBy: { timestamp: "desc" } }),
  ]);

  return {
    targets,
    vulnerabilities,
    scanJobs,
    customRules,
    complianceAudits,
    auditLogs,
  };
}

export async function loadReportExportTargets(
  targetId?: string | null,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.target.findMany({
    where: {
      workspaceId,
      ...(targetId && targetId !== "ALL" ? { id: targetId } : {}),
    },
    take: 500,
    include: {
      vulnerabilities: {
        select: {
          id: true,
          targetId: true,
          title: true,
          description: true,
          severity: true,
          status: true,
          cvssScore: true,
          cweId: true,
          cveId: true,
          affectedUrl: true,
          httpMethod: true,
          proofOfConcept: true,
          remediation: true,
          detectedAt: true,
        },
        take: 2000,
      },
      complianceAudits: {
        select: {
          framework: true,
          scorePercentage: true,
          auditedAt: true,
        },
      },
    },
  });
}

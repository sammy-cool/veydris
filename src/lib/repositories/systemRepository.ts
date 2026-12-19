import { ensureSqlitePragmas, isTursoActive, prisma } from "@/lib/db/prisma";
import { REPORT_LIMITS, reportWindow, groupReportFindings } from "@/lib/reports/reportScope";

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

export async function loadReportExportTargets(targetId: string | null, workspaceId: string) {
  const targetWindow = reportWindow(await prisma.target.findMany({
    where: { workspaceId, ...(targetId ? { id: targetId } : {}) },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    take: REPORT_LIMITS.targets + 1,
    select: { id: true, name: true, url: true, environment: true, securityScore: true, sslStatus: true, lastScannedAt: true },
  }), REPORT_LIMITS.targets);
  const findingWindow = reportWindow(await prisma.vulnerability.findMany({
    where: { targetId: { in: targetWindow.records.map(target => target.id) }, target: { workspaceId } },
    orderBy: [{ detectedAt: "desc" }, { id: "asc" }],
    take: REPORT_LIMITS.findings + 1,
    select: { id: true, targetId: true, title: true, severity: true, status: true, cvssScore: true,
      cweId: true, cveId: true, affectedUrl: true },
  }), REPORT_LIMITS.findings);
  const grouped = groupReportFindings(findingWindow.records);
  return {
    targets: targetWindow.records.map(target => ({ ...target, vulnerabilities: grouped.get(target.id) ?? [] })),
    truncation: { targets: targetWindow.truncated, findings: findingWindow.truncated },
  };
}

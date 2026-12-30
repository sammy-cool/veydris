import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { safeParseJsonArray } from "@/lib/utils";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { validateTargetRegistration } from "@/lib/security/ssrfValidator";
import { UNASSESSED_TARGET } from "@/lib/domain/targetAssessment";
import { ScanProfile, Severity, VulnerabilityStatus } from "@/types";
import { queuedScanClaimWhere, runningScanScopeWhere, scanFailureWhere, type ScanStartScope } from "@/lib/scanner/scanStartPolicy";
import { scanEvidenceMode, simulationCompletionData } from "@/lib/scanner/scanEvidence";

export interface ScanFindingRecord {
  title: string;
  severity: string;
  cveId?: string | null;
  cweId?: string | null;
  cvssScore: number;
  affectedUrl: string;
  httpMethod: string;
  parameter?: string | null;
  description: string;
  proofOfConcept?: string | null;
  remediation?: string | null;
}

export async function queryScans(
  page: number,
  limit: number,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const skip = (page - 1) * limit;
  const where = { target: { workspaceId } };
  const [total, scans] = await Promise.all([
    prisma.scanJob.count({ where }),
    prisma.scanJob.findMany({
      where,
      skip,
      take: limit,
      orderBy: { createdAt: "desc" },
      include: {
        target: { select: { name: true, url: true } },
      },
    }),
  ]);

  const items = scans.map((s) => ({
    id: s.id,
    targetId: s.targetId,
    targetName: s.target.name,
    targetUrl: s.target.url,
    profile: s.profile,
    status: s.status,
    findingsCount: s.findingsCount,
    durationSec: s.durationSec,
    logs: safeParseJsonArray<string>(s.logs).slice(-100),
    startedAt: s.startedAt?.toISOString() || null,
    completedAt: s.completedAt?.toISOString() || null,
    createdAt: s.createdAt.toISOString(),
  }));

  return { total, items };
}

export async function listRecentScans(
  take = 6,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
  targetId?: string
) {
  return prisma.scanJob.findMany({
    where: targetId ? { targetId, target: { workspaceId } } : { target: { workspaceId } },
    take,
    orderBy: { createdAt: "desc" },
    include: {
      target: {
        select: { name: true, url: true },
      },
    },
  });
}

export async function resolveOrCreateScanTarget(params: {
  targetId?: string;
  targetUrl?: string;
  workspaceId?: string;
}) {
  const workspaceId = params.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;

  if (params.targetId) {
    return prisma.target.findFirst({ where: { id: params.targetId, workspaceId } });
  }
  if (!params.targetUrl || typeof params.targetUrl !== "string") {
    return null;
  }

  const registration = validateTargetRegistration(params.targetUrl);
  if (!registration.valid) return null;
  const formattedUrl = registration.url;

  const existing = await prisma.target.findFirst({ where: { workspaceId, url: formattedUrl } });
  if (existing) return existing;

  try {
    return await prisma.target.create({
      data: {
        workspaceId,
        name: registration.hostname,
        url: formattedUrl,
        environment: "production",
        ...UNASSESSED_TARGET,
      },
    });
  } catch (err: unknown) {
    if ((err as { code?: string })?.code === "P2002") {
      const winner = await prisma.target.findFirst({ where: { workspaceId, url: formattedUrl } });
      if (winner) return winner;
    }
    throw err;
  }
}

export async function createScanJobRecord(
  targetId: string,
  profile: ScanProfile,
  status: "RUNNING" | "QUEUED" = "RUNNING"
) {
  return prisma.scanJob.create({
    data: {
      targetId,
      profile,
      status,
      startedAt: status === "RUNNING" ? new Date() : null,
    },
  });
}

/** Claim a queued request only while its original target, profile and scope match. */
export async function claimQueuedScan(scope: ScanStartScope): Promise<boolean> {
  const result = await prisma.scanJob.updateMany({
    where: queuedScanClaimWhere(scope),
    data: { status: "RUNNING", startedAt: new Date() },
  });
  return result.count === 1;
}

export async function isRunningScanInScope(scope: ScanStartScope): Promise<boolean> {
  return !!await prisma.scanJob.findFirst({ where: runningScanScopeWhere(scope), select: { id: true } });
}

/** Do not overwrite a terminal job, or a running job this worker did not claim. */
export async function failActiveScan(scope: ScanStartScope, claimed: boolean, logs: string[]): Promise<boolean> {
  const result = await prisma.scanJob.updateMany({
    where: scanFailureWhere(scope, claimed),
    data: { status: "FAILED", completedAt: new Date(), logs: JSON.stringify(logs) },
  });
  return result.count === 1;
}

export async function updateScanJobStatus(
  scanJobId: string,
  status: string,
  extra?: { startedAt?: Date; completedAt?: Date; logs?: string[] }
) {
  return prisma.scanJob.update({
    where: { id: scanJobId },
    data: {
      status,
      ...(extra?.startedAt ? { startedAt: extra.startedAt } : {}),
      ...(extra?.completedAt ? { completedAt: extra.completedAt } : {}),
      ...(extra?.logs ? { logs: JSON.stringify(extra.logs) } : {}),
    },
  });
}

async function claimScanCompletion(tx: Prisma.TransactionClient, scope: ScanStartScope, scanJobId: string, targetId: string, status: "SIMULATED" | "COMPLETED") {
  if (scope.scanJobId !== scanJobId || scope.targetId !== targetId) throw new Error("Scan completion scope mismatch.");
  const claim = await tx.scanJob.updateMany({
    where: runningScanScopeWhere(scope),
    data: { status },
  });
  if (claim.count !== 1) throw new Error("Scan completion rejected: active job scope changed.");
}

export async function persistScanCompletion(params: {
  scanJobId: string;
  targetId: string;
  findings: ScanFindingRecord[];
  durationSec: number;
  logs: string[];
  sslStatus: string;
  mockMode: boolean;
  completionScope: ScanStartScope;
  completionSignal?: AbortSignal;
}) {
  const { scanJobId, targetId, findings, durationSec, logs, sslStatus } = params;

  const evidenceMode = scanEvidenceMode(params.mockMode);
  const { updatedScan, newScore } = await prisma.$transaction(async (tx) => {
    params.completionSignal?.throwIfAborted();
    if (evidenceMode === "SIMULATED") {
      await claimScanCompletion(tx, params.completionScope, scanJobId, targetId, "SIMULATED");
      const updatedScan = await tx.scanJob.update({
        where: { id: scanJobId },
        data: simulationCompletionData(durationSec, logs),
        include: { target: { select: { name: true, url: true } } },
      });
      params.completionSignal?.throwIfAborted();
      return { updatedScan, newScore: null };
    }
    await claimScanCompletion(tx, params.completionScope, scanJobId, targetId, "COMPLETED");

    const existingActive = await tx.vulnerability.findMany({
      where: {
        targetId,
        status: { in: ["OPEN", "IN_REVIEW"] },
      },
      select: {
        id: true,
        title: true,
        affectedUrl: true,
        proofOfConcept: true,
        remediation: true,
      },
    });

    const existingMap = new Map(
      existingActive.map((v) => [`${v.title}::${v.affectedUrl}`, v])
    );

    const uniqueFindingsMap = new Map<string, ScanFindingRecord>();
    for (const f of findings) {
      const key = `${f.title}::${f.affectedUrl}`;
      if (!uniqueFindingsMap.has(key)) {
        uniqueFindingsMap.set(key, f);
      }
    }

    const toCreate: Array<{
      targetId: string;
      scanJobId: string;
      title: string;
      severity: string;
      cveId: string | null;
      cweId: string | null;
      cvssScore: number;
      status: string;
      affectedUrl: string;
      httpMethod: string;
      parameter: string | null;
      description: string;
      proofOfConcept: string | null;
      remediation: string | null;
    }> = [];

    const updatesToRun: Promise<unknown>[] = [];

    for (const [key, f] of uniqueFindingsMap.entries()) {
      const existingVuln = existingMap.get(key);

      if (existingVuln) {
        updatesToRun.push(
          tx.vulnerability.update({
            where: { id: existingVuln.id },
            data: {
              scanJobId,
              detectedAt: new Date(),
              proofOfConcept: f.proofOfConcept || existingVuln.proofOfConcept,
              remediation: f.remediation || existingVuln.remediation,
            },
          })
        );
      } else {
        toCreate.push({
          targetId,
          scanJobId,
          title: f.title,
          severity: f.severity,
          cveId: f.cveId || null,
          cweId: f.cweId || null,
          cvssScore: f.cvssScore,
          status: "OPEN",
          affectedUrl: f.affectedUrl,
          httpMethod: f.httpMethod,
          parameter: f.parameter || null,
          description: f.description,
          proofOfConcept: f.proofOfConcept || null,
          remediation: f.remediation || null,
        });
      }
    }

    if (updatesToRun.length > 0) {
      await Promise.all(updatesToRun);
    }
    if (toCreate.length > 0) {
      await tx.vulnerability.createMany({ data: toCreate });
    }

    const scanRecord = await tx.scanJob.update({
      where: { id: scanJobId },
      data: {
        status: "COMPLETED",
        findingsCount: uniqueFindingsMap.size,
        durationSec,
        logs: JSON.stringify(logs),
        completedAt: new Date(),
      },
      include: {
        target: { select: { name: true, url: true } },
      },
    });

    const targetVulns = await tx.vulnerability.findMany({
      where: { targetId },
      select: { severity: true, status: true },
    });
    const score = calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      })),
      sslStatus
    );

    await tx.target.update({
      where: { id: targetId },
      data: {
        securityScore: score,
        sslStatus,
        lastScannedAt: new Date(),
      },
    });

    params.completionSignal?.throwIfAborted();
    return { updatedScan: scanRecord, newScore: score };
  }, { timeout: 15000 });

  return { updatedScan, newScore };
}

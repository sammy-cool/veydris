import { NextResponse } from "next/server";
import { countTargets, findTargetById, findTargetScores } from "@/lib/repositories/targetRepository";
import { listVulnerabilitiesForStats } from "@/lib/repositories/vulnerabilityRepository";
import { listRecentScans } from "@/lib/repositories/scanRepository";
import { getCodeAnalysisAggregateStats } from "@/lib/repositories/codeAnalysisRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { apiError } from "@/lib/api/apiResponse";
import { safeParseJsonArray } from "@/lib/utils";
import { summarizeRecordedPosture } from "@/lib/domain/targetAssessment";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { Severity, VulnerabilityStatus } from "@/types";

function computeEffectiveScore(daysAgo: number, postureScore: number, vulnsCount: number, computedScore: number): number {
  if (daysAgo === 0 || vulnsCount === 0) return postureScore;
  return computedScore;
}

function resolveOverallGateStatus(totalAudits: number, failedGates: number): string {
  if (totalAudits === 0) return "NOT_CONFIGURED";
  if (failedGates > 0) return "FAILED";
  return "PASSED";
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const workspaceId = rbac.auth.workspaceId;
    const rawTargetId = new URL(req.url).searchParams.get("targetId")?.trim();
    const filterTargetId = rawTargetId && rawTargetId !== "ALL" ? rawTargetId : undefined;

    let scopedTarget: { id: string; name: string; url: string } | null = null;
    if (filterTargetId) {
      const target = await findTargetById(filterTargetId, workspaceId);
      if (!target) {
        return apiError("Selected target not found in workspace", 404);
      }
      scopedTarget = { id: target.id, name: target.name, url: target.url };
    }

    const totalTargets = await countTargets(workspaceId);
    const assessment = summarizeRecordedPosture(await findTargetScores(filterTargetId, workspaceId));
    const postureComplete = assessment.count > 0 && assessment.unassessed === 0;

    const allVulns = await listVulnerabilitiesForStats(5000, workspaceId, filterTargetId);

    const activeVulns = allVulns.filter(
      (v) => v.status === "OPEN" || v.status === "IN_REVIEW"
    );

    const criticalCount = activeVulns.filter((v) => v.severity === "CRITICAL").length;
    const highCount = activeVulns.filter((v) => v.severity === "HIGH").length;
    const mediumCount = activeVulns.filter((v) => v.severity === "MEDIUM").length;
    const lowCount = activeVulns.filter((v) => v.severity === "LOW").length;
    const infoCount = activeVulns.filter((v) => v.severity === "INFO").length;
    const resolvedCount = allVulns.filter((v) => v.status === "RESOLVED").length;

    // Calculate aggregated posture score
    const postureScore = calculateSecurityScore(
      allVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      }))
    );

    // Dynamically calculate past 5 audit milestones relative to current date using real historical SQLite records
    const now = Date.now();
    const dayMs = 86400000;
    const formatDay = (ts: number) =>
      new Date(ts).toLocaleDateString("en-US", { month: "short", day: "2-digit" });

    const milestones = [28, 21, 14, 7, 0];
    const postureTrends = milestones.map((daysAgo) => {
      const windowCutoff = new Date(now - daysAgo * dayMs);
      const vulnsAtTime = allVulns.filter((v) => new Date(v.detectedAt) <= windowCutoff);
      const activeAtTime = vulnsAtTime.filter(
        (v) => !v.resolvedAt || new Date(v.resolvedAt) > windowCutoff
      );
      const resolvedAtTime = vulnsAtTime.filter(
        (v) => v.resolvedAt && new Date(v.resolvedAt) <= windowCutoff
      );

      const computedScore = calculateSecurityScore(
        activeAtTime.map((v) => ({
          severity: v.severity as Severity,
          status: v.status as VulnerabilityStatus,
        }))
      );

      const effectiveScore = computeEffectiveScore(
        daysAgo,
        postureScore,
        vulnsAtTime.length,
        computedScore
      );

      return {
        date: formatDay(now - daysAgo * dayMs),
        score: effectiveScore,
        openIssues: daysAgo === 0 ? activeVulns.length : activeAtTime.length,
        resolvedIssues: daysAgo === 0 ? resolvedCount : resolvedAtTime.length,
      };
    });

    const recentScans = await listRecentScans(6, workspaceId, filterTargetId);

    const { codeTotals, gateGroups } = await getCodeAnalysisAggregateStats(workspaceId, filterTargetId);

    const totalAudits = codeTotals._count._all;
    const passedGates =
      gateGroups.find((g) => g.qualityGate === "PASSED")?._count._all ?? 0;
    const failedGates =
      gateGroups.find((g) => g.qualityGate === "FAILED")?._count._all ?? 0;
    const qualityGatePassRate = totalAudits > 0 ? Math.round((passedGates / totalAudits) * 100) : 100;
    const totalLinesOfCode = codeTotals._sum.linesOfCode ?? 0;
    const totalTechnicalDebtMinutes = codeTotals._sum.technicalDebtMin ?? 0;
    const totalVulnerabilities = codeTotals._sum.vulnsCount ?? 0;
    const totalBugs = codeTotals._sum.bugsCount ?? 0;
    const totalSmells = codeTotals._sum.smellsCount ?? 0;
    const totalHotspots = codeTotals._sum.hotspotsCount ?? 0;
    const overallGateStatus = resolveOverallGateStatus(totalAudits, failedGates);

    const codeQuality = {
      totalAudits,
      passedGates,
      failedGates,
      qualityGatePassRate,
      totalLinesOfCode,
      totalTechnicalDebtMinutes,
      totalVulnerabilities,
      totalBugs,
      totalSmells,
      totalHotspots,
      overallGateStatus,
    };

    return NextResponse.json({
      totalTargets,
      activeVulnerabilities: activeVulns.length,
      criticalVulnerabilities: criticalCount,
      highVulnerabilities: highCount,
      mediumVulnerabilities: mediumCount,
      lowVulnerabilities: lowCount,
      securityPostureScore: postureComplete ? postureScore : null,
      unassessedTargets: assessment.unassessed,
      resolvedIssues: resolvedCount,
      severityBreakdown: {
        critical: criticalCount,
        high: highCount,
        medium: mediumCount,
        low: lowCount,
        info: infoCount,
      },
      postureTrends: postureComplete ? postureTrends : [],
      codeQuality,
      scopedTarget,
      recentScans: recentScans.map((s) => ({
        id: s.id,
        targetId: s.targetId,
        targetName: s.target.name,
        targetUrl: s.target.url,
        profile: s.profile,
        status: s.status,
        findingsCount: s.findingsCount,
        durationSec: s.durationSec,
        logs: safeParseJsonArray<string>(s.logs),
        startedAt: s.startedAt?.toISOString() || null,
        completedAt: s.completedAt?.toISOString() || null,
        createdAt: s.createdAt.toISOString(),
      })),
    });
  } catch (error: unknown) {
    return apiError("Failed to fetch stats", 500, (error as Error).message);
  }
}

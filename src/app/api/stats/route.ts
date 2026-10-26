import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { Severity, VulnerabilityStatus } from "@/types";

export async function GET() {
  try {
    const targets = await prisma.target.findMany({
      include: {
        _count: {
          select: { vulnerabilities: true, scanJobs: true },
        },
      },
    });

    const allVulns = await prisma.vulnerability.findMany();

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

    // Mock trend trajectory for charts
    const postureTrends = [
      { date: "Oct 01", score: 68, openIssues: 12, resolvedIssues: 2 },
      { date: "Oct 07", score: 74, openIssues: 10, resolvedIssues: 5 },
      { date: "Oct 14", score: 78, openIssues: 8, resolvedIssues: 8 },
      { date: "Oct 21", score: 85, openIssues: 6, resolvedIssues: 12 },
      { date: "Oct 26", score: postureScore, openIssues: activeVulns.length, resolvedIssues: resolvedCount },
    ];

    const recentScans = await prisma.scanJob.findMany({
      take: 6,
      orderBy: { createdAt: "desc" },
      include: {
        target: {
          select: { name: true, url: true },
        },
      },
    });

    return NextResponse.json({
      totalTargets: targets.length,
      activeVulnerabilities: activeVulns.length,
      criticalVulnerabilities: criticalCount,
      highVulnerabilities: highCount,
      mediumVulnerabilities: mediumCount,
      lowVulnerabilities: lowCount,
      securityPostureScore: postureScore,
      resolvedIssues: resolvedCount,
      severityBreakdown: {
        critical: criticalCount,
        high: highCount,
        medium: mediumCount,
        low: lowCount,
        info: infoCount,
      },
      postureTrends,
      recentScans: recentScans.map((s) => ({
        id: s.id,
        targetId: s.targetId,
        targetName: s.target.name,
        targetUrl: s.target.url,
        profile: s.profile,
        status: s.status,
        findingsCount: s.findingsCount,
        durationSec: s.durationSec,
        logs: JSON.parse(s.logs || "[]"),
        startedAt: s.startedAt?.toISOString() || null,
        completedAt: s.completedAt?.toISOString() || null,
        createdAt: s.createdAt.toISOString(),
      })),
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch stats", details: (error as Error).message },
      { status: 500 }
    );
  }
}

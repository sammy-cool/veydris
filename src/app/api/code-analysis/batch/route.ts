import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { BatchCodeQualityAnalyzer, SourceFilePayload } from "@/lib/sonar/batchAnalyzer";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { files, projectName, targetId } = parsedBody.data;

    if (!Array.isArray(files) || files.length === 0) {
      return NextResponse.json(
        { error: "Array of files is required for batch project analysis" },
        { status: 400 }
      );
    }

    if (files.length > 50) {
      return NextResponse.json(
        { error: "Batch analysis capped at 50 files per request" },
        { status: 413 }
      );
    }

    const report = BatchCodeQualityAnalyzer.analyzeProject(
      files as SourceFilePayload[],
      typeof projectName === "string" && projectName.trim() ? projectName.trim() : "Batch Scan"
    );

    // Save batch summary in SQLite
    const record = await prisma.codeAnalysis.create({
      data: {
        targetId: typeof targetId === "string" && targetId.trim() ? targetId : null,
        fileName: `${report.projectName} (${report.totalFiles} files)`,
        language: "multi-language",
        linesOfCode: report.totalLinesOfCode,
        cyclomaticComplexity: report.maxCyclomaticComplexity,
        cognitiveComplexity: 0,
        technicalDebtMin: report.totalTechnicalDebtMin,
        qualityGate: report.qualityGate,
        securityRating: report.ratings.security,
        reliabilityRating: report.ratings.reliability,
        maintainabilityRating: report.ratings.maintainability,
        hotspotsRating: report.ratings.hotspots,
        bugsCount: report.counts.bugs,
        vulnsCount: report.counts.vulnerabilities,
        smellsCount: report.counts.codeSmells,
        hotspotsCount: report.counts.securityHotspots,
        issuesJson: JSON.stringify(report.fileReports.flatMap((r) => r.issues)),
      },
    });

    return NextResponse.json(
      {
        id: record.id,
        report,
        savedAt: record.analyzedAt,
      },
      { status: 201 }
    );
  } catch (error: any) {
    logger.error("Failed to execute batch code analysis", { error });
    return NextResponse.json(
      { error: error.message || "Failed to execute batch code analysis" },
      { status: 500 }
    );
  }
}

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { BatchCodeQualityAnalyzer, SourceFilePayload } from "@/lib/sonar/batchAnalyzer";
import { parseJsonBody } from "@/lib/api/apiResponse";

const batchAnalysisSchema = z.object({
  files: z
    .array(
      z.object({
        path: z.string().min(1).max(500),
        content: z.string().max(500_000),
        language: z.string().max(50).optional(),
      })
    )
    .min(1, "Array of files is required for batch project analysis"),
  projectName: z.string().max(200).optional(),
  targetId: z.string().min(1).optional().nullable(),
});

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;

    const rawFiles = parsedBody.data.files;
    if (Array.isArray(rawFiles) && rawFiles.length > 50) {
      return NextResponse.json(
        { error: "Batch analysis capped at 50 files per request" },
        { status: 413 }
      );
    }

    const parsed = batchAnalysisSchema.safeParse(parsedBody.data);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid batch analysis payload" },
        { status: 400 }
      );
    }

    const { files, projectName, targetId } = parsed.data;
    const cleanTargetId = targetId?.trim() || null;
    if (cleanTargetId) {
      const targetExists = await prisma.target.findUnique({
        where: { id: cleanTargetId },
        select: { id: true },
      });
      if (!targetExists) {
        return NextResponse.json({ error: "Target not found" }, { status: 404 });
      }
    }

    const report = BatchCodeQualityAnalyzer.analyzeProject(
      files as SourceFilePayload[],
      projectName?.trim() || "Batch Scan"
    );

    // Save batch summary in SQLite
    const record = await prisma.codeAnalysis.create({
      data: {
        targetId: cleanTargetId,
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

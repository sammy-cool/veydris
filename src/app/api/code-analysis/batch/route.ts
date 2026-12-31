import { isPracticeCode } from "@/lib/practiceCode";
import { SOURCE_JSON_BYTES } from "@/lib/api/boundedJson";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { targetExistsById } from "@/lib/repositories/targetRepository";
import { createCodeAnalysisRecord } from "@/lib/repositories/codeAnalysisRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { BatchCodeQualityAnalyzer, SourceFilePayload } from "@/lib/sonar/batchAnalyzer";
import { fingerprintAnalysis, serializeHistoryIssues } from "@/lib/sonar/analysisEvidence";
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

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, SOURCE_JSON_BYTES);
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
      const targetExists = await targetExistsById(cleanTargetId, rbac.auth.workspaceId);
      if (!targetExists) {
        return NextResponse.json({ error: "Target not found" }, { status: 404 });
      }
    }

    const report = BatchCodeQualityAnalyzer.analyzeProject(
      files as SourceFilePayload[],
      projectName?.trim() || "Batch Scan"
    );

    // Save batch summary in database
    if (files.some(file => isPracticeCode(file.content))) {
      return NextResponse.json({ previewOnly: true, report, scope: { workspaceId: rbac.auth.workspaceId, targetId: cleanTargetId } }, {
        headers: { "Cache-Control": "private, no-store" },
      });
    }

    const record = await createCodeAnalysisRecord({
      workspaceId: rbac.auth.workspaceId,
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
      issuesJson: serializeHistoryIssues(report.fileReports.flatMap((r) => r.issues)),
    });

    return NextResponse.json(
      {
        id: record.id,
        report,
        scope: { workspaceId: rbac.auth.workspaceId, targetId: cleanTargetId },
        evidence: fingerprintAnalysis(files),
        savedAt: record.analyzedAt,
      },
      { status: 201, headers: { "Cache-Control": "private, no-store" } }
    );
  } catch (error: unknown) {
    logger.error("Failed to execute batch code analysis", { error });
    return NextResponse.json(
      { error: "Failed to execute batch code analysis" },
      { status: 500 }
    );
  }
}

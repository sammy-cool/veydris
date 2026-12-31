import { isPracticeCode } from "@/lib/practiceCode";
import { SOURCE_JSON_BYTES } from "@/lib/api/boundedJson";
import { NextRequest, NextResponse } from "next/server";
import { targetExistsById } from "@/lib/repositories/targetRepository";
import {
  createCodeAnalysisRecord,
  deleteCodeAnalysisById,
  listCodeAnalyses,
  purgeAllCodeAnalyses,
} from "@/lib/repositories/codeAnalysisRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { parseJsonBody, isPrismaNotFoundError, apiError } from "@/lib/api/apiResponse";
import { fingerprintAnalysis, serializeHistoryIssues, inspectHistoryIssues } from "@/lib/sonar/analysisEvidence";

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, SOURCE_JSON_BYTES);
    if (!parsedBody.ok) return parsedBody.response;
    const { code, fileName, language, targetId } = parsedBody.data;

    if (!code || typeof code !== "string" || code.trim().length === 0) {
      return NextResponse.json(
        { error: "Source code is required for SAST and code quality analysis" },
        { status: 400 }
      );
    }

    if (code.length > 500_000) {
      return NextResponse.json(
        { error: "Payload exceeds 500KB analysis limit for single file" },
        { status: 413 }
      );
    }

    const effectiveFileName = (typeof fileName === "string" && fileName.trim()) || "source.ts";
    const effectiveLanguage = (typeof language === "string" && language.trim()) || "typescript";

    const cleanTargetId = typeof targetId === "string" && targetId.trim() ? targetId.trim() : null;
    if (cleanTargetId) {
      const targetExists = await targetExistsById(cleanTargetId, rbac.auth.workspaceId);
      if (!targetExists) {
        return apiError("Target not found", 404);
      }
    }

    const report = CodeQualityAnalyzer.analyzeCode(
      code,
      effectiveFileName,
      effectiveLanguage
    );

    // Persist analysis report to database
    if (isPracticeCode(code)) {
      return NextResponse.json({ previewOnly: true, report, scope: { workspaceId: rbac.auth.workspaceId, targetId: cleanTargetId } }, {
        headers: { "Cache-Control": "private, no-store" },
      });
    }

    const saved = await createCodeAnalysisRecord({
      workspaceId: rbac.auth.workspaceId,
      targetId: cleanTargetId,
      fileName: report.fileName,
      language: report.language,
      linesOfCode: report.linesOfCode,
      cyclomaticComplexity: report.cyclomaticComplexity,
      cognitiveComplexity: report.cognitiveComplexity,
      technicalDebtMin: report.technicalDebtMin,
      qualityGate: report.qualityGate,
      securityRating: report.ratings.security,
      reliabilityRating: report.ratings.reliability,
      maintainabilityRating: report.ratings.maintainability,
      hotspotsRating: report.ratings.hotspots,
      bugsCount: report.counts.bugs,
      vulnsCount: report.counts.vulnerabilities,
      smellsCount: report.counts.codeSmells,
      hotspotsCount: report.counts.securityHotspots,
      issuesJson: serializeHistoryIssues(report.issues),
    });

    return NextResponse.json(
      {
        id: saved.id,
        report,
        scope: { workspaceId: rbac.auth.workspaceId, targetId: cleanTargetId },
        evidence: fingerprintAnalysis([{ path: effectiveFileName, language: effectiveLanguage, content: code }]),
        savedAt: saved.analyzedAt,
      },
      { status: 201, headers: { "Cache-Control": "private, no-store" } }
    );
  } catch (error) {
    logger.error("Failed to execute code quality analysis", { error });
    return NextResponse.json(
      { error: "Failed to execute code quality analysis" },
      { status: 500 }
    );
  }
}

export async function GET(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const targetId = searchParams.get("targetId");

    const records = await listCodeAnalyses(targetId, 21, rbac.auth.workspaceId);
    const analyses = records.slice(0, 20).map(({ issuesJson, ...record }) => ({
      ...record, ...inspectHistoryIssues(issuesJson),
    }));
    return NextResponse.json({ analyses, workspaceId: rbac.auth.workspaceId, targetId, truncated: records.length > 20 }, {
      headers: { "Cache-Control": "private, no-store" },
    });
  } catch (error) {
    logger.error("Failed to fetch code quality history", { error });
    return NextResponse.json(
      { error: "Failed to fetch code quality history" },
      { status: 500 }
    );
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");
    const confirm = searchParams.get("confirm");

    const actor = rbac.auth.userEmail || rbac.auth.keyName || "admin";
    if (id) {
      await deleteCodeAnalysisById(id, rbac.auth.workspaceId, actor);
    } else {
      if (confirm !== "true") {
        return apiError(
          "Confirmation query parameter ?confirm=true is required to purge all code analysis records",
          400
        );
      }
      await purgeAllCodeAnalyses(rbac.auth.workspaceId, actor);
    }

    return NextResponse.json({ success: true, message: "Analysis records cleared" });
  } catch (error) {
    if (isPrismaNotFoundError(error)) {
      return apiError("Code analysis record not found", 404);
    }
    logger.error("Failed to delete code analysis record", { error });
    return apiError("Failed to delete code analysis record", 500);
  }
}

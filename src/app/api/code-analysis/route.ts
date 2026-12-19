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
import { recordAuditEvent } from "@/lib/audit/auditLogger";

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
      issuesJson: JSON.stringify(report.issues),
    });

    return NextResponse.json(
      {
        id: saved.id,
        report,
        savedAt: saved.analyzedAt,
      },
      { status: 201 }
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

    const analyses = await listCodeAnalyses(targetId, 20, rbac.auth.workspaceId);

    return NextResponse.json({ analyses });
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

    if (id) {
      await deleteCodeAnalysisById(id, rbac.auth.workspaceId);
      await recordAuditEvent({
        workspaceId: rbac.auth.workspaceId,
        actor: rbac.auth.userEmail || rbac.auth.keyName || "admin",
        action: "CODE_ANALYSIS_DELETED",
        targetId: id,
        severity: "WARNING",
        details: { analysisId: id },
      });
    } else {
      if (confirm !== "true") {
        return apiError(
          "Confirmation query parameter ?confirm=true is required to purge all code analysis records",
          400
        );
      }
      const deleted = await purgeAllCodeAnalyses(rbac.auth.workspaceId);
      await recordAuditEvent({
        workspaceId: rbac.auth.workspaceId,
        actor: rbac.auth.userEmail || rbac.auth.keyName || "admin",
        action: "CODE_ANALYSIS_PURGED",
        severity: "CRITICAL",
        details: { deletedCount: deleted.count },
      });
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

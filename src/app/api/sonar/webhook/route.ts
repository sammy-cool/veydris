import { NextRequest, NextResponse } from "next/server";
import { AUTH_CONSTANTS } from "@/constants";
import { logger } from "@/lib/logger";
import { decryptSecretAtRest } from "@/lib/security/secretBox";
import {
  findSonarConfig,
  createSonarWebhookAnalysisRecord,
} from "@/lib/repositories/settingsRepository";
import { findTargetByNameOrUrlMatch } from "@/lib/repositories/targetRepository";
import crypto from "node:crypto";

function timingSafeMatch(received: string, expected: string): boolean {
  const a = Buffer.from(received);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function POST(req: NextRequest) {
  try {
    const rawBody = await req.text();
    const workspaceId =
      req.nextUrl.searchParams.get("workspaceId")?.trim() ||
      req.headers.get("x-veydris-workspace-id")?.trim() ||
      AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
    const config = await findSonarConfig(workspaceId);
    const secret = config?.token ? decryptSecretAtRest(config.token).trim() : "";

    if (!secret && process.env.NODE_ENV === "production") {
      return NextResponse.json(
        { error: "Unauthorized: Sonar webhook secret is not configured." },
        { status: 401 }
      );
    }

    if (secret) {
      const hmacHeader = req.headers.get("x-sonar-webhook-hmac-sha256") || "";
      const authHeader = req.headers.get("authorization") || "";
      const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";

      let verified = false;
      if (hmacHeader) {
        const expected = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
        verified = timingSafeMatch(hmacHeader, expected);
      } else if (bearerToken) {
        verified = timingSafeMatch(bearerToken, secret);
      }

      if (!verified) {
        return NextResponse.json(
          { error: "Unauthorized: Invalid Sonar webhook secret or HMAC signature." },
          { status: 401 }
        );
      }
    }

    interface SonarWebhookPayload {
      project?: { key?: string; name?: string };
      qualityGate?: {
        status?: string;
        conditions?: Array<{
          metric?: string;
          status?: string;
          value?: string;
          errorThreshold?: string;
        }>;
      };
      branch?: { name?: string };
      analysedAt?: string;
      properties?: Record<string, string>;
    }

    let payload: SonarWebhookPayload;
    try {
      payload = JSON.parse(rawBody) as SonarWebhookPayload;
    } catch {
      return NextResponse.json({ error: "Malformed JSON payload" }, { status: 400 });
    }

    if (!payload || !payload.project || !payload.qualityGate) {
      return NextResponse.json(
        { error: "Invalid SonarQube webhook payload format" },
        { status: 400 }
      );
    }

    const {
      project,
      qualityGate,
      analysedAt,
      branch,
    } = payload;

    const projectKey = project.key || "unknown_project";
    const projectName = project.name || projectKey;
    const qgStatus = qualityGate.status === "OK" ? "PASSED" : "FAILED";

    // Attempt to match an existing Target by project name, key, or repository URL within the webhook's workspace
    const matchedTarget = await findTargetByNameOrUrlMatch(projectName, projectKey, workspaceId);

    // Parse conditions into issues or summary
    const conditions = Array.isArray(qualityGate.conditions)
      ? qualityGate.conditions
      : [];

    let bugsCount = 0;
    let vulnsCount = 0;
    let smellsCount = 0;
    let hotspotsCount = 0;

    for (const cond of conditions) {
      const metric = (cond.metric || "").toLowerCase();
      const val = parseInt(cond.value || "0", 10) || 0;
      if (metric.includes("bug")) bugsCount += val;
      if (metric.includes("vulnerabilit")) vulnsCount += val;
      if (metric.includes("code_smell")) smellsCount += val;
      if (metric.includes("security_hotspot")) hotspotsCount += val;
    }

    // Persist into CodeAnalysis table
    const branchSuffix = branch?.name ? ` [${branch.name}]` : "";
    const parsedAnalysedAt = analysedAt ? new Date(analysedAt) : null;
    const record = await createSonarWebhookAnalysisRecord({
      workspaceId,
      targetId: matchedTarget ? matchedTarget.id : null,
      fileName: `${projectKey}${branchSuffix}`,
      qualityGate: qgStatus,
      securityRating: qgStatus === "PASSED" ? "A" : "D",
      reliabilityRating: bugsCount === 0 ? "A" : "C",
      maintainabilityRating: smellsCount === 0 ? "A" : "B",
      hotspotsRating: hotspotsCount === 0 ? "A" : "C",
      bugsCount,
      vulnsCount,
      smellsCount,
      hotspotsCount,
      issuesJson: JSON.stringify(conditions),
      analyzedAt: parsedAnalysedAt && !Number.isNaN(parsedAnalysedAt.getTime()) ? parsedAnalysedAt : new Date(),
    });

    return NextResponse.json({
      status: "received",
      analysisId: record.id,
      matchedTargetId: matchedTarget?.id || null,
      projectKey,
      qualityGate: qgStatus,
      conditionsChecked: conditions.length,
    });
  } catch (error) {
    logger.error("Failed to process SonarQube webhook", { error });
    return NextResponse.json(
      { error: "Failed to process SonarQube webhook" },
      { status: 500 }
    );
  }
}

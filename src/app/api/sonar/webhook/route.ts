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

function verifySonarWebhookAuth(req: NextRequest, rawBody: string, secret: string): NextResponse | null {
  if (!secret) {
    return NextResponse.json(
      { error: "Unauthorized: Sonar webhook secret is not configured." },
      { status: 401 }
    );
  }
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
  return null;
}

interface SonarCondition {
  metric?: string;
  status?: string;
  value?: string;
  errorThreshold?: string;
}

function summarizeSonarConditions(conditions: SonarCondition[]) {
  let bugsCount = 0;
  let vulnsCount = 0;
  let smellsCount = 0;
  let hotspotsCount = 0;

  for (const cond of conditions) {
    const metric = (cond.metric || "").toLowerCase();
    const val = Math.max(0, parseInt(cond.value || "0", 10) || 0);
    if (metric === "bugs" || metric === "new_bugs") bugsCount += val;
    else if (metric === "vulnerabilities" || metric === "new_vulnerabilities") vulnsCount += val;
    else if (metric === "code_smells" || metric === "new_code_smells") smellsCount += val;
    else if (metric === "security_hotspots" || metric === "new_security_hotspots") hotspotsCount += val;
  }
  return { bugsCount, vulnsCount, smellsCount, hotspotsCount };
}

interface SonarWebhookPayload {
  project?: { key?: string; name?: string };
  qualityGate?: {
    status?: string;
    conditions?: SonarCondition[];
  };
  branch?: { name?: string };
  analysedAt?: string;
}

function parseSonarWebhookPayload(rawBody: string): {
  errorResponse?: NextResponse;
  payload?: SonarWebhookPayload;
} {
  let payload: SonarWebhookPayload;
  try {
    payload = JSON.parse(rawBody) as SonarWebhookPayload;
  } catch {
    return { errorResponse: NextResponse.json({ error: "Malformed JSON payload" }, { status: 400 }) };
  }
  if (!payload?.project || !payload?.qualityGate) {
    return {
      errorResponse: NextResponse.json(
        { error: "Invalid SonarQube webhook payload format" },
        { status: 400 }
      ),
    };
  }
  return { payload };
}

function parseWebhookAnalysedDate(rawDate: string | undefined): Date {
  if (!rawDate) return new Date();
  const parsed = new Date(rawDate);
  return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
}

function buildSonarRatings(qgStatus: string, bugsCount: number, smellsCount: number, hotspotsCount: number) {
  return {
    securityRating: qgStatus === "PASSED" ? "A" : "D",
    reliabilityRating: bugsCount === 0 ? "A" : "C",
    maintainabilityRating: smellsCount === 0 ? "A" : "B",
    hotspotsRating: hotspotsCount === 0 ? "A" : "C",
  };
}

export async function POST(req: NextRequest) {
  try {
    const rawBody = await req.text();
    if (rawBody.length > 512_000) {
      return NextResponse.json({ error: "Sonar webhook payload exceeds 512KB limit." }, { status: 413 });
    }
    const workspaceId =
      req.nextUrl.searchParams.get("workspaceId")?.trim() ||
      req.headers.get("x-veydris-workspace-id")?.trim() ||
      AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
    const config = await findSonarConfig(workspaceId);
    const secret = config?.token ? decryptSecretAtRest(config.token).trim() : "";

    const authErr = verifySonarWebhookAuth(req, rawBody, secret);
    if (authErr) return authErr;

    const { errorResponse, payload } = parseSonarWebhookPayload(rawBody);
    if (errorResponse || !payload) return errorResponse!;

    const projectKey = payload.project?.key || "unknown_project";
    const projectName = payload.project?.name || projectKey;
    const qgStatus = payload.qualityGate?.status === "OK" ? "PASSED" : "FAILED";
    const matchedTarget = await findTargetByNameOrUrlMatch(projectName, projectKey, workspaceId);
    const conditions = Array.isArray(payload.qualityGate?.conditions)
      ? payload.qualityGate.conditions
      : [];
    const { bugsCount, vulnsCount, smellsCount, hotspotsCount } = summarizeSonarConditions(conditions);
    const branchSuffix = payload.branch?.name ? ` [${payload.branch.name}]` : "";
    const ratings = buildSonarRatings(qgStatus, bugsCount, smellsCount, hotspotsCount);

    const record = await createSonarWebhookAnalysisRecord({
      workspaceId,
      targetId: matchedTarget?.id ?? null,
      fileName: `${projectKey}${branchSuffix}`,
      qualityGate: qgStatus,
      ...ratings,
      bugsCount,
      vulnsCount,
      smellsCount,
      hotspotsCount,
      issuesJson: JSON.stringify(conditions),
      analyzedAt: parseWebhookAnalysedDate(payload.analysedAt),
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

import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { logger } from "@/lib/logger";
import { decryptSecretAtRest } from "@/lib/security/secretBox";
import crypto from "node:crypto";

function timingSafeMatch(received: string, expected: string): boolean {
  const a = Buffer.from(received);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function POST(req: NextRequest) {
  try {
    const rawBody = await req.text();
    const config = await prisma.sonarConfig.findFirst();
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

    // Attempt to match an existing Target by project name, key, or repository URL
    const matchedTarget = await prisma.target.findFirst({
      where: {
        OR: [
          { name: { contains: projectName } },
          { url: { contains: projectKey } },
        ],
      },
    });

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
    const record = await prisma.codeAnalysis.create({
      data: {
        targetId: matchedTarget ? matchedTarget.id : null,
        fileName: `${projectKey}${branchSuffix}`,
        language: "sonar-project",
        linesOfCode: 0,
        cyclomaticComplexity: 0,
        cognitiveComplexity: 0,
        technicalDebtMin: 0,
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
        analyzedAt: (() => {
          const parsed = analysedAt ? new Date(analysedAt) : null;
          return parsed && !Number.isNaN(parsed.getTime()) ? parsed : new Date();
        })(),
      },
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

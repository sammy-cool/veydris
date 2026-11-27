import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const body = await req.json();
    const { targetId, projectKey, serverUrl, token } = body;

    if (!targetId || !projectKey) {
      return NextResponse.json(
        { error: "Both targetId and projectKey are required for synchronization" },
        { status: 400 }
      );
    }

    let effectiveUrl = serverUrl;
    let effectiveToken = token;

    if (!effectiveUrl) {
      const config = await prisma.sonarConfig.findFirst();
      if (!config) {
        return NextResponse.json(
          { error: "No Sonar configuration found in settings" },
          { status: 400 }
        );
      }
      effectiveUrl = config.serverUrl;
      effectiveToken = config.token;
    }

    const result = await SonarQubeClient.syncProjectToTarget(
      effectiveUrl,
      effectiveToken || "",
      projectKey.trim(),
      targetId
    );

    return NextResponse.json(result);
  } catch (error: any) {
    logger.error("Failed to synchronize Sonar project to target", { error });
    return NextResponse.json(
      { error: error.message || "Failed to synchronize Sonar project to target" },
      { status: 500 }
    );
  }
}

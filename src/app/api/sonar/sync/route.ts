import { NextRequest, NextResponse } from "next/server";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { decryptSecretAtRest } from "@/lib/security/secretBox";
import { findTargetById } from "@/lib/repositories/targetRepository";
import { findSonarConfig } from "@/lib/repositories/settingsRepository";

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { targetId, projectKey, serverUrl, token } = parsedBody.data;

    if (typeof targetId !== "string" || !targetId.trim() || typeof projectKey !== "string" || !projectKey.trim()) {
      return NextResponse.json(
        { error: "Both targetId and projectKey strings are required for synchronization" },
        { status: 400 }
      );
    }

    const targetExists = await findTargetById(targetId.trim(), rbac.auth.workspaceId);
    if (!targetExists) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    let effectiveUrl = typeof serverUrl === "string" ? serverUrl.trim() : "";
    let effectiveToken = typeof token === "string" ? token : "";

    if (!effectiveUrl) {
      const config = await findSonarConfig(rbac.auth.workspaceId);
      if (!config) {
        return NextResponse.json(
          { error: "No Sonar configuration found in settings" },
          { status: 400 }
        );
      }
      effectiveUrl = config.serverUrl;
      effectiveToken = decryptSecretAtRest(config.token);
    }

    const ssrfCheck = await validateSsrfTarget(effectiveUrl);
    if (!ssrfCheck.valid) {
      return NextResponse.json(
        { error: `SSRF Security Violation: ${ssrfCheck.error}` },
        { status: 403 }
      );
    }

    const result = await SonarQubeClient.syncProjectToTarget(
      effectiveUrl,
      effectiveToken || "",
      projectKey.trim(),
      targetId.trim()
    );

    return NextResponse.json(result);
  } catch (error: unknown) {
    logger.error("Failed to synchronize Sonar project to target", { error });
    return NextResponse.json(
      { error: "Failed to synchronize Sonar project to target" },
      { status: 500 }
    );
  }
}

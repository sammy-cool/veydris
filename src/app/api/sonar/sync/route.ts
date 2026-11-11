import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";

export async function POST(req: NextRequest) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Sonar synchronization requires an active session or API token." },
        { status: 401 }
      );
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
    console.error("[Sonar Sync Route Error]:", error);
    return NextResponse.json(
      { error: error.message || "Failed to synchronize Sonar project to target" },
      { status: 500 }
    );
  }
}

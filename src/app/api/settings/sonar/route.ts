import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { findSonarConfig } from "@/lib/repositories/settingsRepository";
import { pausedExternalOperation } from "@/lib/sonar/externalEvidence";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) return rbac.errorResponse!;
    const config = await findSonarConfig(rbac.auth.workspaceId);
    return NextResponse.json({ config: {
      hasServer: Boolean(config?.serverUrl),
      hasToken: Boolean(config?.token),
      configuredAutoSync: config?.autoSync ?? false,
      autoSync: false,
      connectionAvailable: false,
    } }, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    logger.error("Failed to load Sonar configuration", { error });
    return NextResponse.json({ error: "Failed to load Sonar configuration" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN"]);
  if (!rbac.allowed) return rbac.errorResponse!;
  return NextResponse.json(pausedExternalOperation("sonar"), { status: 409 });
}

export async function PUT(req: Request) {
  return POST(req);
}

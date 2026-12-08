import { NextResponse } from "next/server";
import { resetAndSeedDemoDatabaseAtomic } from "@/lib/repositories/systemRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { apiError } from "@/lib/api/apiResponse";
import { logger } from "@/lib/logger";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    if (process.env.NODE_ENV === "production" && process.env.ALLOW_DB_RESEED !== "true") {
      return apiError("Database re-seed is disabled in production unless ALLOW_DB_RESEED=true.", 403);
    }

    // 1-6. Execute clean & seed sequence atomically scoped to the caller's workspace
    await resetAndSeedDemoDatabaseAtomic(rbac.auth.workspaceId, rbac.auth.keyId);

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Admin",
      action: "DATABASE_RESEED_EXECUTED",
      severity: "CRITICAL",
      details: { targetsCount: 3, scansCount: 2, findingsCount: 5 },
    });

    return NextResponse.json({
      success: true,
      message: "Database successfully re-seeded with pristine default security targets and findings.",
      targetsCount: 3,
      scansCount: 2,
      findingsCount: 5,
    });
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    logger.error("Database re-seeding error", { error });
    return apiError("Failed to re-seed database", 500, msg);
  }
}

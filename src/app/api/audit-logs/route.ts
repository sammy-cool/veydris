import { NextResponse } from "next/server";
import { getRecentAuditLogs } from "@/lib/audit/auditLogger";
import { enforceRbac } from "@/lib/auth/rbac";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const limit = parseInt(searchParams.get("limit") || "50", 10);

    const logs = await getRecentAuditLogs(isNaN(limit) ? 50 : limit);

    return NextResponse.json({
      success: true,
      count: logs.length,
      logs: logs.map((log) => ({
        id: log.id,
        actor: log.actor,
        action: log.action,
        targetId: log.targetId,
        targetName: log.targetName,
        severity: log.severity,
        details: (() => {
          try {
            return JSON.parse(log.details);
          } catch {
            return log.details;
          }
        })(),
        timestamp: log.timestamp.toISOString(),
      })),
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to retrieve audit logs", details: (error as Error).message },
      { status: 500 }
    );
  }
}

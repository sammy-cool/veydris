import { getRecentAuditLogs } from "@/lib/audit/auditLogger";
import { withApiHandler, apiSuccess, clampPaginationLimit } from "@/lib/api/apiResponse";

export const GET = withApiHandler(
  async (req, ctx) => {
    const { searchParams } = new URL(req.url);
    const limit = clampPaginationLimit(searchParams.get("limit"), 50, 200);

    const logs = await getRecentAuditLogs(limit, ctx.auth?.workspaceId);

    const response = apiSuccess(
      {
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
      },
      200,
      ctx.requestId
    );
    response.headers.set("Cache-Control", "private, no-store");
    return response;
  },
  {
    allowedRoles: ["ADMIN", "AUDITOR"],
    errorMessage: "Failed to retrieve audit logs",
  }
);

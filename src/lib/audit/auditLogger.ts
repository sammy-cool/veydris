import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { logger } from "@/lib/logger";

export type AuditSeverity = "INFO" | "WARNING" | "CRITICAL";

export interface CreateAuditLogParams {
  workspaceId?: string;
  actor?: string;
  action: string;
  targetId?: string | null;
  targetName?: string | null;
  severity?: AuditSeverity;
  details: string | Record<string, unknown>;
}

/**
 * Enterprise Audit Logging Service:
 * Records lifecycle events on a best-effort basis; this is not a tamper-proof audit store.
 */
export async function recordAuditEvent(params: CreateAuditLogParams) {
  try {
    const detailsStr =
      typeof params.details === "string"
        ? params.details
        : JSON.stringify(params.details);

    return await prisma.auditLog.create({
      data: {
        workspaceId: params.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
        actor: params.actor || "System",
        action: params.action,
        targetId: params.targetId || null,
        targetName: params.targetName || null,
        severity: params.severity || "INFO",
        details: detailsStr,
      },
    });
  } catch (error) {
    // Audit logging failure should not crash business operations, but log to stderr
    console.error("[AuditLogService] Failed to record audit event:", error);
    return null;
  }
}

/**
 * Query recent audit events for compliance dossiers and SOC 2 / ISO 27001 trail reviews.
 */
export async function getRecentAuditLogs(limit = 50, workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID) {
  try {
    const safeLimit = Number.isFinite(limit) && limit > 0 ? Math.min(Math.floor(limit), 200) : 50;
    return await prisma.auditLog.findMany({
      where: { workspaceId },
      orderBy: [{ timestamp: "desc" }, { id: "desc" }],
      take: safeLimit,
    });
  } catch (error) {
    logger.error("Failed to query audit logs", { error, workspaceId });
    throw error;
  }
}

/**
 * Prune audit logs older than the retention threshold.
 */
export async function pruneAuditLogs(daysToKeep = 90): Promise<number> {
  try {
    const cutoffDate = new Date(Date.now() - daysToKeep * 24 * 60 * 60 * 1000);
    const result = await prisma.auditLog.deleteMany({
      where: {
        timestamp: { lt: cutoffDate },
      },
    });
    return result.count;
  } catch (error) {
    logger.error("Failed to prune historical audit logs", { error, daysToKeep });
    return 0;
  }
}

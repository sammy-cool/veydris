import { logger } from "@/lib/logger";
import { getEnvAudit } from "@/config/env";
import { getDatabaseConnection } from "@/lib/db/connection.mjs";

async function auditStartupEnvironment(): Promise<void> {
  try {
    const audit = getEnvAudit();
    if (audit.missingCritical.length > 0) {
      const msg = `[EnvAudit] CRITICAL missing env vars: ${audit.missingCritical.join(", ")}`;
      if (audit.strictModeEnabled && process.env.NODE_ENV === "production") {
        throw new Error(msg);
      }
      logger.warn(msg);
    }
    if (audit.missingOptional.length > 0) {
      logger.info(
        `[EnvAudit] ${audit.configuredCount}/${audit.totalVars} env vars configured. Optional not supplied: ${audit.missingOptional.join(", ")}`
      );
    }
  } catch (err) {
    logger.error("[Instrumentation] Environment audit check failed", { error: err });
    if (process.env.STRICT_ENV_CHECK === "true" && process.env.NODE_ENV === "production") {
      throw err;
    }
  }
}

async function initBackgroundDaemons(): Promise<void> {
  try {
    const { startSchedulerDaemon } = await import("@/lib/scheduler/cronEngine");
    const status = startSchedulerDaemon(60000);
    if (status.started) {
      logger.info("[Instrumentation] Veydris Continuous Audit Scheduler Daemon initialized.");
    }
  } catch (err) {
    logger.error("[Instrumentation] Failed to start scheduler daemon", { error: err });
  }

  try {
    const { startAutonomousHeartbeat } = await import("@/lib/services/autonomousHeartbeat");
    const heartbeatStatus = startAutonomousHeartbeat();
    if (heartbeatStatus.started) {
      logger.info("[Instrumentation] Veydris Autonomous Heartbeat Daemon initialized.");
    }
  } catch (err) {
    logger.error("[Instrumentation] Failed to start autonomous heartbeat daemon", { error: err });
  }
}

async function initLifecycleHooks(startedAt: Date): Promise<void> {
  try {
    const { reconcileOrphanedScanJobs, registerGracefulShutdown } = await import("@/lib/services/lifecycleManager");
    registerGracefulShutdown();
    const { ensureTursoSchema } = await import("@/lib/db/prisma");
    await ensureTursoSchema();
    await reconcileOrphanedScanJobs(startedAt);
    logger.info("[Instrumentation] Veydris Lifecycle & Graceful Shutdown hooks initialized.");
  } catch (err) {
    logger.error("[Instrumentation] Failed to initialize lifecycle hooks", { error: err });
  }
}

/**
 * Bootstraps Node.js-only background daemons, schema sync, and graceful shutdown hooks.
 */
export async function bootstrapNodeRuntime(): Promise<void> {
  const startedAt = new Date();
  await auditStartupEnvironment();
  // Configuration errors are fatal, not transient database outages.
  getDatabaseConnection();
  await initLifecycleHooks(startedAt);
  await initBackgroundDaemons();
}

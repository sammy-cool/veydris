/**
 * Next.js Lifecycle Instrumentation Hook
 * Automatically initializes persistent background daemons (e.g. continuous audit scheduler)
 * within the Node.js server runtime without interfering with build or edge workers.
 */

export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.NODE_ENV !== "test") {
    try {
      const { getEnvAudit } = await import("@/config/env");
      const audit = getEnvAudit();
      if (audit.missingCritical.length > 0) {
        const msg = `[EnvAudit] CRITICAL missing env vars: ${audit.missingCritical.join(", ")}`;
        if (audit.strictModeEnabled && process.env.NODE_ENV === "production") {
          throw new Error(msg);
        }
        console.warn(msg);
      }
      if (audit.missingOptional.length > 0) {
        console.info(
          `[EnvAudit] ${audit.configuredCount}/${audit.totalVars} env vars configured. Optional using defaults: ${audit.missingOptional.join(", ")}`
        );
      }
    } catch (err) {
      console.error("[Instrumentation] Environment audit check failed:", err);
      if (process.env.STRICT_ENV_CHECK === "true" && process.env.NODE_ENV === "production") {
        throw err;
      }
    }

    try {
      const { startSchedulerDaemon } = await import("@/lib/scheduler/cronEngine");
      const status = startSchedulerDaemon(60000);
      if (status.started) {
        console.log("[Instrumentation] Veydris Continuous Audit Scheduler Daemon initialized.");
      }
    } catch (err) {
      console.error("[Instrumentation] Failed to start scheduler daemon:", err);
    }

    try {
      const { startAutonomousHeartbeat } = await import("@/lib/services/autonomousHeartbeat");
      const heartbeatStatus = startAutonomousHeartbeat();
      if (heartbeatStatus.started) {
        console.log("[Instrumentation] Veydris Autonomous Heartbeat Daemon initialized.");
      }
    } catch (err) {
      console.error("[Instrumentation] Failed to start autonomous heartbeat daemon:", err);
    }

    try {
      const { reconcileOrphanedScanJobs, registerGracefulShutdown } = await import("@/lib/services/lifecycleManager");
      await reconcileOrphanedScanJobs();
      registerGracefulShutdown();
      console.log("[Instrumentation] Veydris Lifecycle & Graceful Shutdown hooks initialized.");
    } catch (err) {
      console.error("[Instrumentation] Failed to initialize lifecycle hooks:", err);
    }
  }
}

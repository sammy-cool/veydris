/**
 * Next.js Lifecycle Instrumentation Hook
 * Automatically initializes persistent background daemons (e.g. continuous audit scheduler)
 * within the Node.js server runtime without interfering with build or edge workers.
 */

export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.NODE_ENV !== "test") {
    try {
      const { startSchedulerDaemon } = await import("@/lib/scheduler/cronEngine");
      const status = startSchedulerDaemon(60000);
      if (status.started) {
        console.log("[Instrumentation] Veydris Continuous Audit Scheduler Daemon initialized.");
      }
    } catch (err) {
      console.error("[Instrumentation] Failed to start scheduler daemon:", err);
    }
  }
}

/**
 * Next.js Lifecycle Instrumentation Hook
 * Automatically initializes persistent background daemons (e.g. continuous audit scheduler)
 * within the Node.js server runtime without interfering with build or edge workers.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.NODE_ENV !== "test" && process.env.NEXT_PHASE !== "phase-production-build") {
    const { bootstrapNodeRuntime } = await import("@/lib/services/runtimeBootstrap");
    await bootstrapNodeRuntime();
  }
}

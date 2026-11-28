/**
 * Server Lifecycle & Infrastructure Resilience Manager
 * 
 * Handles:
 * 1. Startup reconciliation: Recovers any orphaned scan jobs left in 'RUNNING' status
 *    due to container restarts, auto-deploys, or cold shutdowns.
 * 2. Graceful shutdown: Intercepts SIGTERM/SIGINT signals from Render or Docker,
 *    cleanly stops background daemons, and closes database connections.
 */

import { prisma } from "@/lib/db/prisma";
import { stopAutonomousHeartbeat } from "@/lib/services/autonomousHeartbeat";
import { stopSchedulerDaemon } from "@/lib/scheduler/cronEngine";

interface LifecycleGlobalState {
  __veydris_shutdown_registered: boolean;
}

const lifecycleGlobal = globalThis as unknown as LifecycleGlobalState;

/**
 * Reconciles orphaned scan jobs that were in 'RUNNING' state when the previous container terminated.
 */
export async function reconcileOrphanedScanJobs(): Promise<{ reconciledCount: number }> {
  try {
    const runningJobs = await prisma.scanJob.findMany({
      where: { status: "RUNNING" },
      select: { id: true, logs: true },
    });

    if (runningJobs.length === 0) {
      return { reconciledCount: 0 };
    }

    const now = new Date();
    const { safeParseJsonArray } = await import("@/lib/utils");
    await prisma.$transaction(
      runningJobs.map((job) => {
        const existingLogs = safeParseJsonArray<string>(job.logs);
        existingLogs.push(
          `[System Recovery ${now.toISOString()}] Scan job interrupted by container restart, cold shutdown, or new deployment.`
        );
        return prisma.scanJob.update({
          where: { id: job.id },
          data: {
            status: "FAILED",
            completedAt: now,
            logs: JSON.stringify(existingLogs),
          },
        });
      })
    );

    console.log(`[LifecycleManager] Reconciled ${runningJobs.length} orphaned scan job(s) from previous container instance.`);
    return { reconciledCount: runningJobs.length };
  } catch (error) {
    console.error("[LifecycleManager] Failed to reconcile orphaned scan jobs on startup:", error);
    return { reconciledCount: 0 };
  }
}

/**
 * Registers process signal handlers (SIGTERM, SIGINT) for graceful shutdown on Render.
 */
export function registerGracefulShutdown(): boolean {
  if (lifecycleGlobal.__veydris_shutdown_registered) {
    return false;
  }

  const handleShutdown = async (signal: string) => {
    console.log(`[LifecycleManager] Received ${signal}. Initiating graceful infrastructure shutdown...`);

    try {
      stopAutonomousHeartbeat();
      stopSchedulerDaemon();
      await prisma.$disconnect();
      console.log("[LifecycleManager] Cleanup completed successfully. Exiting process.");
      process.exit(0);
    } catch (err) {
      console.error("[LifecycleManager] Error during graceful shutdown cleanup:", err);
      process.exit(1);
    }
  };

  process.once("SIGTERM", () => {
    void handleShutdown("SIGTERM");
  });

  process.once("SIGINT", () => {
    void handleShutdown("SIGINT");
  });

  lifecycleGlobal.__veydris_shutdown_registered = true;
  return true;
}

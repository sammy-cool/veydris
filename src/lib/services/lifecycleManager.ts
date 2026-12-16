/**
 * Server Lifecycle & Infrastructure Resilience Manager
 * 
 * Handles:
 * 1. Startup reconciliation: Recovers orphaned RUNNING and QUEUED scan jobs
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
 * Reconciles unfinished jobs from before startup. Queue work is process-local,
 * so queued jobs cannot resume after the process that owned them has exited.
 */
export async function reconcileOrphanedScanJobs(startedBefore = new Date()): Promise<{ reconciledCount: number }> {
  try {
    const unfinishedJobs = await prisma.scanJob.findMany({
      where: { status: { in: ["RUNNING", "QUEUED"] }, createdAt: { lt: startedBefore } },
      select: { id: true, status: true, logs: true },
    });

    if (unfinishedJobs.length === 0) {
      return { reconciledCount: 0 };
    }

    const now = new Date();
    const { safeParseJsonArray } = await import("@/lib/utils");
    const updates = await prisma.$transaction(
      unfinishedJobs.map((job) => {
        const existingLogs = safeParseJsonArray<string>(job.logs);
        existingLogs.push(
          `[System Recovery ${now.toISOString()}] Scan job interrupted by container restart, cold shutdown, or new deployment.`
        );
        return prisma.scanJob.updateMany({
          // A completion or transition committed after the read must win.
          where: { id: job.id, status: job.status, createdAt: { lt: startedBefore } },
          data: {
            status: "FAILED",
            completedAt: now,
            logs: JSON.stringify(existingLogs),
          },
        });
      })
    );

    const reconciledCount = updates.reduce((count, update) => count + update.count, 0);
    console.log(`[LifecycleManager] Reconciled ${reconciledCount} orphaned scan job(s) from previous container instance.`);
    return { reconciledCount };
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

import { prisma } from "@/lib/db/prisma";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
export { triggerScheduledAuditsIfDue } from "./schedulePolicy";

const schedulerGlobal = globalThis as unknown as {
  __veydris_scheduler_timer?: NodeJS.Timeout | null;
  __veydris_scheduler_busy?: boolean;
};

/**
 * Starts the persistent in-process scheduler daemon.
 * Periodically processes webhook retries. Scheduled scan execution is paused.
 */
export function startSchedulerDaemon(intervalMs = 60000): { started: boolean; intervalMs: number } {
  if (schedulerGlobal.__veydris_scheduler_timer) {
    return { started: false, intervalMs };
  }

  schedulerGlobal.__veydris_scheduler_timer = setInterval(async () => {
    if (schedulerGlobal.__veydris_scheduler_busy) return;
    try {
      schedulerGlobal.__veydris_scheduler_busy = true;
      await WebhookDlqManager.processRetries();
    } catch (err) {
      console.error("[SchedulerDaemon] Error during scheduled cycle:", err);
    } finally {
      schedulerGlobal.__veydris_scheduler_busy = false;
    }
  }, intervalMs);

  // Unref in Node environment so background timer doesn't prevent graceful test/process shutdown
  if (typeof schedulerGlobal.__veydris_scheduler_timer?.unref === "function") {
    schedulerGlobal.__veydris_scheduler_timer.unref();
  }

  return { started: true, intervalMs };
}

/**
 * Stops the scheduler daemon.
 */
export function stopSchedulerDaemon(): boolean {
  if (schedulerGlobal.__veydris_scheduler_timer) {
    clearInterval(schedulerGlobal.__veydris_scheduler_timer);
    schedulerGlobal.__veydris_scheduler_timer = null;
    // An in-flight cycle owns the busy flag until its finally block runs.
    return true;
  }
  return false;
}

/**
 * Returns whether the daemon is currently active.
 */
export function isSchedulerDaemonRunning(): boolean {
  return !!schedulerGlobal.__veydris_scheduler_timer;
}

/**
 * Prunes historical completed scan jobs and logs older than the retention threshold.
 */
export async function pruneHistoricalLogs(daysToKeep = 30): Promise<{
  prunedScanJobs: number;
}> {
  try {
    const cutoff = new Date(Date.now() - daysToKeep * 24 * 60 * 60 * 1000);
    const deleteResult = await prisma.scanJob.deleteMany({
      where: {
        status: { in: ["COMPLETED", "FAILED"] },
        createdAt: { lt: cutoff },
      },
    });

    return { prunedScanJobs: deleteResult.count };
  } catch (error) {
    console.error("[SchedulerDaemon] Failed to prune historical logs:", error);
    return { prunedScanJobs: 0 };
  }
}


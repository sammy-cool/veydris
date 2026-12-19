import { prisma } from "@/lib/db/prisma";
export { triggerScheduledAuditsIfDue } from "./schedulePolicy";

const schedulerGlobal = globalThis as unknown as {
  __veydris_scheduler_timer?: NodeJS.Timeout | null;
  __veydris_webhook_dlq?: Map<string, unknown>;
};

/** No automated delivery timer is started while scans and webhook retries are paused. */
export function startSchedulerDaemon(intervalMs = 60000): { started: boolean; intervalMs: number } {
  stopSchedulerDaemon();
  schedulerGlobal.__veydris_webhook_dlq?.clear();
  return { started: false, intervalMs };
}

/** Clear a legacy timer if this module is loaded during development hot reload. */
export function stopSchedulerDaemon(): boolean {
  if (!schedulerGlobal.__veydris_scheduler_timer) return false;
  clearInterval(schedulerGlobal.__veydris_scheduler_timer);
  schedulerGlobal.__veydris_scheduler_timer = null;
  return true;
}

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


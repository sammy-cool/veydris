import { prisma } from "@/lib/db/prisma";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { persistScanCompletion } from "@/lib/repositories/scanRepository";

export interface ScheduleStatus {
  frequency: "manual" | "6h" | "daily" | "weekly";
  enabled: boolean;
  lastRunAt?: string | null;
  nextRunEstimated?: string;
  targetsDueCount: number;
}

/**
 * Checks targets and runs automated continuous scans if their audit window has elapsed.
 */
export async function triggerScheduledAuditsIfDue(
  options: { mockMode?: boolean; workspaceId?: string } = {}
): Promise<{
  scansTriggered: number;
  targetsScanned: string[];
}> {
  const { mockMode = false, workspaceId } = options;
  const schedules = await prisma.scanSchedule.findMany({
    where: {
      enabled: true,
      frequency: { not: "manual" },
      ...(workspaceId ? { workspaceId } : {}),
    },
  });
  if (schedules.length === 0) {
    return { scansTriggered: 0, targetsScanned: [] };
  }

  const windowHoursMap: Record<string, number> = {
    "6h": 6,
    daily: 24,
    weekly: 168,
  };

  const scannedTargets: string[] = [];

  for (const schedule of schedules) {
    const maxHours = windowHoursMap[schedule.frequency] || 24;
    const cutoffTime = new Date(Date.now() - maxHours * 3600 * 1000);

    // Scope scheduled targets strictly to the schedule's owning workspace
    const dueTargets = await prisma.target.findMany({
      where: {
        workspaceId: schedule.workspaceId,
        OR: [
          { lastScannedAt: null },
          { lastScannedAt: { lt: cutoffTime } },
        ],
      },
      take: 5, // Run up to 5 targets per workspace pass to maintain smooth background execution
    });

    let workspaceScannedCount = 0;

    for (const target of dueTargets) {
      let scanJobId: string | null = null;
      try {
        const scanJob = await prisma.scanJob.create({
          data: {
            targetId: target.id,
            profile: "OWASP_TOP_10",
            status: "RUNNING",
            startedAt: new Date(),
          },
        });
        scanJobId = scanJob.id;

        const result = await scanOrchestrator.runScan(
          target.url,
          "OWASP_TOP_10",
          mockMode,
          target.workspaceId
        );
        const durationSec = Math.max(1, Math.round(result.totalDurationMs / 1000));
        const sslProbe = mockMode
          ? { sslStatus: "Valid" as const }
          : await inspectTargetTlsAndHealth(target.url);

        const { newScore } = await persistScanCompletion({
          scanJobId: scanJob.id,
          targetId: target.id,
          findings: result.findings,
          durationSec,
          logs: result.logs,
          sslStatus: sslProbe.sslStatus,
        });

        // Dispatch webhook alert scoped to target's workspace
        dispatchScanWebhookAlert(
          target.name,
          target.url,
          result.findings,
          newScore,
          target.workspaceId
        ).catch(() => null);

        scannedTargets.push(target.name);
        workspaceScannedCount++;
      } catch (err: unknown) {
        if (scanJobId) {
          await prisma.scanJob
            .update({
              where: { id: scanJobId },
              data: {
                status: "FAILED",
                completedAt: new Date(),
                logs: JSON.stringify([`[CronEngine] Scheduled scan failed: ${err instanceof Error ? err.message : String(err)}`]),
              },
            })
            .catch(() => null);
        }
      }
    }

    if (workspaceScannedCount > 0) {
      await prisma.scanSchedule.update({
        where: { id: schedule.id },
        data: { lastRunAt: new Date() },
      });
    }
  }

  return {
    scansTriggered: scannedTargets.length,
    targetsScanned: scannedTargets,
  };
}

const schedulerGlobal = globalThis as unknown as {
  __veydris_scheduler_timer?: NodeJS.Timeout | null;
  __veydris_scheduler_busy?: boolean;
};

/**
 * Starts the persistent in-process scheduler daemon.
 * Periodically wakes up, checks audit windows, executes due scans, and logs execution.
 */
export function startSchedulerDaemon(intervalMs = 60000): { started: boolean; intervalMs: number } {
  if (schedulerGlobal.__veydris_scheduler_timer) {
    return { started: false, intervalMs };
  }

  schedulerGlobal.__veydris_scheduler_timer = setInterval(async () => {
    if (schedulerGlobal.__veydris_scheduler_busy) return;
    try {
      schedulerGlobal.__veydris_scheduler_busy = true;
      await triggerScheduledAuditsIfDue();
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
    schedulerGlobal.__veydris_scheduler_busy = false;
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


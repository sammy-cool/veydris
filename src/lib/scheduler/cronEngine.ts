import { prisma } from "@/lib/db/prisma";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { persistScanCompletion } from "@/lib/repositories/scanRepository";
import { logger } from "@/lib/logger";
import { acquireScanSlotWithWait, releaseScanSlot } from "@/lib/scanner/scanQueueManager";

export interface ScheduleStatus {
  frequency: "manual" | "6h" | "daily" | "weekly";
  enabled: boolean;
  lastRunAt?: string | null;
  nextRunEstimated?: string;
  targetsDueCount: number;
}

const WINDOW_HOURS_MAP: Record<string, number> = {
  "6h": 6,
  daily: 24,
  weekly: 168,
};

async function executeScheduledTargetScan(
  target: { id: string; name: string; url: string; workspaceId: string },
  mockMode: boolean
): Promise<boolean> {
  let scanJobId: string | null = null;
  let slotAcquired = false;
  try {
    const scanJob = await prisma.scanJob.create({
      data: {
        targetId: target.id,
        profile: "OWASP_TOP_10",
        status: "QUEUED",
      },
    });
    scanJobId = scanJob.id;
    slotAcquired = await acquireScanSlotWithWait(scanJob.id);
    if (!slotAcquired) throw new Error("Scheduled scan slot unavailable");
    await prisma.scanJob.update({
      where: { id: scanJob.id },
      data: { status: "RUNNING", startedAt: new Date() },
    });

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

    dispatchScanWebhookAlert(
      target.name,
      target.url,
      result.findings,
      newScore,
      target.workspaceId
    ).catch((err) => {
      logger.warn("[CronEngine] Webhook dispatch failed", {
        targetId: target.id,
        error: err instanceof Error ? err.message : String(err),
      });
    });

    return true;
  } catch (err: unknown) {
    logger.warn("[CronEngine] Scheduled target scan failed", {
      targetId: target.id,
      error: err instanceof Error ? err.message : String(err),
    });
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
    return false;
  } finally {
    if (slotAcquired && scanJobId) releaseScanSlot(scanJobId);
  }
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

  const workspaceIds = schedules.map((s) => s.workspaceId);
  const candidateTargets = await prisma.target.findMany({
    where: { workspaceId: { in: workspaceIds } },
    orderBy: [{ lastScannedAt: "asc" }, { createdAt: "asc" }],
  });

  const targetsByWorkspace = new Map<string, typeof candidateTargets>();
  for (const target of candidateTargets) {
    const bucket = targetsByWorkspace.get(target.workspaceId) ?? [];
    bucket.push(target);
    targetsByWorkspace.set(target.workspaceId, bucket);
  }

  const scannedTargets: string[] = [];

  for (const schedule of schedules) {
    const maxHours = WINDOW_HOURS_MAP[schedule.frequency] || 24;
    const cutoffMs = Date.now() - maxHours * 3600 * 1000;
    const dueTargets = (targetsByWorkspace.get(schedule.workspaceId) ?? [])
      .filter((t) => !t.lastScannedAt || t.lastScannedAt.getTime() < cutoffMs)
      .slice(0, 5);

    let workspaceScannedCount = 0;
    for (const target of dueTargets) {
      if (await executeScheduledTargetScan(target, mockMode)) {
        scannedTargets.push(target.name);
        workspaceScannedCount++;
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


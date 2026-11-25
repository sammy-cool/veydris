import { prisma } from "@/lib/db/prisma";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { Severity, VulnerabilityStatus } from "@/types";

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
  options: { mockMode?: boolean } = {}
): Promise<{
  scansTriggered: number;
  targetsScanned: string[];
}> {
  const { mockMode = false } = options;
  const schedule = await prisma.scanSchedule.findFirst();
  if (!schedule || !schedule.enabled || schedule.frequency === "manual") {
    return { scansTriggered: 0, targetsScanned: [] };
  }

  const windowHoursMap: Record<string, number> = {
    "6h": 6,
    daily: 24,
    weekly: 168,
  };

  const maxHours = windowHoursMap[schedule.frequency] || 24;
  const cutoffTime = new Date(Date.now() - maxHours * 3600 * 1000);

  // Find targets that have never been scanned or were scanned before the cutoff
  const dueTargets = await prisma.target.findMany({
    where: {
      OR: [
        { lastScannedAt: null },
        { lastScannedAt: { lt: cutoffTime } },
      ],
    },
    take: 5, // Run up to 5 targets per pass to maintain smooth background execution
  });

  const scannedTargets: string[] = [];

  for (const target of dueTargets) {
    try {
      const scanJob = await prisma.scanJob.create({
        data: {
          targetId: target.id,
          profile: "OWASP_TOP_10",
          status: "RUNNING",
          startedAt: new Date(),
        },
      });

      const result = await scanOrchestrator.runScan(target.url, "OWASP_TOP_10", mockMode);

      // Save findings with de-duplication
      for (const f of result.findings) {
        const existing = await prisma.vulnerability.findFirst({
          where: {
            targetId: target.id,
            title: f.title,
            affectedUrl: f.affectedUrl,
            status: { in: ["OPEN", "IN_REVIEW"] },
          },
        });

        if (existing) {
          await prisma.vulnerability.update({
            where: { id: existing.id },
            data: {
              scanJobId: scanJob.id,
              detectedAt: new Date(),
              proofOfConcept: f.proofOfConcept || existing.proofOfConcept,
              remediation: f.remediation || existing.remediation,
            },
          });
        } else {
          await prisma.vulnerability.create({
            data: {
              targetId: target.id,
              scanJobId: scanJob.id,
              title: f.title,
              severity: f.severity,
              cveId: f.cveId || null,
              cweId: f.cweId || null,
              cvssScore: f.cvssScore,
              status: "OPEN",
              affectedUrl: f.affectedUrl,
              httpMethod: f.httpMethod,
              parameter: f.parameter || null,
              description: f.description,
              proofOfConcept: f.proofOfConcept || null,
              remediation: f.remediation || null,
            },
          });
        }
      }

      const durationSec = Math.max(1, Math.round(result.totalDurationMs / 1000));
      await prisma.scanJob.update({
        where: { id: scanJob.id },
        data: {
          status: "COMPLETED",
          findingsCount: result.findings.length,
          durationSec,
          logs: JSON.stringify(result.logs),
          completedAt: new Date(),
        },
      });

      // Recalculate posture score
      const allVulns = await prisma.vulnerability.findMany({ where: { targetId: target.id } });
      const newScore = calculateSecurityScore(
        allVulns.map((v) => ({
          severity: v.severity as Severity,
          status: v.status as VulnerabilityStatus,
        }))
      );

      const sslProbe = mockMode
        ? { sslStatus: "Valid" as const }
        : await inspectTargetTlsAndHealth(target.url);

      await prisma.target.update({
        where: { id: target.id },
        data: {
          securityScore: newScore,
          sslStatus: sslProbe.sslStatus,
          lastScannedAt: new Date(),
        },
      });

      // Dispatch webhook alert if critical/high vulnerabilities discovered
      dispatchScanWebhookAlert(target.name, target.url, result.findings, newScore).catch(() => null);

      scannedTargets.push(target.name);
    } catch {
      // Continue to next target
    }
  }

  if (scannedTargets.length > 0) {
    await prisma.scanSchedule.update({
      where: { id: schedule.id },
      data: { lastRunAt: new Date() },
    });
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


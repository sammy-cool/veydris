import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { randomUUID } from "node:crypto";
import { recordAuditEvent, getRecentAuditLogs, pruneAuditLogs } from "@/lib/audit/auditLogger";
import {
  startSchedulerDaemon,
  stopSchedulerDaemon,
  isSchedulerDaemonRunning,
  pruneHistoricalLogs,
  triggerScheduledAuditsIfDue,
} from "@/lib/scheduler/cronEngine";
import { ensureSqlitePragmas, prisma } from "@/lib/db/prisma";

async function cleanupTestArtifacts() {
  const staleTargets = await prisma.target.findMany({
    where: { url: { contains: "audit-due-" } },
    select: { id: true },
  });
  const staleIds = staleTargets.map((t) => t.id);
  if (staleIds.length > 0) {
    await prisma.scanJob.deleteMany({ where: { targetId: { in: staleIds } } });
    await prisma.vulnerability.deleteMany({ where: { targetId: { in: staleIds } } });
    await prisma.target.deleteMany({ where: { id: { in: staleIds } } });
  }
  await prisma.auditLog.deleteMany({
    where: { action: { startsWith: "TEST_SECURITY_EVENT_" } },
  });
}

describe("Phase 3: Architecture, Persistence & Audit Governance", () => {
  beforeAll(async () => {
    await cleanupTestArtifacts();
  });

  afterEach(async () => {
    stopSchedulerDaemon();
    await cleanupTestArtifacts();
    await prisma.scanSchedule.deleteMany();
  });

  it("should ensure SQLite WAL PRAGMAs execute cleanly without errors", async () => {
    await expect(ensureSqlitePragmas()).resolves.not.toThrow();
  });

  it("should record immutable audit events and query them", async () => {
    const testAction = "TEST_SECURITY_EVENT_" + Date.now();
    const event = await recordAuditEvent({
      actor: "Auditor",
      action: testAction,
      targetId: "target-123",
      targetName: "Test Perimeter API",
      severity: "CRITICAL",
      details: { reason: "Manual vulnerability override", cve: "CVE-2026-1337" },
    });

    expect(event).toBeDefined();
    expect(event?.id).toBeDefined();
    expect(event?.action).toBe(testAction);
    expect(event?.severity).toBe("CRITICAL");

    const recent = await getRecentAuditLogs(10);
    expect(Array.isArray(recent)).toBe(true);
    const found = recent.find((r) => r.action === testAction);
    expect(found).toBeDefined();
    expect(found?.targetName).toBe("Test Perimeter API");
  });

  it("should manage scheduler daemon lifecycle with singleton semantics", () => {
    stopSchedulerDaemon();
    expect(isSchedulerDaemonRunning()).toBe(false);

    const firstStart = startSchedulerDaemon(10000);
    expect(firstStart.started).toBe(true);
    expect(isSchedulerDaemonRunning()).toBe(true);

    // Second start attempt should return started: false
    const secondStart = startSchedulerDaemon(10000);
    expect(secondStart.started).toBe(false);
    expect(isSchedulerDaemonRunning()).toBe(true);

    // Stop daemon
    const stopped = stopSchedulerDaemon();
    expect(stopped).toBe(true);
    expect(isSchedulerDaemonRunning()).toBe(false);
  });

  it("should safely prune historical scan logs and audit logs without regression", async () => {
    const pruneResult = await pruneHistoricalLogs(365);
    expect(typeof pruneResult.prunedScanJobs).toBe("number");

    const pruneAuditResult = await pruneAuditLogs(365);
    expect(typeof pruneAuditResult).toBe("number");
  });

  it("should evaluate scheduled audits and skip if schedule is disabled or manual", async () => {
    await prisma.scanSchedule.deleteMany();
    await prisma.scanSchedule.create({
      data: {
        frequency: "manual",
        enabled: false,
      },
    });

    const res = await triggerScheduledAuditsIfDue();
    expect(res.scansTriggered).toBe(0);
    expect(res.targetsScanned).toEqual([]);
  });

  it("should preserve enabled schedules without creating jobs or mutating target posture while paused", async () => {
    await prisma.scanSchedule.deleteMany();
    const schedule = await prisma.scanSchedule.create({
      data: {
        frequency: "daily",
        enabled: true,
      },
    });

    const uniqueUrl = `https://audit-due-${randomUUID()}.example.com`;
    const target = await prisma.target.create({
      data: {
        name: "Scheduled Audit Target " + Date.now(),
        url: uniqueUrl,
        environment: "production",
        securityScore: 100,
        lastScannedAt: null,
      },
    });

    try {
      const res = await triggerScheduledAuditsIfDue();
      expect(res.scansTriggered).toBe(0);
      expect(res.executionAvailable).toBe(false);
      expect(res.targetsScanned).toEqual([]);
      const updated = await prisma.target.findUnique({ where: { id: target.id } });
      expect(updated?.lastScannedAt).toBeNull();
      expect(updated?.securityScore).toBe(target.securityScore);
      expect(await prisma.scanJob.count({ where: { targetId: target.id } })).toBe(0);
      expect(await prisma.vulnerability.count({ where: { targetId: target.id } })).toBe(0);
      expect(await prisma.scanSchedule.findUnique({ where: { id: schedule.id } })).toEqual(schedule);
    } finally {
      await prisma.scanJob.deleteMany({ where: { targetId: target.id } });
      await prisma.vulnerability.deleteMany({ where: { targetId: target.id } });
      await prisma.target.delete({ where: { id: target.id } }).catch(() => {});
    }
  });
});

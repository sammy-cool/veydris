import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { recordAuditEvent, getRecentAuditLogs, pruneAuditLogs } from "@/lib/audit/auditLogger";
import {
  startSchedulerDaemon,
  stopSchedulerDaemon,
  isSchedulerDaemonRunning,
  pruneHistoricalLogs,
} from "@/lib/scheduler/cronEngine";
import { ensureSqlitePragmas, prisma } from "@/lib/db/prisma";

describe("Phase 3: Architecture, Persistence & Audit Governance", () => {
  afterEach(() => {
    stopSchedulerDaemon();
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
});

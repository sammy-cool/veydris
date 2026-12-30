import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { prisma } from "@/lib/db/prisma";
import { claimQueuedScan, failActiveScan, isRunningScanInScope, persistScanCompletion } from "@/lib/repositories/scanRepository";

async function withQueuedJob(run: (scope: {
  scanJobId: string; targetId: string; targetUrl: string; workspaceId: string; profile: string;
}) => Promise<void>) {
  const suffix = randomUUID();
  const target = await prisma.target.create({ data: {
    name: "Worker claim fixture", url: `https://${suffix}.example.test`, workspaceId: `workspace-${suffix}`,
  } });
  try {
    const job = await prisma.scanJob.create({ data: { targetId: target.id, profile: "FAST_RECON", status: "QUEUED" } });
    await run({ scanJobId: job.id, targetId: target.id, targetUrl: target.url, workspaceId: target.workspaceId, profile: job.profile });
  } finally {
    await prisma.target.deleteMany({ where: { id: target.id } });
  }
}

describe("Persisted scan-worker claim", () => {
  it("rejects changed scope and URL, then claims the matching job only once", async () => {
    await withQueuedJob(async (scope) => {
      expect(await claimQueuedScan({ ...scope, workspaceId: "another-workspace" })).toBe(false);
      expect(await claimQueuedScan({ ...scope, targetUrl: "https://other.example.test" })).toBe(false);
      expect(await claimQueuedScan({ ...scope, profile: "FULL_DAST" })).toBe(false);
      expect(await claimQueuedScan(scope)).toBe(true);
      expect(await claimQueuedScan(scope)).toBe(false);
      expect(await failActiveScan(scope, false, ["Rejected claim"])).toBe(false);
      const running = await prisma.scanJob.findUniqueOrThrow({ where: { id: scope.scanJobId } });
      expect(running.status).toBe("RUNNING");
      expect(running.startedAt).toBeInstanceOf(Date);
      expect(await failActiveScan(scope, true, ["Fixture failure"])).toBe(true);
      expect(await claimQueuedScan(scope)).toBe(false);
    });
  });

  it("rejects completion after a target changes without modifying stored findings", async () => {
    await withQueuedJob(async (scope) => {
      expect(await claimQueuedScan(scope)).toBe(true);
      expect(await isRunningScanInScope(scope)).toBe(true);
      await prisma.target.update({ where: { id: scope.targetId }, data: { url: `${scope.targetUrl}/changed` } });
      expect(await isRunningScanInScope(scope)).toBe(false);
      await expect(persistScanCompletion({ scanJobId: scope.scanJobId, targetId: scope.targetId,
        findings: [], durationSec: 1, logs: [], sslStatus: "Valid", mockMode: false, completionScope: scope })).rejects.toThrow("active job scope changed");
      expect((await prisma.scanJob.findUniqueOrThrow({ where: { id: scope.scanJobId } })).status).toBe("RUNNING");
    });
  });

  it("records a simulation without creating or modifying findings, posture or TLS state", async () => {
    await withQueuedJob(async (scope) => {
      const before = await prisma.target.findUniqueOrThrow({ where: { id: scope.targetId } });
      const fixture = await prisma.vulnerability.create({ data: {
        targetId: scope.targetId, title: "Existing fixture", severity: "HIGH", cvssScore: 7,
        affectedUrl: scope.targetUrl, httpMethod: "GET", description: "Existing test evidence",
      } });
      expect(await claimQueuedScan(scope)).toBe(true);
      const result = await persistScanCompletion({
        scanJobId: scope.scanJobId, targetId: scope.targetId, mockMode: true,
        completionScope: scope, durationSec: 1, sslStatus: "Valid", logs: ["Sample observation"],
        findings: [{ title: fixture.title, severity: "CRITICAL", cvssScore: 10,
          affectedUrl: scope.targetUrl, httpMethod: "GET", description: "Synthetic replacement" },
          { title: "New sample", severity: "HIGH", cvssScore: 8,
            affectedUrl: scope.targetUrl, httpMethod: "GET", description: "Synthetic new finding" }],
      });
      expect(result.updatedScan.status).toBe("SIMULATED");
      expect(result.updatedScan.findingsCount).toBe(0);
      expect(result.newScore).toBeNull();
      expect(result.updatedScan.logs).toContain("Sample results only");
      expect(await prisma.target.findUniqueOrThrow({ where: { id: scope.targetId } })).toEqual(before);
      expect(await prisma.vulnerability.findMany({ where: { targetId: scope.targetId } })).toEqual([fixture]);
      expect(await failActiveScan(scope, true, ["Late failure"])).toBe(false);
    });
  });

  it("rejects a changed target and preserves a terminal job", async () => {
    await withQueuedJob(async (scope) => {
      await prisma.target.update({ where: { id: scope.targetId }, data: { url: `${scope.targetUrl}/changed` } });
      expect(await claimQueuedScan(scope)).toBe(false);
      expect(await failActiveScan(scope, false, ["Target changed"])).toBe(true);
      await prisma.scanJob.update({ where: { id: scope.scanJobId }, data: { status: "COMPLETED", logs: '["Completed fixture"]' } });
      expect(await failActiveScan(scope, false, ["Rejected claim"])).toBe(false);
      expect(await failActiveScan(scope, true, ["Late failure"])).toBe(false);
      const completed = await prisma.scanJob.findUniqueOrThrow({ where: { id: scope.scanJobId } });
      expect(completed.status).toBe("COMPLETED");
      expect(completed.logs).toBe('["Completed fixture"]');
    });
  });
});

describe("completed scan records", () => {
  it("counts each deduplicated finding once and preserves an existing review", async () => {
    await withQueuedJob(async (scope) => {
      const prior = await prisma.vulnerability.create({ data: {
        targetId: scope.targetId, title: "Recorded transport review", severity: "HIGH", cvssScore: 7,
        affectedUrl: scope.targetUrl, httpMethod: "GET", description: "Manual evidence", status: "IN_REVIEW",
        remediation: "Keep the operator's review notes.",
      } });
      expect(await claimQueuedScan(scope)).toBe(true);
      const record = { title: prior.title, severity: "HIGH", cvssScore: 7,
        affectedUrl: scope.targetUrl, httpMethod: "GET", description: "Fixture observation" };
      const additional = { ...record, title: "Configuration review", severity: "MEDIUM", cvssScore: 5 };
      const result = await persistScanCompletion({
        scanJobId: scope.scanJobId, targetId: scope.targetId, mockMode: false, completionScope: scope,
        durationSec: 2, sslStatus: "Valid", logs: ["Stored observations"], findings: [record, additional, additional, record],
      });
      expect(result.updatedScan).toMatchObject({ status: "COMPLETED", findingsCount: 2, durationSec: 2 });
      expect(result.newScore).toBe(80);
      const records = await prisma.vulnerability.findMany({ where: { targetId: scope.targetId }, orderBy: { title: "asc" } });
      expect(records).toEqual([
        expect.objectContaining({ title: additional.title, status: "OPEN", scanJobId: scope.scanJobId }),
        expect.objectContaining({ id: prior.id, status: "IN_REVIEW", scanJobId: scope.scanJobId, remediation: prior.remediation }),
      ]);
      expect(await prisma.target.findUniqueOrThrow({ where: { id: scope.targetId } }))
        .toMatchObject({ securityScore: 80, sslStatus: "Valid", lastScannedAt: expect.any(Date) });
    });
  });

  it("leaves the scan and target unchanged when completion has been canceled", async () => {
    await withQueuedJob(async (scope) => {
      expect(await claimQueuedScan(scope)).toBe(true);
      const before = await prisma.target.findUniqueOrThrow({ where: { id: scope.targetId } });
      const stopped = new AbortController();
      stopped.abort();
      await expect(persistScanCompletion({
        scanJobId: scope.scanJobId, targetId: scope.targetId, mockMode: false, completionScope: scope,
        durationSec: 2, sslStatus: "Valid", logs: [], findings: [], completionSignal: stopped.signal,
      })).rejects.toMatchObject({ name: "AbortError" });
      expect(await prisma.target.findUniqueOrThrow({ where: { id: scope.targetId } })).toEqual(before);
      expect(await prisma.scanJob.findUniqueOrThrow({ where: { id: scope.scanJobId } }))
        .toMatchObject({ status: "RUNNING", completedAt: null, findingsCount: 0 });
    });
  });
});

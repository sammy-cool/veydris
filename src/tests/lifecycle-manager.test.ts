import { describe, it, expect, vi, beforeEach } from "vitest";
import { prisma } from "@/lib/db/prisma";
import { reconcileOrphanedScanJobs, registerGracefulShutdown } from "@/lib/services/lifecycleManager";

describe("Lifecycle & Infrastructure Resilience Manager", () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
  });

  it("reconciles orphaned RUNNING scan jobs to FAILED on startup", async () => {
    // 1. Setup a test target
    const target = await prisma.target.upsert({
      where: {
        workspaceId_url: {
          workspaceId: "ws_default",
          url: "https://lifecycle-test.veydris.io",
        },
      },
      update: {},
      create: {
        workspaceId: "ws_default",
        name: "Lifecycle Test Target",
        url: "https://lifecycle-test.veydris.io",
      },
    });

    // 2. Create an orphaned scan job stuck in RUNNING state
    const orphan = await prisma.scanJob.create({
      data: {
        targetId: target.id,
        profile: "QUICK",
        status: "RUNNING",
        startedAt: new Date(Date.now() - 3600000), // started 1h ago
        logs: JSON.stringify(["[Orchestrator] Starting quick scan..."]),
      },
    });

    // 3. Run reconciliation
    const result = await reconcileOrphanedScanJobs();
    expect(result.reconciledCount).toBeGreaterThanOrEqual(1);

    // 4. Verify the orphan was updated to FAILED with recovery log
    const updated = await prisma.scanJob.findUnique({
      where: { id: orphan.id },
    });

    expect(updated?.status).toBe("FAILED");
    expect(updated?.completedAt).not.toBeNull();
    const logs = JSON.parse(updated?.logs || "[]");
    expect(logs.some((l: string) => l.includes("[System Recovery"))).toBe(true);

    // Cleanup
    await prisma.scanJob.delete({ where: { id: orphan.id } });
    await prisma.target.delete({ where: { id: target.id } });
  });

  it("returns 0 reconciled jobs when no orphaned jobs exist", async () => {
    // Clean up any running jobs first
    await prisma.scanJob.updateMany({
      where: { status: "RUNNING" },
      data: { status: "COMPLETED" },
    });

    const result = await reconcileOrphanedScanJobs();
    expect(result.reconciledCount).toBe(0);
  });

  it("registers graceful shutdown handlers idempotently", () => {
    const firstRegistration = registerGracefulShutdown();
    expect(typeof firstRegistration).toBe("boolean");

    // Second call should return false (already registered)
    const secondRegistration = registerGracefulShutdown();
    expect(secondRegistration).toBe(false);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findMany: vi.fn(), update: vi.fn(), updateMany: vi.fn(), transaction: vi.fn(),
  ensureTursoSchema: vi.fn(), startScheduler: vi.fn(), startHeartbeat: vi.fn(),
}));

vi.mock("@/lib/db/prisma", () => ({
  prisma: { scanJob: { findMany: mocks.findMany, update: mocks.update, updateMany: mocks.updateMany }, $transaction: mocks.transaction },
  ensureTursoSchema: mocks.ensureTursoSchema,
}));
vi.mock("@/lib/scheduler/cronEngine", () => ({ startSchedulerDaemon: mocks.startScheduler, stopSchedulerDaemon: vi.fn() }));
vi.mock("@/lib/services/autonomousHeartbeat", () => ({ startAutonomousHeartbeat: mocks.startHeartbeat, stopAutonomousHeartbeat: vi.fn() }));
vi.mock("@/config/env", () => ({ getEnvAudit: () => ({ missingCritical: [], missingOptional: [], strictModeEnabled: false }) }));
vi.mock("@/lib/logger", () => ({ logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

import { reconcileOrphanedScanJobs } from "@/lib/services/lifecycleManager";
import { bootstrapNodeRuntime } from "@/lib/services/runtimeBootstrap";

type Job = { id: string; status: string; logs: string; createdAt: Date; completedAt?: Date };
type Where = { id?: string; status: string | { in: string[] }; createdAt?: { lt: Date } };
const jobs = new Map<string, Job>();
const cutoff = new Date("2026-01-02T00:00:00Z");
function matches(job: Job, where: Where) {
  const statuses = typeof where.status === "string" ? [where.status] : where.status.in;
  return (!where.id || where.id === job.id)
    && statuses.includes(job.status)
    && (!where.createdAt || job.createdAt < where.createdAt.lt);
}

describe("Scan startup recovery", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(process, "once").mockReturnValue(process);
    jobs.clear();
    mocks.ensureTursoSchema.mockResolvedValue(undefined);
    mocks.startScheduler.mockReturnValue({ started: true });
    mocks.startHeartbeat.mockReturnValue({ started: true });
    mocks.findMany.mockImplementation(async ({ where }: { where: Where }) => Array.from(jobs.values()).filter((job) => matches(job, where)).map((job) => ({ ...job })));
    mocks.update.mockImplementation(async ({ where, data }: { where: { id: string }; data: Partial<Job> }) => Object.assign(jobs.get(where.id)!, data));
    mocks.updateMany.mockImplementation(async ({ where, data }: { where: Where; data: Partial<Job> }) => {
      const matching = Array.from(jobs.values()).filter((job) => matches(job, where));
      matching.forEach((job) => Object.assign(job, data));
      return { count: matching.length };
    });
    mocks.transaction.mockImplementation((updates: Promise<unknown>[]) => Promise.all(updates));
  });

  afterEach(() => vi.restoreAllMocks());

  it("recovers both queued and running orphan jobs without changing completed or new jobs", async () => {
    for (const [id, status, createdAt] of [
      ["old-queued", "QUEUED", new Date("2026-01-01T00:00:00Z")],
      ["old-running", "RUNNING", new Date("2026-01-01T00:00:00Z")],
      ["old-completed", "COMPLETED", new Date("2026-01-01T00:00:00Z")],
      ["new-running", "RUNNING", new Date("2026-01-03T00:00:00Z")],
    ] as const) jobs.set(id, { id, status, createdAt, logs: '["Original scan log"]' });

    expect(await reconcileOrphanedScanJobs(cutoff)).toEqual({ reconciledCount: 2 });
    expect(jobs.get("old-queued")?.status).toBe("FAILED");
    expect(jobs.get("old-running")?.status).toBe("FAILED");
    expect(jobs.get("old-completed")?.status).toBe("COMPLETED");
    expect(jobs.get("new-running")?.status).toBe("RUNNING");
    expect(JSON.parse(jobs.get("old-queued")!.logs)[0]).toBe("Original scan log");
    expect(jobs.get("old-queued")?.completedAt).toBeInstanceOf(Date);
  });

  it("does not overwrite a completion committed after the recovery query", async () => {
    jobs.set("finishing", { id: "finishing", status: "RUNNING", createdAt: new Date("2026-01-01T00:00:00Z"), logs: "[]" });
    mocks.findMany.mockImplementationOnce(async () => {
      const snapshot = { ...jobs.get("finishing")! };
      jobs.get("finishing")!.status = "COMPLETED";
      return [snapshot];
    });
    expect(await reconcileOrphanedScanJobs(cutoff)).toEqual({ reconciledCount: 0 });
    expect(jobs.get("finishing")?.status).toBe("COMPLETED");
  });

  it("rejects invalid database configuration before starting daemons", async () => {
    vi.stubEnv("TURSO_DATABASE_URL", "invalid-remote-url");
    try {
      await expect(bootstrapNodeRuntime()).rejects.toThrow(/Invalid remote database URL/);
      expect(mocks.ensureTursoSchema).not.toHaveBeenCalled();
      expect(mocks.startScheduler).not.toHaveBeenCalled();
      expect(mocks.startHeartbeat).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("finishes startup reconciliation before starting scan-producing daemons", async () => {
    let finishRecovery!: (jobs: Job[]) => void;
    mocks.findMany.mockReturnValueOnce(new Promise<Job[]>((resolve) => { finishRecovery = resolve; }));
    let startupFinished = false;
    const startup = bootstrapNodeRuntime().then(() => { startupFinished = true; });
    try {
      await vi.waitFor(() => expect(mocks.findMany).toHaveBeenCalled());
      expect(startupFinished).toBe(false);
      expect(mocks.startScheduler).not.toHaveBeenCalled();
      expect(mocks.startHeartbeat).not.toHaveBeenCalled();
    } finally {
      finishRecovery([]);
      await startup;
    }
    expect(mocks.startScheduler).toHaveBeenCalledWith(60000);
    expect(mocks.startHeartbeat).toHaveBeenCalledOnce();
  });
});

import { afterEach, expect, it, vi } from "vitest";
import { prisma } from "@/lib/db/prisma";
import { reconcileOrphanedScanJobs, registerGracefulShutdown } from "@/lib/services/lifecycleManager";

const stops = vi.hoisted(() => ({ heartbeat: vi.fn(), scheduler: vi.fn() }));
vi.mock("@/lib/services/autonomousHeartbeat", () => ({ stopAutonomousHeartbeat: stops.heartbeat }));
vi.mock("@/lib/scheduler/cronEngine", () => ({ stopSchedulerDaemon: stops.scheduler }));
afterEach(() => {
  vi.restoreAllMocks();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

it("does not report successful recovery after a failed database read", async () => {
  const error = new Error("Database offline");
  vi.spyOn(prisma.scanJob, "findMany").mockRejectedValueOnce(error);
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  expect(await reconcileOrphanedScanJobs()).toEqual({ reconciledCount: 0 });
  expect(log).toHaveBeenCalledWith(expect.stringContaining("reconcile"), error);
});

it.each(["SIGTERM", "SIGINT"] as const)("stops both schedulers before disconnect on %s", async signal => {
  vi.stubGlobal("__veydris_shutdown_registered", false);
  const signals = ["SIGTERM", "SIGINT"] as const;
  const before = new Set(signals.flatMap(key => process.listeners(key)));
  const disconnect = vi.spyOn(prisma, "$disconnect").mockResolvedValue(undefined);
  if (signal === "SIGINT") disconnect.mockRejectedValueOnce(new Error("Close failed"));
  const exit = vi.spyOn(process, "exit").mockImplementation(() => undefined as never);
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    expect(registerGracefulShutdown()).toBe(true);
    expect(registerGracefulShutdown()).toBe(false);
    const own = process.listeners(signal).filter(fn => !before.has(fn));
    expect(own).toHaveLength(1);
    own[0](signal);
    await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(signal === "SIGTERM" ? 0 : 1));
    expect(stops.heartbeat).toHaveBeenCalledBefore(disconnect);
    expect(stops.scheduler).toHaveBeenCalledBefore(disconnect);
    expect(disconnect).toHaveBeenCalledTimes(1);
  } finally {
    for (const key of signals) {
      for (const fn of process.listeners(key)) if (!before.has(fn)) process.removeListener(key, fn);
    }
  }
});

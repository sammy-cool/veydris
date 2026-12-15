import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  acquireScanSlotWithWait,
  submitScanToQueue,
  releaseScanSlot,
  getScanQueueState,
  resetScanQueueStateForTests,
} from "@/lib/scanner/scanQueueManager";

describe("Scan Concurrency & Memory Protection Queue Manager", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetScanQueueStateForTests();
  });

  it("does not acquire a slot for an already aborted request", async () => {
    const controller = new AbortController();
    controller.abort();
    expect(await acquireScanSlotWithWait("aborted", controller.signal)).toBe(false);
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("shares capacity with waiting callers and tolerates duplicate releases", async () => {
    expect(await acquireScanSlotWithWait("waiting-1")).toBe(true);
    expect(await acquireScanSlotWithWait("waiting-2")).toBe(true);
    const controller = new AbortController();
    const pending = acquireScanSlotWithWait("waiting-3", controller.signal);
    controller.abort();
    expect(await pending).toBe(false);
    releaseScanSlot("waiting-1");
    releaseScanSlot("waiting-1");
    expect(getScanQueueState().activeScanIds).toEqual(["waiting-2"]);
    releaseScanSlot("waiting-2");
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("executes first 2 scans immediately when under concurrency limit", () => {
    const mockExecute = vi.fn().mockImplementation(() => new Promise(() => {}));

    const scan1 = submitScanToQueue({
      scanJobId: "job-1",
      targetId: "target-1",
      targetUrl: "https://test1.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute,
    });

    const scan2 = submitScanToQueue({
      scanJobId: "job-2",
      targetId: "target-2",
      targetUrl: "https://test2.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute,
    });

    expect(scan1.executedImmediately).toBe(true);
    expect(scan1.status).toBe("RUNNING");
    expect(scan2.executedImmediately).toBe(true);
    expect(scan2.status).toBe("RUNNING");

    const state = getScanQueueState();
    expect(state.activeCount).toBe(2);
    expect(state.queuedCount).toBe(0);
  });

  it("queues the 3rd scan when active concurrency limit is reached", () => {
    const mockExecute = vi.fn().mockImplementation(() => new Promise(() => {}));

    submitScanToQueue({
      scanJobId: "job-1",
      targetId: "target-1",
      targetUrl: "https://test1.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute,
    });

    submitScanToQueue({
      scanJobId: "job-2",
      targetId: "target-2",
      targetUrl: "https://test2.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute,
    });

    // 3rd scan should be queued to protect 512MB RAM cap
    const scan3 = submitScanToQueue({
      scanJobId: "job-3",
      targetId: "target-3",
      targetUrl: "https://test3.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute,
    });

    expect(scan3.executedImmediately).toBe(false);
    expect(scan3.status).toBe("QUEUED");
    expect(scan3.queuePosition).toBe(1);

    const state = getScanQueueState();
    expect(state.activeCount).toBe(2);
    expect(state.queuedCount).toBe(1);
    expect(state.queuedScanIds).toContain("job-3");
  });

  it("automatically starts queued scan when an active scan finishes and releases slot", async () => {
    let resolveScan1: (val?: unknown) => void = () => {};
    const mockExecute1 = vi.fn().mockImplementation(
      () => new Promise((resolve) => { resolveScan1 = resolve; })
    );
    const mockExecute3 = vi.fn().mockResolvedValue({ success: true });

    submitScanToQueue({
      scanJobId: "job-1",
      targetId: "target-1",
      targetUrl: "https://test1.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute1,
    });

    submitScanToQueue({
      scanJobId: "job-2",
      targetId: "target-2",
      targetUrl: "https://test2.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: () => new Promise(() => {}),
    });

    submitScanToQueue({
      scanJobId: "job-3",
      targetId: "target-3",
      targetUrl: "https://test3.veydris.io",
      profile: "FAST_RECON",
      mockMode: true,
      executeFn: mockExecute3,
    });

    expect(getScanQueueState().queuedCount).toBe(1);

    // Release job-1 slot
    releaseScanSlot("job-1");

    // job-3 should now have started
    expect(mockExecute3).toHaveBeenCalled();
    const stateAfterRelease = getScanQueueState();
    expect(stateAfterRelease.queuedCount).toBe(0);
    expect(stateAfterRelease.activeScanIds).toContain("job-3");
  });
});

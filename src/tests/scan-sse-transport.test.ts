import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { POST } from "@/app/api/scans/stream/route";

const mocks = vi.hoisted(() => ({
  findTarget: vi.fn(),
  createJob: vi.fn(),
  acquireSlot: vi.fn(),
  releaseSlot: vi.fn(),
  start: vi.fn(),
  check: vi.fn<() => Promise<void>>(),
  stop: vi.fn(),
  fail: vi.fn(),
  crawl: vi.fn(() => { throw new Error("Crawler reached in an SSE transport test"); }),
}));

vi.mock("@/lib/auth/rbac", () => ({
  enforceRbac: async () => ({ allowed: true, auth: { workspaceId: "sse-workspace" } }),
}));
vi.mock("@/lib/security/rateLimiter", () => ({
  checkRateLimit: () => ({ allowed: true }),
  getClientIp: () => "127.0.0.1",
}));
vi.mock("@/lib/security/ssrfValidator", () => ({}));
vi.mock("@/lib/repositories/targetRepository", () => ({ findTargetById: mocks.findTarget }));
vi.mock("@/lib/repositories/scanRepository", () => ({ createScanJobRecord: mocks.createJob }));
vi.mock("@/lib/scanner/scanQueueManager", () => ({
  acquireScanSlotWithWait: mocks.acquireSlot,
  releaseScanSlot: mocks.releaseSlot,
}));
vi.mock("@/lib/scanner/scanExecutionBoundary", () => ({
  captureScanCredentials: vi.fn(),
  createScanExecutionBoundary: () => ({
    start: mocks.start,
    active: (signal: AbortSignal) => ({ signal, check: mocks.check, stop: mocks.stop }),
    fail: mocks.fail,
  }),
}));
// Keep scanner implementations and external effects out of the import graph.
vi.mock("@/lib/scanner/spider", () => ({ WebCrawlerSpider: { crawl: mocks.crawl } }));
vi.mock("@/lib/scanner/tlsInspector", () => ({}));
vi.mock("@/lib/scanner/plugins/headers", () => ({}));
vi.mock("@/lib/scanner/plugins/dns", () => ({}));
vi.mock("@/lib/scanner/plugins/exposure", () => ({}));
vi.mock("@/lib/scanner/plugins/owasp", () => ({}));
vi.mock("@/lib/scanner/customRulesEngine", () => ({}));
vi.mock("@/lib/scanner/plugins/websocket", () => ({}));
vi.mock("@/lib/scanner/plugins/ssrfOast", () => ({}));
vi.mock("@/lib/scanner/plugins/corsPoc", () => ({}));
vi.mock("@/lib/notifications/webhookDispatcher", () => ({}));

const target = {
  id: "sse-target",
  name: "SSE fixture",
  url: "https://fixture.example.test",
  workspaceId: "sse-workspace",
};

function openStream(signal?: AbortSignal) {
  return POST(new Request("http://localhost/api/scans/stream", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targetId: target.id, mockMode: true }),
    signal,
  }));
}

function errorFrame(message: string) {
  return `data: ${JSON.stringify({
    type: "ERROR",
    message: `[Simulation] [Orchestrator] Failure: ${message}`,
    evidenceMode: "SIMULATED",
  })}\n\n`;
}

describe("scan progress SSE transport", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mocks.findTarget.mockResolvedValue(target);
    mocks.createJob.mockResolvedValueOnce({ id: "stream-1" }).mockResolvedValueOnce({ id: "stream-2" });
    mocks.acquireSlot.mockResolvedValue(true);
    mocks.check.mockResolvedValue(undefined);
    mocks.fail.mockResolvedValue(true);
  });

  afterEach(() => {
    expect(mocks.crawl).not.toHaveBeenCalled();
  });

  it("delivers a terminal error and closes even when recording the failure rejects", async () => {
    mocks.check.mockRejectedValueOnce(new Error("Fixture interrupted\non a second line"));
    mocks.fail.mockRejectedValueOnce(new Error("Failure store unavailable"));

    const response = await openStream();
    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Type")).toBe("text/event-stream; charset=utf-8");
    expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
    expect(await response.text()).toBe(errorFrame("Fixture interrupted\non a second line"));
    expect(mocks.fail).toHaveBeenCalledOnce();
    expect(mocks.stop).toHaveBeenCalledOnce();
    expect(mocks.releaseSlot.mock.calls).toEqual([["stream-1"]]);

    mocks.check.mockRejectedValueOnce(new Error("Second fixture ended"));
    const retry = await openStream();
    expect(await retry.text()).toBe(errorFrame("Second fixture ended"));
    expect(mocks.stop).toHaveBeenCalledTimes(2);
    expect(mocks.releaseSlot.mock.calls).toEqual([["stream-1"], ["stream-2"]]);
  });

  it.each(["reader cancellation", "request abort"])("tears down an in-flight stream on %s", async (disconnect) => {
    const request = new AbortController();
    const resumeCheck = Promise.withResolvers<void>();
    mocks.check.mockReturnValueOnce(resumeCheck.promise);
    const response = await openStream(request.signal);
    const reader = response.body!.getReader();
    await vi.waitFor(() => expect(mocks.check).toHaveBeenCalledOnce());

    const read = reader.read();
    if (disconnect === "reader cancellation") {
      await reader.cancel();
      await expect(read).resolves.toEqual({ done: true, value: undefined });
    } else {
      request.abort();
      await expect(read).rejects.toThrow("Scan progress stream closed");
    }
    const signal = mocks.acquireSlot.mock.calls[0][1] as AbortSignal;
    expect(signal.aborted).toBe(true);

    // Settle the in-flight check after disconnect; teardown must still run.
    resumeCheck.reject(signal.reason);
    await vi.waitFor(() => expect(mocks.releaseSlot.mock.calls).toEqual([["stream-1"]]));
    expect(mocks.stop).toHaveBeenCalledOnce();
    expect(mocks.fail).toHaveBeenCalledExactlyOnceWith(expect.arrayContaining([
      expect.stringContaining("Client aborted scan stream before completion."),
    ]));
  });

  it("discards an oversized UTF-8 frame and tears down the stream", async () => {
    // The name fits in the buffer as a character count and exceeds it as UTF-8 bytes.
    mocks.findTarget.mockResolvedValueOnce({ ...target, name: "é".repeat(600_000) });

    const response = await openStream();
    const reader = response.body!.getReader();
    await expect(reader.read()).rejects.toThrow("Scan progress stream closed");
    const signal = mocks.acquireSlot.mock.calls[0][1] as AbortSignal;
    expect(signal.aborted).toBe(true);
    await vi.waitFor(() => expect(mocks.releaseSlot.mock.calls).toEqual([["stream-1"]]));
    expect(mocks.stop).toHaveBeenCalledOnce();
    expect(mocks.fail).toHaveBeenCalledOnce();
  });
});

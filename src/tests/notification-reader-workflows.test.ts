import { afterEach, expect, it, vi } from "vitest";
import { createNotificationRefresh, loadNotificationSnapshot, type NotificationState } from "@/lib/dashboard/notifications";

const empty = { findings: [], scans: [] };
const finding = { id: "fixture-finding", title: "Review notes", severity: "LOW", status: "OPEN", targetName: null };
const scan = { id: "fixture-scan", status: "SIMULATED", findingsCount: 0, targetUrl: "https://catalog.example.test" };
const scanPath = "/api/scans?limit=3";

afterEach(() => vi.useRealTimers());

it("normalizes optional display fields and retains scan provenance from the bounded endpoints", async () => {
  const controller = new AbortController();
  const fetch = vi.fn(async (path: RequestInfo | URL, _options?: RequestInit) => Response.json(path === scanPath ? [scan] : [finding]));
  expect(await loadNotificationSnapshot(controller.signal, fetch)).toEqual({
    findings: [{ id: finding.id, title: finding.title, severity: finding.severity, targetName: undefined, affectedUrl: undefined }],
    scans: [{ ...scan, targetName: undefined }],
  });
  expect(fetch.mock.calls.map(([path, options]) => [path, options?.signal, options?.cache])).toEqual([
    ["/api/vulnerabilities?status=OPEN&limit=4", controller.signal, "no-store"],
    [scanPath, controller.signal, "no-store"],
  ]);
});

it.each([
  ["non-open findings", [{ ...finding, status: "RESOLVED" }], [scan], "Invalid finding record"],
  ["invalid counts", [finding], [{ ...scan, findingsCount: 1.5 }], "Invalid scan record"],
  ["too many scans", [finding], Array(4).fill(scan), "Invalid workspace record response"],
  ["a non-list response", { items: [] }, [scan], "Invalid workspace record response"],
])("rejects %s rather than returning a partial snapshot", async (_case, findings, scans, message) => {
  const fetch = vi.fn(async (path: RequestInfo | URL) => Response.json(path === scanPath ? scans : findings));
  await expect(loadNotificationSnapshot(new AbortController().signal, fetch)).rejects.toThrow(message);
});

it("discards a snapshot when cancellation happens while JSON is being decoded", async () => {
  const pending = Promise.withResolvers<unknown>();
  const response = new Response();
  const decoding = Promise.withResolvers<void>();
  vi.spyOn(response, "json").mockImplementation(() => {
    decoding.resolve();
    return pending.promise;
  });
  const controller = new AbortController();
  const result = loadNotificationSnapshot(controller.signal, async () => response);
  await decoding.promise;
  controller.abort();
  pending.resolve([]);
  await expect(result).rejects.toMatchObject({ name: "AbortError" });
});

it("does not publish a successful snapshot after the deadline and can service the queued refresh", async () => {
  vi.useFakeTimers();
  const late = Promise.withResolvers<typeof empty>();
  const states: NotificationState[] = [];
  const load = vi.fn<(signal: AbortSignal) => Promise<typeof empty>>().mockReturnValueOnce(late.promise).mockResolvedValueOnce(empty);
  const refresh = createNotificationRefresh(state => states.push(state), load, 50, 100);
  try {
    refresh.refresh();
    await vi.advanceTimersByTimeAsync(100);
    expect(load.mock.calls[0][0].aborted).toBe(true);
    expect(load).toHaveBeenCalledTimes(1);
    late.resolve(empty);
    await vi.advanceTimersByTimeAsync(0);
    expect(states).toEqual([{ status: "loading" }, { status: "unavailable" }]);
    await vi.advanceTimersByTimeAsync(50);
    expect(load).toHaveBeenCalledTimes(2);
    expect(states.at(-1)).toEqual({ status: "ready", snapshot: empty });
  } finally {
    refresh.stop();
  }
});

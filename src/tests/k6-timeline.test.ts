import { describe, expect, it } from "vitest";
import { parseK6Timeline, readLiveK6Snapshot, watchK6Recording } from "@/lib/stress/k6Timeline";

function point(metric: string, time: string, value: number) {
  return JSON.stringify({ type: "Point", metric, data: { time, value } });
}
const first = "2026-12-18T10:00:01Z";
const last = "2026-12-18T10:00:21Z";

describe("Recorded k6 performance timeline", () => {
  it("preserves independent sample populations, empty windows and explicit zero", () => {
    const report = parseK6Timeline([
      point("http_reqs", first, 2), point("http_req_duration", first, 100), point("http_req_duration", first, 400),
      point("http_req_failed", first, 1), point("http_req_failed", first, 0), point("dropped_iterations", last, 0),
    ].join("\n"), 10);
    expect(report.windows[0]).toMatchObject({ requests: 2, p95Ms: 400, latencySamples: 2, failed: 1, failureSamples: 2, failurePct: 50, droppedIterations: null });
    expect(report.windows[1]).toMatchObject({ requests: null, p95Ms: null, failurePct: null });
    expect(report.windows[2].droppedIterations).toBe(0);
  });
  it("rejects invalid and unsupported evidence", () => {
    expect(() => parseK6Timeline("{}", 10)).toThrow();
    expect(() => parseK6Timeline(point("http_req_failed", first, 0.1), 10)).toThrow();
    expect(() => parseK6Timeline(point("vus", first, 10), 10)).toThrow();
  });
});

describe("Local recording refresh", () => {
  it("only consumes complete lines and waits for supported samples", async () => {
    const line = point("http_reqs", first, 1);
    const snapshot = await readLiveK6Snapshot(new Blob([line, "\n", line]), 10);
    expect(snapshot.timeline?.windows[0].requests).toBe(1);
    expect(snapshot.pendingBytes).toBe(line.length);
    expect((await readLiveK6Snapshot(new Blob([line]), 10)).timeline).toBeNull();
    await expect(readLiveK6Snapshot(new Blob(["{\n"]), 10)).rejects.toThrow("Invalid JSON");
  });

  it("stops rather than retrying a permission failure", async () => {
    const update = await new Promise<string>((resolve) => {
      watchK6Recording({ async getFile() { throw new DOMException("denied", "NotAllowedError"); } }, 10, (event) => resolve(event.kind));
    });
    expect(update).toBe("stopped");
  });
});

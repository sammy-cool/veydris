import { describe, expect, it } from "vitest";
import { parseK6Timeline } from "@/lib/stress/k6Timeline";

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

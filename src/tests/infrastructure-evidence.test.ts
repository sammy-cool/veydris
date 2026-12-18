import { describe, expect, it } from "vitest";
import { alignResourceEvidence, parseResourceSeries, validLimit } from "@/lib/stress/infrastructureEvidence";
import { parseK6Timeline } from "@/lib/stress/k6Timeline";

const start = Date.parse("2026-12-18T10:00:00Z");
function report(values: [number, string][]) {
  return JSON.stringify({ status: "success", data: { resultType: "matrix", result: [{ metric: { instance: "private" }, values: values.map(([offset, value]) => [start / 1000 + offset, value]) }] } });
}
function point(offset: number, value: number) {
  return JSON.stringify({ type: "Point", metric: "http_req_duration", data: { time: new Date(start + offset * 1000).toISOString(), value } });
}

describe("Infrastructure observation evidence", () => {
  it("converts units and does not export original labels", () => {
    const series = parseResourceSeries(report([[1, "0.9"]]), "memory");
    expect(series.samples).toEqual([{ timeMs: start + 1000, sourceValue: 0.9 }]);
    expect(JSON.stringify(series)).not.toContain("private");
    const timeline = parseK6Timeline(point(1, 100), 10);
    expect(alignResourceEvidence(timeline, parseResourceSeries(report([[1, "0.1"]]), "databaseLatency"), 500, 100).windows[0].maxResource).toBe(100);
  });
  it("aligns time windows and keeps missing evidence unknown", () => {
    const timeline = parseK6Timeline([point(1, 900), point(11, 900), point(21, 100)].join("\n"), 10);
    const series = parseResourceSeries(report([[0, "1"], [1, "0.9"], [21, "0"], [22, "1"]]), "pool");
    const result = alignResourceEvidence(timeline, series, 500, 80);
    expect(result.excludedSamples).toBe(2);
    expect(result.windows.map((window) => window.status)).toEqual(["overlap", "unknown", "neither"]);
    expect(result.windows[2].maxResource).toBe(0);
  });
  it("rejects unscoped, invalid and duplicate observations", () => {
    expect(() => parseResourceSeries("{}", "cpu")).toThrow();
    expect(() => parseResourceSeries(report([[1, "NaN"]]), "cpu")).toThrow();
    expect(() => parseResourceSeries(report([[1, "2"]]), "cpu")).toThrow();
    expect(() => parseResourceSeries(report([[1, "0.5"], [1, "0.6"]]), "cpu")).toThrow();
    expect(validLimit(101, "cpu")).toBe(false);
  });
});

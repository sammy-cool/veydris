import { expect, it } from "vitest";
import {
  localRouteMarkdown, localRouteObservation, localRouteSummary, parseLocalRouteReport,
} from "@/lib/website-check/localRouteReport";

const report = {
  format: "veydris-local-routes-1",
  measuredAt: "2027-01-01T12:00:00.000Z",
  skipped: 1,
  remaining: 0,
  rows: [{ path: "/", status: 200, html: true }, { path: "/catalog", status: 404, html: false }],
};

it("uses the same first finding and counts in the viewer and Markdown", () => {
  const parsed = parseLocalRouteReport(JSON.stringify(report));
  expect(localRouteSummary(parsed)).toEqual({ passed: 1, first: report.rows[1] });
  expect(localRouteMarkdown(parsed)).toContain("HTML responses: 1/2");
  expect(localRouteMarkdown(parsed)).toContain("**Start here** · `/catalog`");
});

it.each([
  { format: "other-format" },
  { skipped: -1 },
  { measuredAt: "yesterday" },
  { remaining: 1 },
  { rows: [{ path: "/unsafe?fixture=yes", status: 200, html: true }] },
  { rows: [{ path: "/", status: 404, html: true }] },
  { rows: [report.rows[0], report.rows[0]] },
  { rows: [{ path: "/", status: 429, html: false }, report.rows[1]] },
  { rows: [{ ...report.rows[0], note: "Unsupported text" }] },
])("rejects invalid or inconsistent report fields %j", fields => {
  expect(() => parseLocalRouteReport(JSON.stringify({ ...report, ...fields }))).toThrow();
});

it("keeps throttling and unchecked routes visible in a partial report", () => {
  const parsed = parseLocalRouteReport(JSON.stringify({
    ...report, remaining: 2, rows: [{ path: "/", status: 429, html: false }],
  }));
  expect(localRouteObservation(parsed.rows[0])).toContain("Rate limited");
  expect(localRouteMarkdown(parsed)).toContain("Eligible routes unchecked: 2.");
});

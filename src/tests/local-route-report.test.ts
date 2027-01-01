import { expect, it } from "vitest";
import {
  compareLocalRoutes, localRouteComparisonMarkdown, localRouteComparisonSummary,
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

it("compares exact routes without treating absent or unavailable evidence as failure", () => {
  const earlier = parseLocalRouteReport(JSON.stringify({
    ...report,
    rows: [
      { path: "/", status: 200, html: true },
      { path: "/catalog", status: 404, html: false },
      { path: "/removed", status: 200, html: true },
      { path: "/unchanged", status: 200, html: true },
      { path: "/still-missing", status: 404, html: false },
      { path: "/unavailable", status: 200, html: true },
    ],
  }));
  const current = parseLocalRouteReport(JSON.stringify({
    ...report,
    measuredAt: "2027-01-02T12:00:00.000Z",
    rows: [
      { path: "/", status: 200, html: false },
      { path: "/catalog", status: 200, html: true },
      { path: "/added", status: 200, html: true },
      { path: "/unchanged", status: 200, html: true },
      { path: "/still-missing", status: 500, html: false },
      { path: "/unavailable", status: "Unavailable", html: false },
    ],
  }));
  const changes = compareLocalRoutes(earlier, current);
  expect(changes.map(row => [row.path, row.outcome])).toEqual([
    ["/", "regressed"], ["/catalog", "recovered"], ["/added", "missing evidence"],
    ["/unchanged", "still passing"], ["/still-missing", "still failing"],
    ["/unavailable", "missing evidence"], ["/removed", "missing evidence"],
  ]);
  expect(localRouteComparisonSummary(changes)).toEqual({ regressed: 1, recovered: 1, missing: 3 });
  expect(localRouteComparisonMarkdown(earlier, current)).toContain("| `/removed` | 200 HTML | Not checked | missing evidence |");
  expect(localRouteComparisonMarkdown(earlier, current)).not.toContain("/unchanged");
  expect(() => compareLocalRoutes(current, earlier)).toThrow(/before the current run/);
  expect(() => compareLocalRoutes(current, current)).toThrow(/before the current run/);
});

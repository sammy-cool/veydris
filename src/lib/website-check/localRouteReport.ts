import { z } from "zod";

export const LOCAL_ROUTE_LIMIT = 20;
export const LOCAL_ROUTE_REPORT_BYTES = 16 * 1024;
export const localRoutePath = /^\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]*$/;

const rowSchema = z.strictObject({
  path: z.string().max(129).regex(localRoutePath),
  status: z.union([z.number().int().min(100).max(599), z.literal("Unavailable")]),
  html: z.boolean(),
}).refine(row => !row.html || row.status === 200);

const counts = z.number().int().min(0).max(65_536);
const reportSchema = z.strictObject({
  format: z.literal("veydris-local-routes-1"),
  measuredAt: z.iso.datetime(),
  skipped: counts,
  remaining: counts,
  rows: z.array(rowSchema).max(LOCAL_ROUTE_LIMIT),
}).refine(report => {
  const throttled = report.rows.findIndex(row => row.status === 429);
  return new Set(report.rows.map(row => row.path)).size === report.rows.length
    && (throttled === -1 || throttled === report.rows.length - 1)
    && (report.remaining === 0 || report.rows.length === LOCAL_ROUTE_LIMIT || throttled >= 0);
});

export type LocalRouteReport = z.infer<typeof reportSchema>;
type LocalRouteRow = LocalRouteReport["rows"][number];

export function parseLocalRouteReport(text: string): LocalRouteReport {
  if (new TextEncoder().encode(text).byteLength > LOCAL_ROUTE_REPORT_BYTES) {
    throw new Error("Local route report is too large.");
  }
  return reportSchema.parse(JSON.parse(text));
}

export function localRouteObservation(row: LocalRouteRow) {
  if (row.status === "Unavailable") return "Confirm the local app is listening, then retry.";
  if (row.status === 429) return "Rate limited. Wait before rechecking.";
  if (row.status >= 300 && row.status < 400) return "Redirected. Check the sitemap entry against the final public URL.";
  if (row.status !== 200) return "Check why this public route returned a non-success status.";
  return row.html ? "HTML response" : "Check why this route did not return an HTML content type.";
}

export function localRouteSummary(report: LocalRouteReport) {
  return {
    passed: report.rows.filter(row => row.html).length,
    first: report.rows.find(row => !row.html),
  };
}

export function localRouteMarkdown(report: LocalRouteReport) {
  const { rows, skipped, remaining } = report;
  const { passed, first } = localRouteSummary(report);
  const lines = [
    "## Local public route check", "",
    "Scope: HEAD responses from the local build against its URL sitemap.",
    `Run started ${report.measuredAt}.`,
    "",
    `HTML responses: ${passed}/${rows.length}. Sitemap entries excluded: ${skipped}. Eligible routes unchecked: ${remaining}.`,
    "",
  ];
  if (first) lines.push(`**Start here** · \`${first.path}\` · ${localRouteObservation(first)}`, "");
  if (remaining && !first) lines.push(`Only the first ${LOCAL_ROUTE_LIMIT} eligible routes are checked per run.`, "");
  if (rows.length) lines.push("| Route | HTTP | Finding |", "| --- | --- | --- |",
    ...rows.map(row => `| \`${row.path}\` | ${row.status} | ${localRouteObservation(row)} |`), "");
  else lines.push("No eligible local pages. Check the sitemap origin. If it lists deployed URLs, supply that origin with --canonical-origin.", "");
  lines.push("Review route names before sharing. Browser behavior and traffic capacity were outside this check.");
  return lines.join("\n");
}

type RouteChange = {
  path: string;
  before: string;
  after: string;
  outcome: "regressed" | "recovered" | "still failing" | "missing evidence" | "still passing";
};

function routeOutcome(earlier: LocalRouteRow | undefined, current: LocalRouteRow | undefined): RouteChange["outcome"] {
  if (!earlier || !current || earlier.status === "Unavailable" || current.status === "Unavailable") {
    return "missing evidence";
  }
  if (earlier.html && !current.html) return "regressed";
  if (!earlier.html && current.html) return "recovered";
  return current.html ? "still passing" : "still failing";
}

function comparisonObservation(row?: LocalRouteRow): string {
  if (!row) return "Not checked";
  if (row.status !== 200) return String(row.status);
  return row.html ? "200 HTML" : "200 non-HTML";
}

export function isEarlierLocalReport(earlier: LocalRouteReport, current: LocalRouteReport) {
  return Date.parse(earlier.measuredAt) < Date.parse(current.measuredAt);
}

export function compareLocalRoutes(earlier: LocalRouteReport, current: LocalRouteReport): RouteChange[] {
  if (!isEarlierLocalReport(earlier, current)) {
    throw new Error("Choose a report from before the current run.");
  }

  const before = new Map(earlier.rows.map(row => [row.path, row]));
  const after = new Map(current.rows.map(row => [row.path, row]));
  return Array.from(new Set([...after.keys(), ...before.keys()]), path => {
    const older = before.get(path);
    const newer = after.get(path);
    return { path, before: comparisonObservation(older), after: comparisonObservation(newer), outcome: routeOutcome(older, newer) };
  });
}

export function localRouteComparisonSummary(changes: readonly RouteChange[]) {
  return {
    regressed: changes.filter(row => row.outcome === "regressed").length,
    recovered: changes.filter(row => row.outcome === "recovered").length,
    missing: changes.filter(row => row.outcome === "missing evidence").length,
  };
}

export function localRouteComparisonMarkdown(earlier: LocalRouteReport, current: LocalRouteReport) {
  const changes = compareLocalRoutes(earlier, current);
  const { regressed, recovered, missing } = localRouteComparisonSummary(changes);
  return [
    "## Local public route comparison",
    "",
    `Earlier run ${earlier.measuredAt} · Current run ${current.measuredAt}`,
    "",
    `${regressed} regressed · ${recovered} recovered · ${missing} with missing evidence`,
    "",
    "| Route | Earlier HTTP | Current HTTP | Result |",
    "| --- | --- | --- | --- |",
    ...changes.filter(row => row.outcome !== "still passing")
      .map(row => `| \`${row.path}\` | ${row.before} | ${row.after} | ${row.outcome} |`),
    "",
    "Scope: imported HEAD responses. Project and build identity were not verified.",
  ].join("\n");
}

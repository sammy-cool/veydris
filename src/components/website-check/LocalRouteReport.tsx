"use client";

import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { Button } from "@/components/ui/Button";
import { copyTextToClipboard } from "@/lib/utils";
import {
  LOCAL_ROUTE_REPORT_BYTES,
  compareLocalRoutes,
  isEarlierLocalReport,
  localRouteComparisonMarkdown,
  localRouteComparisonSummary,
  localRouteMarkdown,
  localRouteObservation,
  localRouteSummary,
  parseLocalRouteReport,
  type LocalRouteReport,
} from "@/lib/website-check/localRouteReport";

function ReportDetails({ report }: Readonly<{ report: LocalRouteReport }>) {
  const { passed, first } = localRouteSummary(report);
  const [copyStatus, setCopyStatus] = useState("");
  return (
    <section aria-label="Local route results" className="space-y-3">
      <h3>Local route results</h3>
      <p>Run started <time dateTime={report.measuredAt}>{new Date(report.measuredAt).toUTCString()}</time></p>
      <p>{passed} of {report.rows.length} checked routes returned HTML.</p>
      {first && <p><strong>Start here</strong> <code className="break-all">{first.path}</code> · {localRouteObservation(first)}</p>}
      {!report.rows.length && <p>Check the sitemap origin. If it lists deployed URLs, run the command again with <code>--canonical-origin</code>.</p>}
      <p>Excluded sitemap entries: {report.skipped}. Eligible routes unchecked: {report.remaining}.</p>
      <p>Imported HEAD results. The browser has not contacted your app. This report does not measure traffic capacity.</p>
      <details>
        <summary className="min-h-11 cursor-pointer">See checked routes</summary>
        <ul>
          {report.rows.map(row => (
            <li key={row.path} className="break-words">
              <code className="break-all">{row.path}</code> · {row.status} · {localRouteObservation(row)}
            </li>
          ))}
        </ul>
      </details>
      <p>Review route names before sharing.</p>
      <Button type="button" variant="outline" onClick={async () => {
        const copied = await copyTextToClipboard(localRouteMarkdown(report));
        setCopyStatus(copied ? "Summary copied." : "Copy unavailable. Use the Markdown printed by the command.");
      }}>Copy Markdown summary</Button>
      {copyStatus && <p role="status">{copyStatus}</p>}
      <CompareEarlierReport current={report} />
    </section>
  );
}

function useRouteReportFile() {
  const [report, setReport] = useState<LocalRouteReport>();
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const [ready, setReady] = useState(false);
  const revision = useRef({ generation: 0 });
  useEffect(() => {
    const reads = revision.current;
    setReady(true);
    return () => { reads.generation++; };
  }, []);

  async function open(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;

    const current = ++revision.current.generation;
    setReport(undefined);
    setError("");
    setReading(true);
    try {
      if (file.size > LOCAL_ROUTE_REPORT_BYTES) throw new Error("Too large");
      const result = parseLocalRouteReport(await file.text());
      if (current === revision.current.generation) setReport(result);
    } catch {
      if (current === revision.current.generation) setError("Choose a local route report created with --json, up to 16 KiB.");
    } finally {
      if (current === revision.current.generation) setReading(false);
    }
  }

  return { report, error, reading, ready, open, revision: revision.current.generation };
}

function CompareEarlierReport({ current }: Readonly<{ current: LocalRouteReport }>) {
  const earlier = useRouteReportFile();
  const invalidOrder = earlier.report && !isEarlierLocalReport(earlier.report, current);
  return (
    <details className="border-t border-navy-700">
      <summary className="min-h-11 cursor-pointer">Compare with an earlier run</summary>
      <p id="compare-route-scope">Use a report from the same app and test setup. These files do not identify the build.</p>
      <label htmlFor="earlier-route-report" className="block font-semibold">Earlier report from the same app</label>
      <input id="earlier-route-report" type="file" accept=".json,application/json" disabled={!earlier.ready}
        aria-describedby="compare-route-scope" onChange={earlier.open} className="block w-full min-w-0 text-sm file:mr-3 file:min-h-11" />
      {earlier.reading && <p role="status">Reading earlier report…</p>}
      {earlier.error && <p role="alert" className="text-rose-200">{earlier.error}</p>}
      {invalidOrder && <p role="alert" className="text-rose-200">Choose a report from before the current run.</p>}
      {earlier.report && !invalidOrder && <ComparisonDetails key={earlier.revision} earlier={earlier.report} current={current} />}
    </details>
  );
}

function ComparisonDetails({ earlier, current }: Readonly<{ earlier: LocalRouteReport; current: LocalRouteReport }>) {
  const changes = compareLocalRoutes(earlier, current);
  const { regressed, recovered, missing } = localRouteComparisonSummary(changes);
  const first = changes.find(row => row.outcome === "regressed");
  const [copyStatus, setCopyStatus] = useState("");
  return (
    <section aria-label="Route comparison" className="space-y-3">
      <h4>Route comparison</h4>
      <p>Earlier run <time dateTime={earlier.measuredAt}>{new Date(earlier.measuredAt).toUTCString()}</time></p>
      {!changes.length && <p>Neither report contains checked routes.</p>}
      <p>{regressed} regressed · {recovered} recovered · {missing} with missing evidence</p>
      {first && <p><strong>Start here</strong> <code className="break-all">{first.path}</code> lost its successful HTML response.</p>}
      <p>A route missing from either report or without a recorded response is inconclusive.</p>
      <ul>
        {changes.filter(row => row.outcome !== "still passing").map(row => (
          <li key={row.path}>
            <code className="break-all">{row.path}</code> · {row.outcome} · {row.before} → {row.after}
          </li>
        ))}
      </ul>
      <Button type="button" variant="outline" onClick={async () => {
        const copied = await copyTextToClipboard(localRouteComparisonMarkdown(earlier, current));
        setCopyStatus(copied ? "Comparison copied." : "Copy unavailable. Review the comparison above.");
      }}>Copy comparison</Button>
      {copyStatus && <p role="status">{copyStatus}</p>}
    </section>
  );
}

export function LocalRouteReportViewer() {
  const { report, error, reading, ready, open, revision } = useRouteReportFile();

  return (
    <div className="space-y-3 rounded-lg border border-navy-700 bg-navy-900 p-4">
      <label htmlFor="local-route-report" className="block font-semibold">Open a local route report</label>
      <input id="local-route-report" type="file" accept=".json,application/json" disabled={!ready} onChange={open}
        aria-describedby="local-route-report-scope" className="block w-full min-w-0 text-sm file:mr-3 file:min-h-11" />
      <p id="local-route-report-scope">The file stays in this browser.</p>
      {reading && <p role="status">Reading report…</p>}
      {error && <p role="alert" className="text-rose-200">{error}</p>}
      {report && <ReportDetails key={revision} report={report} />}
    </div>
  );
}

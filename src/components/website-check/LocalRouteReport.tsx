"use client";

import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { Button } from "@/components/ui/Button";
import { copyTextToClipboard } from "@/lib/utils";
import {
  LOCAL_ROUTE_REPORT_BYTES,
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
      {!report.rows.length && <p>Check that your sitemap lists URLs on your app’s loopback origin.</p>}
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
    </section>
  );
}

export function LocalRouteReportViewer() {
  const [report, setReport] = useState<LocalRouteReport>();
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const [ready, setReady] = useState(false);
  const revision = useRef(0);
  useEffect(() => {
    setReady(true);
    return () => { revision.current++; };
  }, []);

  async function open(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;

    const current = ++revision.current;
    setReport(undefined);
    setError("");
    setReading(true);
    try {
      if (file.size > LOCAL_ROUTE_REPORT_BYTES) throw new Error("Too large");
      const result = parseLocalRouteReport(await file.text());
      if (current === revision.current) setReport(result);
    } catch {
      if (current === revision.current) setError("Choose a local route report created with --json, up to 16 KiB.");
    } finally {
      if (current === revision.current) setReading(false);
    }
  }

  return (
    <div className="space-y-3 rounded-lg border border-navy-700 bg-navy-900 p-4">
      <label htmlFor="local-route-report" className="block font-semibold">Open a local route report</label>
      <input id="local-route-report" type="file" accept=".json,application/json" disabled={!ready} onChange={open}
        aria-describedby="local-route-report-scope" className="block w-full min-w-0 text-sm file:mr-3 file:min-h-11" />
      <p id="local-route-report-scope">The file stays in this browser.</p>
      {reading && <p role="status">Reading report…</p>}
      {error && <p role="alert" className="text-rose-200">{error}</p>}
      {report && <ReportDetails key={revision.current} report={report} />}
    </div>
  );
}

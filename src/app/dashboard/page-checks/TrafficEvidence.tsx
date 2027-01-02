"use client";

import { useRef, useState } from "react";
import { localTrafficSchema, summarizeLocalTraffic, type LocalTrafficEvidence } from "@/lib/website-check/localTrafficEvidence";

export function TrafficEvidence({ path }: Readonly<{ path: string }>) {
  const [report, setReport] = useState<LocalTrafficEvidence>();
  const [error, setError] = useState("");
  const latestRead = useRef(0);

  async function read(file: File) {
    const sequence = ++latestRead.current;
    setError("");
    try {
      if (file.size > 16_384) throw Error("Choose a local traffic report under 16 KiB.");
      let data: unknown;
      try { data = JSON.parse(await file.text()); } catch { throw Error("Choose the JSON created by the local traffic runner."); }
      const parsed = localTrafficSchema.safeParse(data);
      if (!parsed.success) throw Error("Choose an unchanged report from the local traffic runner.");
      if (parsed.data.path !== path) throw Error("The traffic report must use this page’s exact path.");
      if (sequence === latestRead.current) setReport(parsed.data);
    } catch (failure) {
      if (sequence === latestRead.current) setError(failure instanceof Error ? failure.message : "Could not read the traffic report.");
    }
  }

  const summary = report ? summarizeLocalTraffic(report) : null;
  return <details className="space-y-3 border-t border-stone-300 pt-2">
    <summary className="flex min-h-11 cursor-pointer items-center font-semibold">Traffic test for this page</summary>
    <p>Run on your isolated local app. The runner uses one GET per second at most, up to 30 attempts. Press Ctrl+C to stop and save partial evidence.</p>
    <code className="block break-all">node scripts/traffic-smoke-local.mjs 3000 {path} --confirm --expect &apos;Expected response body&apos;</code>
    <p>Supply the exact expected body or its SHA-256 digest. This checks loopback HTTP. Hosted traffic is paused.</p>
    <label className="block font-semibold">Local traffic JSON
      <input type="file" accept=".json,application/json" className="block w-full min-w-0 file:min-h-11"
        onChange={event => { const file = event.target.files?.[0]; event.target.value = ""; if (file) void read(file); }} />
    </label>
    {error && <p role="alert" className="text-[#A32F1C]">{error}</p>}
    {report && summary && <section className="space-y-2" aria-label="Measured traffic result">
      <h3 className="font-semibold">{error ? "Previous traffic result" : "Measured traffic result"}</h3>
      <p>GET {report.path} · Loopback · Runner v{report.runnerVersion}</p>
      <p><time dateTime={report.startedAt}>{report.startedAt}</time> · {report.elapsedMs.toFixed(0)} ms elapsed</p>
      <p>Ended by {report.stopReason.replaceAll("-", " ")}.</p>
      <p>{report.counts.matched}/{report.counts.attempted} matched. {report.counts.completed} completed,
        {" "}{report.counts.failed} failed, {report.counts.cancelled} cancelled, {report.counts.unsent} of 30 unsent.</p>
      <p>{summary.rate === null ? "Attempt rate unavailable" : `${summary.rate.toFixed(2)} attempts/s`} ·
        {" "}{summary.p50 === null ? "P50 unavailable" : `P50 ${summary.p50.toFixed(2)} ms`} ·
        {" "}{summary.p95 === null ? "P95 requires 20 matched samples" : `P95 ${summary.p95.toFixed(2)} ms`}</p>
      <p>Nearest rank, {report.counts.matched} matched samples. Timings include opening the local HTTP connection and reading the body.
        The file stays in this browser. These measurements describe synthetic requests to the local path.</p>
    </section>}
  </details>;
}

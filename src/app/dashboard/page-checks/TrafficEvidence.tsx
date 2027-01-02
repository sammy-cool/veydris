"use client";

import { useEffect, useRef, useState } from "react";
import {
  isLocalTrafficPath, localTrafficAttemptLimit, localTrafficP95Minimum, localTrafficSchema,
  summarizeLocalTraffic, type LocalTrafficEvidence,
} from "@/lib/website-check/localTrafficEvidence";

const stopLabels: Record<LocalTrafficEvidence["stopReason"], string> = {
  "attempt-limit": "Reached the attempt limit.",
  "time-limit": "Reached the 30-second send window.",
  "http-status": "Stopped after an unexpected HTTP status.",
  mismatch: "Ended by mismatch. The response body differed from the expected body.",
  oversize: "Stopped when the response body exceeded 64 KiB.",
  timeout: "Stopped when a request reached its deadline.",
  connection: "Stopped after a connection or response read error.",
  cancelled: "Stopped by Ctrl+C. The report includes any attempt interrupted in progress.",
};

type ImportState =
  | { kind: "idle" | "reading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; report: LocalTrafficEvidence };

function TrafficResult({ report }: Readonly<{ report: LocalTrafficEvidence }>) {
  const summary = summarizeLocalTraffic(report);
  const last = report.attempts.at(-1);
  return <section className="space-y-2" aria-label="Measured traffic result">
    <h3 className="font-semibold">Imported local traffic result</h3>
    <p className="break-all">GET {report.path} · Loopback · Runner v{report.runnerVersion}</p>
    <p><time dateTime={report.startedAt}>{report.startedAt}</time> · {report.elapsedMs.toFixed(0)} ms elapsed</p>
    <p>{stopLabels[report.stopReason]}{last && last.outcome !== "matched" &&
      (last.status === null ? " No HTTP status was recorded for the final attempt."
        : ` Final attempt recorded HTTP ${String(last.status).padStart(3, "0")}.`)}</p>
    <p>{report.counts.matched}/{report.counts.attempted} matched the HTTP 200 and body check. {report.counts.completed} completed,
      {" "}{report.counts.failed} failed, {report.counts.cancelled} cancelled, {report.counts.unsent} of {localTrafficAttemptLimit} unsent.</p>
    <p>{summary.rate === null ? "Average attempt rate needs at least two attempts" : `${summary.rate.toFixed(2)} attempts/s across the run`} ·
      {" "}{summary.p50 === null ? "P50 unavailable" : `P50 ${summary.p50.toFixed(2)} ms`} ·
      {" "}{summary.p95 === null ? `P95 requires ${localTrafficP95Minimum} matched samples` : `P95 ${summary.p95.toFixed(2)} ms`}</p>
    <p>Latency percentiles use nearest rank on matched attempts only. Times include opening the local HTTP connection and reading the body.</p>
    <p>This file reports synthetic requests to a local path. The app, build, and expected response are unverified.</p>
  </section>;
}

function TrafficImport({ path }: Readonly<{ path: string }>) {
  const [state, setState] = useState<ImportState>({ kind: "idle" });
  const latestRead = useRef(0);
  useEffect(() => () => { latestRead.current++; }, []);

  function clear() {
    latestRead.current++;
    setState({ kind: "idle" });
  }

  async function read(file: File) {
    const sequence = ++latestRead.current;
    setState({ kind: "reading" });
    try {
      if (file.size > 16_384) throw Error("Choose a local traffic report of 16 KiB or less.");
      const contents = await file.text().catch(() => { throw Error("Could not read the traffic report. Choose the file again."); });
      if (sequence !== latestRead.current) return;
      let data: unknown;
      try { data = JSON.parse(contents); } catch { throw Error("Choose the JSON created by the local traffic runner."); }
      const parsed = localTrafficSchema.safeParse(data);
      if (!parsed.success) throw Error("This report does not match the local runner format, timing or totals.");
      if (parsed.data.path !== path) throw Error("The traffic report must use this page’s exact path.");
      setState({ kind: "ready", report: parsed.data });
    } catch (failure) {
      if (sequence === latestRead.current) {
        setState({ kind: "error", message: failure instanceof Error ? failure.message : "Could not read the traffic report." });
      }
    }
  }

  return <>
    <label className="block font-semibold">Local traffic JSON
      <input type="file" accept=".json,application/json" className="block w-full min-w-0 file:min-h-11"
        onChange={event => {
          const file = event.target.files?.[0];
          event.target.value = "";
          if (file) void read(file);
        }} />
    </label>
    <p>The browser reads the file locally. The result is cleared when you leave this page check.</p>
    <p role="status">{state.kind === "reading" && "Reading traffic report…"}{state.kind === "ready" && "Traffic report imported."}</p>
    {state.kind === "error" && <p role="alert" className="text-[#A32F1C]">{state.message}</p>}
    {state.kind === "ready" && <TrafficResult report={state.report} />}
    {(state.kind === "reading" || state.kind === "ready") && <button type="button"
      className="inline-flex min-h-11 items-center font-semibold text-editorial-cobalt underline" onClick={clear}>
      {state.kind === "reading" ? "Cancel import" : "Clear traffic report"}
    </button>}
  </>;
}

export function TrafficEvidence({ path }: Readonly<{ path: string }>) {
  return <details className="space-y-3 border-t border-stone-300 pt-2">
    <summary className="flex min-h-11 cursor-pointer items-center font-semibold">Traffic test for this page</summary>
    {isLocalTrafficPath(path) ? <>
      <p>Run on a read-only route in your isolated local app. The runner sends at most one GET per second,
        up to {localTrafficAttemptLimit} attempts, and stops at the first failed attempt. Press Ctrl+C to stop and save partial evidence.</p>
      <code className="block break-all">node scripts/traffic-smoke-local.mjs 3000 {path} --confirm --expect &apos;Expected response body&apos;</code>
      <p>Replace 3000 with your local app’s port and supply the exact expected body or its SHA-256 digest.
        The runner uses loopback HTTP. Hosted traffic is paused.</p>
      <TrafficImport key={path} path={path} />
    </> : <p>The local traffic runner does not support this page path.</p>}
  </details>;
}

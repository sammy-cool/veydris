"use client";

import { useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import { MAX_K6_TIMELINE_BYTES, TIMELINE_WINDOWS, parseK6Timeline, type K6Timeline, type TimelineWindowSeconds } from "@/lib/stress/k6Timeline";

function format(value: number | null, digits = 2): string {
  return value === null ? "Not reported" : value.toLocaleString(undefined, { maximumFractionDigits: digits });
}

function TimelineTable({ timeline }: Readonly<{ timeline: K6Timeline }>) {
  return (
    <div className="overflow-x-auto rounded-lg border border-navy-700" role="region" aria-label="Recorded metric windows" tabIndex={0}>
      <table className="w-full text-left text-sm text-slate-200">
        <caption className="p-3 text-left text-xs text-slate-400">UTC window start; {timeline.windowSeconds}-second windows. Edge windows may be partial. Counts are not request rates.</caption>
        <thead className="bg-navy-900 text-xs text-slate-300"><tr>{["Window (UTC)", "Requests", "P95 (ms) / samples", "HTTP failures / samples", "Dropped iterations"].map((name) => <th key={name} scope="col" className="p-3">{name}</th>)}</tr></thead>
        <tbody className="divide-y divide-navy-800">{timeline.windows.map((row) => <tr key={row.start}>
          <th scope="row" className="whitespace-nowrap p-3 font-normal">{row.start.replace("T", " ").replace(".000Z", "")}</th>
          <td className="p-3">{format(row.requests, 0)}</td>
          <td className="p-3">{format(row.p95Ms)} / {row.latencySamples}</td>
          <td className="p-3">{format(row.failed, 0)} / {row.failureSamples}<span className="block text-xs text-slate-400">{row.failurePct === null ? "Unknown rate" : `${format(row.failurePct)}%`}</span></td>
          <td className="p-3">{format(row.droppedIterations, 0)}</td>
        </tr>)}</tbody>
      </table>
    </div>
  );
}

export function K6TimelineReview() {
  const [windowSeconds, setWindowSeconds] = useState<TimelineWindowSeconds>(60);
  const [timeline, setTimeline] = useState<K6Timeline | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);

  function clear() {
    generation.current += 1;
    setTimeline(null);
    setError("");
    setBusy(false);
  }

  async function importFile(file: File) {
    clear();
    const request = generation.current;
    setBusy(true);
    try {
      if (file.size > MAX_K6_TIMELINE_BYTES) throw new Error("Choose a JSON output file of at most 5 MiB.");
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      if (request !== generation.current) return;
      setTimeline(parseK6Timeline(text, windowSeconds));
    } catch (cause) {
      if (request === generation.current) setError(cause instanceof Error ? cause.message : "Unable to import the recording.");
    } finally {
      if (request === generation.current) setBusy(false);
    }
  }

  function exportTimeline() {
    if (!timeline) return;
    const evidence = { schema: "veydris.k6-timeline.v1", provenance: "USER_SUPPLIED_K6_JSON_OUTPUT", timeline };
    const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "veydris-k6-timeline.json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <section aria-label="Recorded performance timeline" className="space-y-4 border-t border-navy-800 pt-5">
      <h3 className="font-semibold text-white">Inspect recorded performance over time</h3>
      <p className="text-sm text-slate-400">Import granular k6 JSON output from an authorized test. Unlike an end-of-test summary, this recording lets you inspect changes between time windows. This is a snapshot, not a live connection.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="flex flex-col gap-1 text-sm text-slate-200">Window duration
          <select value={windowSeconds} onChange={(event) => { clear(); setWindowSeconds(Number(event.target.value) as TimelineWindowSeconds); }} className="min-h-11 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400">
            {TIMELINE_WINDOWS.map((seconds) => <option key={seconds} value={seconds}>{seconds} seconds</option>)}
          </select>
          <span className="text-xs text-slate-400">Changing the duration requires reimporting the recording.</span>
        </label>
        <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">k6 JSON output (up to 5 MiB)
          <input type="file" accept=".json,.jsonl,.ndjson,application/json" className="min-h-11 w-full min-w-0 text-sm focus-visible:ring-2 focus-visible:ring-brand-400" onChange={(event) => { const file = event.target.files?.[0]; event.target.value = ""; if (file) void importFile(file); }} />
          <span className="text-xs text-slate-400">Use granular output, not a summary or compressed file. No upload occurs.</span>
        </label>
      </div>
      {busy && <p role="status" className="text-sm text-slate-300">Reading recording…</p>}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      {timeline && <>
        <p role="status" className="text-sm text-slate-200">{timeline.windows.length} windows · First sample {timeline.firstSample} · Last sample {timeline.lastSample}</p>
        <TimelineTable timeline={timeline} />
        <div className="flex flex-wrap gap-2"><Button type="button" variant="outline" onClick={exportTimeline}>Export window evidence (JSON)</Button><Button type="button" variant="outline" onClick={clear}>Clear recording</Button></div>
      </>}
      <p className="text-xs text-slate-400">P95 uses nearest rank on the latency samples in each window; it may differ from the k6 summary percentile. HTTP failure rates use only reported failure samples. Missing samples are unknown, not zero; differing counts may indicate incomplete or differently scoped data. This view does not establish capacity, recovery time, application correctness or infrastructure saturation.</p>
      <p className="text-xs text-slate-400">References: <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/results-output/real-time/json/">k6 JSON output</a> · <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/using-k6/metrics/reference/">Metric definitions</a>.</p>
    </section>
  );
}

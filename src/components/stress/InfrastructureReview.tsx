"use client";

import { useRef, useState } from "react";
import { CaptureReviewEvidence } from "@/components/stress/EngineeringReview";
import { infrastructureMatchesLaunchLimit, infrastructureReviewStatus } from "@/lib/stress/engineeringReview";
import { Button } from "@/components/ui/Button";
import { alignResourceEvidence, MAX_RESOURCE_BYTES, parseResourceSeries, RESOURCE_METRICS, validLimit, type ResourceMetric, type ResourceSeries } from "@/lib/stress/infrastructureEvidence";
import { planLaunch, type LaunchPlan } from "@/lib/stress/launchReadiness";
import type { K6Timeline } from "@/lib/stress/k6Timeline";

const fieldClass = "min-h-11 min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400";
const statusText = { overlap: "Both limits exceeded", "resource-only": "Resource limit exceeded", "latency-only": "Latency limit exceeded", neither: "Neither exceeded in reported samples", unknown: "Insufficient samples" } as const;

function format(value: number | null): string {
  return value === null ? "Unknown" : value.toLocaleString(undefined, { maximumFractionDigits: 2 });
}

export function InfrastructureReview({ timeline, plan }: Readonly<{ timeline: K6Timeline; plan: LaunchPlan }>) {
  const [metric, setMetric] = useState<ResourceMetric>("cpu");
  const [series, setSeries] = useState<ResourceSeries | null>(null);
  const [resourceLimit, setResourceLimit] = useState("");
  const [latencyLimit, setLatencyLimit] = useState("");
  const [scope, setScope] = useState("");
  const [releaseScope, setReleaseScope] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const generation = useRef(0);
  const config = RESOURCE_METRICS[metric];
  const latency = Number(latencyLimit);
  const limit = Number(resourceLimit);
  const limitsValid = latencyLimit.trim() !== "" && Number.isFinite(latency) && latency > 0 && resourceLimit.trim() !== "" && validLimit(limit, metric);
  const matchesLaunch = !!planLaunch(plan) && infrastructureMatchesLaunchLimit(latency, plan.p95LimitMs);
  const launchLimitLabel = Number.isFinite(plan.p95LimitMs) ? `${plan.p95LimitMs} ms` : "not set";
  const result = series && reviewed && scope.trim() && releaseScope.trim() && limitsValid ? alignResourceEvidence(timeline, series, latency, limit) : null;

  function clear() {
    generation.current += 1;
    setSeries(null);
    setReviewed(false);
    setError("");
    setBusy(false);
  }

  async function importReport(file: File) {
    clear();
    const request = generation.current;
    setBusy(true);
    try {
      if (file.size > MAX_RESOURCE_BYTES) throw new Error("Choose a resource report of at most 1 MiB.");
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      if (request === generation.current) setSeries(parseResourceSeries(text, metric));
    } catch (cause) {
      if (request === generation.current) setError(cause instanceof Error && !(cause instanceof SyntaxError) ? cause.message : "Unable to read the resource report as JSON.");
    } finally {
      if (request === generation.current) setBusy(false);
    }
  }

  function exportReport() {
    if (!result) return;
    const report = { schema: "veydris.infrastructure-observation.v1", provenance: "USER_SUPPLIED_PROMETHEUS_RANGE_RESPONSE", scope: scope.trim(), releaseScope: releaseScope.trim(), scopeUserAttested: true, unit: config.unit, windowSeconds: timeline.windowSeconds, firstSample: timeline.firstSample, lastSample: timeline.lastSample, ...result, limitation: "Temporal overlap only; no causal, capacity or scaling verdict." };
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "veydris-infrastructure-observation.json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <section aria-label="Infrastructure evidence review" className="space-y-4 rounded-lg border border-navy-700 p-4">
      <h4 className="font-semibold text-white">Investigate infrastructure alongside latency</h4>
      <p className="text-sm text-slate-400">Import a recorded Prometheus range-query response from the same authorized test environment. Compare one scoped resource series with your completed k6 recording. No monitoring connection or upload occurs.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="flex flex-col gap-1 text-sm text-slate-200">Resource measurement
          <select className={fieldClass} value={metric} onChange={(event) => { clear(); setMetric(event.target.value as ResourceMetric); setResourceLimit(""); setScope(""); }}>
            {(Object.keys(RESOURCE_METRICS) as ResourceMetric[]).map((key) => <option key={key} value={key}>{RESOURCE_METRICS[key].label}</option>)}
          </select>
          <span className="text-xs text-slate-400">Source query must return {config.inputUnit}; displayed as {config.unit}.</span>
        </label>
        <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">Prometheus range response (up to 1 MiB)
          <input type="file" accept=".json,application/json" className="min-h-11 w-full min-w-0 text-sm focus-visible:ring-2 focus-visible:ring-brand-400" onChange={(event) => { const file = event.target.files?.[0]; event.target.value = ""; if (file) void importReport(file); }} />
          <span className="text-xs text-slate-400">One float series, not raw counters, multiple series or native histograms.</span>
        </label>
        <label className="flex flex-col gap-1 text-sm text-slate-200">Window P95 latency limit (ms)
          <input type="number" min="0" step="any" className={fieldClass} value={latencyLimit} onChange={(event) => setLatencyLimit(event.target.value)} />
        </label>
        <label className="flex flex-col gap-1 text-sm text-slate-200">Resource limit ({config.unit})
          <input type="number" min="0" step="any" className={fieldClass} value={resourceLimit} onChange={(event) => setResourceLimit(event.target.value)} />
        </label>
      </div>
      {busy && <p role="status" className="text-sm text-slate-300">Reading resource evidence…</p>}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      {series && <>
        <p className="text-sm text-slate-200">{series.samples.length} query evaluation samples imported. Original labels are not retained.</p>
        <label className="flex flex-col gap-1 text-sm text-slate-200">Release scope (match the review scope above)
          <input className={fieldClass} maxLength={300} value={releaseScope} onChange={(event) => { setReleaseScope(event.target.value); setReviewed(false); }} />
        </label>
        <label className="flex flex-col gap-1 text-sm text-slate-200">Measurement scope and query meaning (included in export)
          <input className={fieldClass} maxLength={300} value={scope} onChange={(event) => { setScope(event.target.value); setReviewed(false); }} placeholder="Revision, environment, resource scope, aggregation and units" />
        </label>
        <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} />I checked the release scope, query meaning, units, test revision, evaluation interval and clock alignment against the k6 recording.</label>
        {!result && <p className="text-sm text-slate-400">Enter valid limits and confirm the measurement scope to compare.</p>}
      </>}
      {result && <>
        <p className="text-sm text-slate-200">{result.windows.filter((row) => row.status === "overlap").length} windows with both limits exceeded. {result.excludedSamples} resource samples outside the recording&rsquo;s observed time range were excluded.</p>
        <div className="overflow-x-auto rounded-lg border border-navy-700" role="region" aria-label="Aligned infrastructure windows" tabIndex={0}>
          <table className="w-full text-left text-sm text-slate-200">
            <caption className="p-3 text-left text-xs text-slate-400">Maximum reported query value per window, not a continuous peak. Equality with a limit is not a breach.</caption>
            <thead className="bg-navy-900 text-xs"><tr>{["UTC window", "HTTP P95 (ms) / samples", `Resource max (${config.unit}) / samples`, "Observation"].map((name) => <th key={name} scope="col" className="p-3">{name}</th>)}</tr></thead>
            <tbody className="divide-y divide-navy-800">{result.windows.map((row) => <tr key={row.start}>
              <th scope="row" className="whitespace-nowrap p-3 font-normal">{row.start}</th><td className="p-3">{format(row.p95Ms)} / {row.latencySamples}</td><td className="p-3">{format(row.maxResource)} / {row.resourceSamples}</td><td className="p-3">{statusText[row.status]}</td>
            </tr>)}</tbody>
          </table>
        </div>
        <p className="text-sm text-slate-400">Use overlapping breaches to prioritize investigation of traces, queues, query plans, resource limits and generator health. They do not establish a bottleneck or justify a replica count. No breach in the reported samples does not prove headroom.</p>
        <Button type="button" variant="outline" onClick={exportReport}>Export infrastructure observation (JSON)</Button>
        {matchesLaunch ? <CaptureReviewEvidence item={{ area: "infrastructure", sourceScope: releaseScope, status: infrastructureReviewStatus(result), explanation: "Reported windows evaluated against the launch P95 objective and selected resource limit; no causal or capacity verdict.", evidence: { ...result, queryScope: scope.trim(), unit: config.unit, firstSample: timeline.firstSample, lastSample: timeline.lastSample, windowSeconds: timeline.windowSeconds } }} /> : <p className="text-sm text-amber-300">For engineering review, complete the launch plan and use its P95 limit ({launchLimitLabel}). You can still export this independent investigation.</p>}
      </>}
      {series && <Button type="button" variant="outline" onClick={clear}>Clear resource report</Button>}
      <p className="text-xs text-slate-400">References: <a className="text-brand-300 underline" href="https://prometheus.io/docs/prometheus/latest/querying/api/">Prometheus HTTP API</a> · <a className="text-brand-300 underline" href="https://sre.google/sre-book/monitoring-distributed-systems/">Google SRE monitoring guidance</a>. Evaluation timestamps can represent lookback or range aggregations, not instantaneous raw scrapes.</p>
    </section>
  );
}

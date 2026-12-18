"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { K6RegressionComparison } from "@/components/stress/K6RegressionComparison";
import { MAX_K6_SUMMARY_BYTES, parseK6Summary, type ImportedK6Summary } from "@/lib/stress/k6Summary";
import { evaluateLaunch, type LaunchPlan } from "@/lib/stress/launchReadiness";

function format(value: number) {
  return value.toLocaleString(undefined, { maximumSignificantDigits: 6 });
}

function checkLabel(passed: boolean | null) {
  if (passed === null) return "Unknown";
  return passed ? "Met" : "Not met";
}

function decisionLabel(verdict: string) {
  if (verdict === "MET_FOR_RUN") return "Criteria met for this observation";
  if (verdict === "NOT_MET") return "Criteria not met";
  return "Evidence incomplete";
}

function importError(cause: unknown) {
  if (cause instanceof SyntaxError) return "The file is not valid JSON.";
  return cause instanceof Error ? cause.message : "Unable to read the summary.";
}

function downloadEvidence(evidence: object) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "veydris-k6-evidence.json";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function K6EvidenceImport({ plan }: Readonly<{ plan: LaunchPlan }>) {
  const [summary, setSummary] = useState<ImportedK6Summary | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [scope, setScope] = useState("");
  const [reviewedPlan, setReviewedPlan] = useState("");
  const planSignature = JSON.stringify(plan);
  const reviewed = reviewedPlan === planSignature;
  const run = summary ? { ...summary.observation, source: scope, representative: reviewed } : null;
  const result = run ? evaluateLaunch(plan, run) : null;

  async function importFile(file: File) {
    setSummary(null);
    setScope("");
    setReviewedPlan("");
    setError("");
    setLoading(true);
    try {
      if (file.size > MAX_K6_SUMMARY_BYTES) throw new Error("Summary exceeds the 1 MiB import limit.");
      setSummary(parseK6Summary(await file.text()));
    } catch (cause) {
      setError(importError(cause));
    } finally {
      setLoading(false);
    }
  }

  function exportResult() {
    if (!summary || !run || !result) return;
    downloadEvidence({ schema: "veydris.k6-evidence.v1", provenance: "USER_IMPORTED_UNVERIFIED_SUMMARY", evaluatedAt: new Date().toISOString(), summary, plan, run, result });
  }

  return (
    <section aria-label="Import k6 observations" className="space-y-3 border-t border-navy-800 pt-5">
      <h3 className="font-semibold text-white">2. Import a measured HTTP test (optional)</h3>
      <p className="text-sm text-slate-400">Import a k6 machine-readable summary (schema 1.0.0). The file stays in this browser. No traffic is sent and the report is not independently authenticated.</p>
      <label className="flex flex-col gap-2 text-sm text-slate-200">Choose the current k6 summary JSON file (up to 1 MiB)
        <input type="file" accept=".json,application/json" disabled={loading} className="block min-h-11 w-full min-w-0 rounded-lg border border-navy-700 p-2 focus-visible:ring-2 focus-visible:ring-brand-400" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void importFile(file);
        }} />
      </label>
      {loading && <p role="status" className="text-sm text-slate-300">Reading summary…</p>}
      {error && <p role="alert" className="break-words text-sm text-rose-300">{error}</p>}
      {summary && <div className="space-y-3 rounded-lg border border-navy-700 p-4 text-sm text-slate-200">
        <p className="break-words">k6 {summary.k6Version} · {summary.execution} execution · {summary.generatedAt}</p>
        <dl className="grid gap-3 sm:grid-cols-2">
          <div><dt>HTTP attempts</dt><dd className="font-semibold text-white">{format(summary.observation.completed)}</dd></div>
          <div><dt>HTTP failures</dt><dd className="font-semibold text-white">{format(summary.observation.failed)}</dd></div>
          <div><dt>HTTP P95</dt><dd className="font-semibold text-white">{format(summary.observation.p95Ms)} ms</dd></div>
          <div><dt>Run duration</dt><dd className="font-semibold text-white">{format(summary.observation.durationSec)} seconds</dd></div>
          <div><dt>Dropped iterations</dt><dd className="font-semibold text-white">{summary.droppedIterations === null ? "Not reported" : format(summary.droppedIterations)}</dd></div>
          <div><dt>Application checks failed</dt><dd className="font-semibold text-white">{summary.businessChecks ? `${format(summary.businessChecks.failed)} / ${format(summary.businessChecks.total)}` : "Not reported"}</dd></div>
        </dl>
        <p className="text-xs text-slate-400">HTTP failure counts follow k6 response classification; they are not application-check counts. Missing drop or application-check metrics remain unknown, not zero.</p>
        <label className="flex flex-col gap-1">Tested scope (revision, environment, scenario and generator location)
          <input value={scope} maxLength={300} onChange={(event) => { setScope(event.target.value); setReviewedPlan(""); }} className="min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
        </label>
        <label className="flex min-h-11 items-start gap-2"><input type="checkbox" className="mt-1" checked={reviewed} onChange={(event) => setReviewedPlan(event.target.checked ? planSignature : "")} />I reviewed the original report and confirmed that the workload, application checks, measurement window and tested scope represent this plan.</label>
        {result ? <div className="space-y-2 border-t border-navy-800 pt-3">
          <p className="font-semibold text-white">{decisionLabel(result.verdict)}</p>
          <p>Completed: {format(result.throughput)} requests/s · HTTP success: {format(result.successPct)}%</p>
          <ul className="space-y-2">{result.checks.map((check) => <li key={check.name}><span>{check.name}: </span><strong className={check.passed === true ? "text-emerald-400" : "text-amber-300"}>{checkLabel(check.passed)}</strong>{check.passed !== true && <p className="text-xs text-slate-400">{check.next}</p>}</li>)}</ul>
          <Button type="button" variant="outline" className="h-auto min-h-11 whitespace-normal text-left" onClick={exportResult}>Export imported observation and decision (JSON)</Button>
        </div> : <p className="text-slate-400">Complete the demand assumptions and tested scope to evaluate this report.</p>}
        <K6RegressionComparison candidate={summary} candidateScope={scope} plan={plan} candidateReviewed={reviewed} />
        <Button type="button" variant="ghost" onClick={() => { setSummary(null); setScope(""); setReviewedPlan(""); }}>Remove imported report</Button>
      </div>}
      <p className="text-xs text-slate-400">See <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/results-output/end-of-test/custom-summary/">k6 custom summaries</a> and <a className="text-brand-300 underline" href="https://github.com/grafana/k6-summary">official summary schemas</a>. An imported report is separate from the manual observation below.</p>
    </section>
  );
}

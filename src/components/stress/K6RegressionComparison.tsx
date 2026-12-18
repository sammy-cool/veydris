"use client";

import { useState } from "react";
import { CaptureReviewEvidence } from "@/components/stress/EngineeringReview";
import { regressionReviewStatus } from "@/lib/stress/engineeringReview";
import { Button } from "@/components/ui/Button";
import { MAX_K6_SUMMARY_BYTES, parseK6Summary, type ImportedK6Summary } from "@/lib/stress/k6Summary";
import { comparePerformance, type ComparisonBudget } from "@/lib/stress/performanceComparison";
import { evaluateLaunch, planLaunch, type LaunchPlan } from "@/lib/stress/launchReadiness";

const fields = [
  ["latencyIncreaseMs", "Maximum P95 increase (ms)"],
  ["throughputLossRps", "Maximum throughput decrease (requests/s)"],
  ["httpFailureIncreasePp", "Maximum HTTP failure increase (percentage points)"],
  ["checkFailureIncreasePp", "Maximum application check failure increase (percentage points)"],
] as const;

function numeric(value: string) {
  return value.trim() ? Number(value) : Number.NaN;
}

function format(value: number) {
  return value.toLocaleString(undefined, { maximumSignificantDigits: 8 });
}

function label(verdict: string | undefined) {
  if (verdict === "WITHIN_BUDGET") return "Observed changes within regression budgets";
  if (verdict === "BUDGET_EXCEEDED") return "One or more regression budgets exceeded";
  return "Comparison incomplete";
}

function candidateLabel(verdict: string | undefined) {
  if (verdict === "MET_FOR_RUN") return "Criteria met for this observation";
  if (verdict === "NOT_MET") return "Criteria not met";
  return "Evidence incomplete";
}

export function K6RegressionComparison({ candidate, candidateScope, plan, candidateReviewed }: Readonly<{
  candidate: ImportedK6Summary; candidateScope: string; plan: LaunchPlan; candidateReviewed: boolean;
}>) {
  const [baseline, setBaseline] = useState<ImportedK6Summary | null>(null);
  const [baselineScope, setBaselineScope] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [values, setValues] = useState({ latencyIncreaseMs: "0", throughputLossRps: "0", httpFailureIncreasePp: "0", checkFailureIncreasePp: "0" });
  const signature = JSON.stringify([baselineScope, candidateScope, plan]);
  const comparable = candidateReviewed && confirmation === signature;
  const budget: ComparisonBudget = { latencyIncreaseMs: numeric(values.latencyIncreaseMs), throughputLossRps: numeric(values.throughputLossRps), httpFailureIncreasePp: numeric(values.httpFailureIncreasePp), checkFailureIncreasePp: numeric(values.checkFailureIncreasePp) };
  const result = baseline ? comparePerformance({ baseline, candidate, baselineScope, candidateScope, minimumDurationSec: planLaunch(plan) ? plan.minimumDurationSec : Number.NaN, comparable, budget }) : null;
  const candidateDecision = evaluateLaunch(plan, { ...candidate.observation, source: candidateScope, representative: candidateReviewed });
  const baselineDecision = baseline ? evaluateLaunch(plan, { ...baseline.observation, source: baselineScope, representative: comparable }) : null;

  async function importBaseline(file: File) {
    setBaseline(null);
    setBaselineScope("");
    setConfirmation("");
    setError("");
    setLoading(true);
    try {
      if (file.size > MAX_K6_SUMMARY_BYTES) throw new Error("Summary exceeds the 1 MiB import limit.");
      setBaseline(parseK6Summary(await file.text()));
    } catch (cause) {
      setError(cause instanceof SyntaxError ? "The baseline file is not valid JSON." : String(cause));
    } finally {
      setLoading(false);
    }
  }

  function exportComparison() {
    if (!baseline || !result || result.verdict === "INCOMPLETE") return;
    const evidence = { schema: "veydris.k6-comparison.v1", provenance: "USER_IMPORTED_UNVERIFIED_SUMMARIES", evaluatedAt: new Date().toISOString(), baseline, candidate, baselineScope, candidateScope, plan, comparable, budget, result, baselineDecision, candidateDecision };
    const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "veydris-k6-comparison.json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <section aria-label="Compare performance observations" className="space-y-4 border-t border-navy-800 pt-4 text-sm text-slate-200">
      <h4 className="font-semibold text-white">Compare with a previous deployment</h4>
      <p className="text-slate-400">Use the report above as the candidate. Compare an earlier authorized run under equivalent conditions. Files remain in this browser; no traffic is generated.</p>
      <label className="flex flex-col gap-2">Previous k6 summary JSON (up to 1 MiB)
        <input type="file" accept=".json,application/json" disabled={loading} className="block min-h-11 w-full min-w-0 rounded-lg border border-navy-700 p-2 focus-visible:ring-2 focus-visible:ring-brand-400" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void importBaseline(file);
        }} />
      </label>
      {loading && <p role="status">Reading baseline…</p>}
      {error && <p role="alert" className="break-words text-rose-300">{error}</p>}
      {baseline && <>
        <p className="break-words text-slate-400">Baseline: k6 {baseline.k6Version} · {baseline.execution} · generated {baseline.generatedAt} · {format(baseline.observation.durationSec)} seconds · {format(baseline.observation.completed)} HTTP attempts.</p>
        <label className="flex flex-col gap-1">Baseline revision and tested scope (distinct from candidate; no credentials)
          <input value={baselineScope} maxLength={300} onChange={(event) => { setBaselineScope(event.target.value); setConfirmation(""); }} className="min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
        </label>
        <label className="flex min-h-11 items-start gap-2"><input type="checkbox" className="mt-1" disabled={!candidateReviewed} checked={comparable} onChange={(event) => setConfirmation(event.target.checked ? signature : "")} />I compared the original reports and confirmed equivalent workload, offered demand, test script and checks, infrastructure, generator location, measurement window and response classification, apart from the intended revision change.</label>
        {!candidateReviewed && <p className="text-slate-400">Confirm the candidate scope and launch plan above first.</p>}
        <fieldset className="space-y-2"><legend className="font-semibold text-white">Regression budgets</legend>
          <p className="text-slate-400">Zero is a strict starting policy, not an industry standard. Choose tolerances appropriate to your repeated measurements. A percentage point (pp) is an absolute difference between percentages.</p>
          <div className="grid gap-3 sm:grid-cols-2">{fields.map(([key, fieldLabel]) => <label key={key} className="flex min-w-0 flex-col gap-1">{fieldLabel}<input type="number" min="0" step="any" value={values[key]} onChange={(event) => setValues((old) => ({ ...old, [key]: event.target.value }))} className="min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" /></label>)}</div>
        </fieldset>
        {result && <div className="space-y-3 rounded-lg border border-navy-700 p-3">
          <p role="status" className="font-semibold text-white">{label(result.verdict)}</p>
          {result.reasons.length > 0 && <ul className="list-disc space-y-1 pl-5 text-slate-300">{result.reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>}
          {result.rows.map((row) => <div key={row.name} className="space-y-1 border-t border-navy-800 pt-3"><p className="font-medium text-white">{row.name} · {row.passed ? "Within budget" : "Budget exceeded"}</p><dl className="grid grid-cols-2 gap-2 sm:grid-cols-4"><div><dt>Baseline</dt><dd>{format(row.baseline)} {row.unit === "pp" ? "%" : row.unit}</dd></div><div><dt>Candidate</dt><dd>{format(row.candidate)} {row.unit === "pp" ? "%" : row.unit}</dd></div><div><dt>Change</dt><dd>{format(row.change)} {row.unit}</dd></div><div><dt>Allowed worsening</dt><dd>{format(row.allowedWorsening)} {row.unit}</dd></div></dl></div>)}
          <p>Baseline launch objectives: <strong>{candidateLabel(baselineDecision?.verdict)}</strong></p>
          <p>Candidate launch objectives: <strong>{candidateLabel(candidateDecision?.verdict)}</strong></p>
          <p className="text-slate-400">A within-budget comparison is not proof of improvement, maximum capacity, statistical significance or release readiness. Repeat equivalent runs and investigate variation.</p>
          <Button type="button" variant="outline" disabled={result.verdict === "INCOMPLETE"} className="h-auto min-h-11 whitespace-normal" onClick={exportComparison}>Export comparison (JSON)</Button>
          <CaptureReviewEvidence item={{ area: "regression", sourceScope: candidateScope, status: regressionReviewStatus(result.verdict, candidateDecision?.verdict), explanation: `${label(result.verdict)}. Candidate: ${candidateLabel(candidateDecision?.verdict)}.`, evidence: { baseline, candidate, baselineScope, candidateScope, plan, comparable, budget, result, baselineDecision, candidateDecision } }} />
        </div>}
        <Button type="button" variant="ghost" onClick={() => { setBaseline(null); setBaselineScope(""); setConfirmation(""); }}>Remove baseline</Button>
      </>}
    </section>
  );
}

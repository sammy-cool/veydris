"use client";

import { useState } from "react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { LaunchScenarioAssessment } from "@/components/stress/LaunchScenarioAssessment";
import { K6EvidenceImport } from "@/components/stress/K6EvidenceImport";
import { K6TimelineReview } from "@/components/stress/K6TimelineReview";
import { EngineeringReview } from "@/components/stress/EngineeringReview";
import { Button } from "@/components/ui/Button";
import { evaluateLaunch, manualObservationSignature, planLaunch, reviewedManualObservation, type LaunchPlan, type RunObservation } from "@/lib/stress/launchReadiness";

const demandFields = [
  ["peakVisitsPerMinute", "Peak visits / minute", "Forecast or analytics at the busiest period."],
  ["requestsPerVisit", "In-scope requests / visit", "Average requests from your user journey; include only services in scope."],
  ["headroomMultiplier", "Demand multiplier", "Your planning assumption, not a measured capacity."],
  ["p95LimitMs", "P95 latency limit (ms)", "Your acceptable 95th-percentile request latency."],
  ["successTargetPct", "Success target (%)", "Minimum successful request percentage; review application checks separately."],
  ["minimumDurationSec", "Required observation (seconds)", "Choose a window appropriate to your scenario."],
] as const;
const runFields = [
  ["durationSec", "Observed duration (seconds)", "Same measurement window for all counts."],
  ["completed", "Completed request attempts", "All completed attempts, including recorded errors."],
  ["failed", "Failed attempts", "Subset of completed attempts; use a consistent success definition."],
  ["p95Ms", "Reported P95 (ms)", "Copy from the original test report; do not estimate."],
] as const;

function numberFromInput(value: string): number {
  return value.trim() === "" ? Number.NaN : Number(value);
}

function NumericField({ label, hint, value, onChange }: Readonly<{
  label: string; hint: string; value: string; onChange: (value: string) => void;
}>) {
  return (
    <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">
      <span>{label}</span>
      <input type="number" min="0" step="any" value={value} onChange={(event) => onChange(event.target.value)}
        className="min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
      <span className="text-xs text-slate-400">{hint}</span>
    </label>
  );
}

function format(value: number) {
  return value.toLocaleString(undefined, { maximumSignificantDigits: 6 });
}

function verdictLabel(verdict: string) {
  if (verdict === "MET_FOR_RUN") return "Criteria met for this observation";
  if (verdict === "NOT_MET") return "Criteria not met";
  return "Evidence incomplete";
}

function checkLabel(passed: boolean | null) {
  if (passed === null) return "Unknown";
  return passed ? "Met" : "Not met";
}

export function LaunchReadinessPlanner() {
  const [planInput, setPlanInput] = useState({ peakVisitsPerMinute: "", requestsPerVisit: "", headroomMultiplier: "1.5", p95LimitMs: "500", successTargetPct: "99.9", minimumDurationSec: "" });
  const [runInput, setRunInput] = useState({ durationSec: "", completed: "", failed: "", p95Ms: "" });
  const [source, setSource] = useState("");
  const [droppedWork, setDroppedWork] = useState<RunObservation["droppedWork"]>("unknown");
  const [businessChecks, setBusinessChecks] = useState<NonNullable<RunObservation["businessChecks"]>>("unknown");
  const [confirmation, setConfirmation] = useState("");
  const plan: LaunchPlan = {
    peakVisitsPerMinute: numberFromInput(planInput.peakVisitsPerMinute), requestsPerVisit: numberFromInput(planInput.requestsPerVisit),
    headroomMultiplier: numberFromInput(planInput.headroomMultiplier), p95LimitMs: numberFromInput(planInput.p95LimitMs),
    successTargetPct: numberFromInput(planInput.successTargetPct), minimumDurationSec: numberFromInput(planInput.minimumDurationSec),
  };
  const observation: Omit<RunObservation, "representative"> = { source, durationSec: numberFromInput(runInput.durationSec), completed: numberFromInput(runInput.completed),
    failed: numberFromInput(runInput.failed), p95Ms: numberFromInput(runInput.p95Ms), droppedWork, businessChecks };
  const run = reviewedManualObservation(plan, observation, confirmation);
  const demand = planLaunch(plan);
  const result = evaluateLaunch(plan, run);

  function exportEvidence() {
    if (!result) return;
    const evidence = { schema: "veydris.launch-readiness.v1", provenance: "USER_SUPPLIED_OBSERVATION", evaluatedAt: new Date().toISOString(), plan, run, result };
    const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "veydris-launch-readiness.json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <Card>
      <CardHeader><div><CardTitle>Launch readiness planner</CardTitle><p className="mt-1 text-sm text-slate-400">Turn expected demand and actual test observations into explicit acceptance criteria. No network traffic is generated here.</p></div></CardHeader>
      <CardContent className="space-y-6 p-4 sm:p-5">
        <EngineeringReview plan={plan}>
        <section aria-label="Demand assumptions" className="space-y-3">
          <h3 className="font-semibold text-white">1. Define what launch success means</h3>
          <p className="text-sm text-slate-400">The prefilled multiplier and thresholds are editable examples, not industry requirements.</p>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {demandFields.map(([key, label, hint]) => <NumericField key={key} label={label} hint={hint} value={planInput[key]} onChange={(value) => { setConfirmation(""); setPlanInput((old) => ({ ...old, [key]: value })); }} />)}
          </div>
          {demand ? <div className="rounded-lg border border-navy-700 p-4 text-sm text-slate-200"><strong>Forecast peak: {format(demand.peakRps)} requests/s</strong><p>Planning target with headroom: {format(demand.designRps)} requests/s.</p><p className="mt-1 text-xs text-slate-400">Formula: visits/minute × requests/visit ÷ 60 × multiplier. This is demand, not proven server capacity.</p></div> : <p className="text-sm text-slate-400">Enter positive demand, latency and duration, a multiplier of at least 1, and success target up to 100%.</p>}
        </section>
        <K6EvidenceImport plan={plan} />
        <section aria-label="Measured observations" className="space-y-3 border-t border-navy-800 pt-5">
          <h3 className="font-semibold text-white">3. Enter an authorized test observation manually</h3>
          <p className="text-sm text-slate-400">Use a report from your approved staging test or monitoring tool. Keep separate reports for normal traffic, expected peak, short bursts, prolonged load and recovery. Do not include credentials or private report URLs.</p>
          <label className="flex flex-col gap-1 text-sm text-slate-200">Evidence reference (tool, scenario, revision, environment and date)
            <input value={source} onChange={(event) => { setConfirmation(""); setSource(event.target.value); }} maxLength={300} className="min-h-11 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
          </label>
          <div className="grid gap-4 sm:grid-cols-2">{runFields.map(([key, label, hint]) => <NumericField key={key} label={label} hint={hint} value={runInput[key]} onChange={(value) => { setConfirmation(""); setRunInput((old) => ({ ...old, [key]: value })); }} />)}</div>
          <fieldset className="space-y-2 text-sm text-slate-200"><legend>Did the test generator drop or fail to start any scheduled work?</legend>
            {([ ["unknown", "Unknown / not reported"], ["none", "No, checked the report"], ["some", "Yes"] ] as const).map(([value, label]) => <label key={value} className="flex min-h-11 items-center gap-2"><input type="radio" name="launch-dropped-work" checked={droppedWork === value} onChange={() => { setConfirmation(""); setDroppedWork(value); }} />{label}</label>)}
          </fieldset>
          <label className="flex flex-col gap-1 text-sm text-slate-200">Application-level checks (from the original report)
            <select className="min-h-11 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" value={businessChecks} onChange={(event) => { setConfirmation(""); setBusinessChecks(event.target.value as NonNullable<RunObservation["businessChecks"]>); }}>
              <option value="unknown">Unknown / not reported</option><option value="passed">All reported checks passed</option><option value="failed">One or more checks failed</option>
            </select>
          </label>
          <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" disabled={!result} checked={run.representative} onChange={(event) => setConfirmation(event.target.checked ? manualObservationSignature(plan, observation) : "")} />I reviewed the workload, metric scope, application checks, tested revision and environment against this plan.</label>
          <p className="text-xs text-slate-400">Editing any demand or observation input clears this acknowledgement.</p>
        </section>
        <section aria-label="Readiness decision" className="space-y-3 border-t border-navy-800 pt-5">
          <h3 className="font-semibold text-white">4. Evaluate the manual evidence</h3>
          {result ? <>
            <p className="text-lg font-semibold text-white">{verdictLabel(result.verdict)}</p>
            <p className="text-sm text-slate-300">Completed: {format(result.throughput)} requests/s · Success: {format(result.successPct)}% · P95: {format(run.p95Ms)} ms</p>
            <ul className="divide-y divide-navy-800">{result.checks.map((check) => <li key={check.name} className="py-3 text-sm"><div className="flex flex-wrap justify-between gap-2"><span className="text-slate-200">{check.name}</span><strong className={check.passed === true ? "text-emerald-400" : "text-amber-300"}>{checkLabel(check.passed)}</strong></div>{check.passed !== true && <p className="mt-1 text-slate-400">{check.next}</p>}</li>)}</ul>
            <Button type="button" variant="outline" onClick={exportEvidence}>Export observation and decision (JSON)</Button>
          </> : <p className="text-sm text-slate-400">Waiting for valid observations. Completed attempts must be positive whole numbers; failures cannot exceed completed attempts.</p>}
          <p className="text-xs text-slate-400">Results update as inputs change. Evidence is user-supplied, not independently verified; passing one observation does not prove maximum capacity, production readiness or future availability. HTTP request latency is not browser experience.</p>
          <p className="text-xs text-slate-400">References: <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/using-k6/thresholds/">k6 thresholds</a> · <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/testing-guides/load-testing-websites/">Website load testing</a> · <a className="text-brand-300 underline" href="https://sre.google/workbook/alerting-on-slos/">Google SRE on SLOs</a>.</p>
        </section>
        <LaunchScenarioAssessment plan={plan} />
        <K6TimelineReview plan={plan} />
        </EngineeringReview>
      </CardContent>
    </Card>
  );
}

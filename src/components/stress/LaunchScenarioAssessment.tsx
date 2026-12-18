"use client";

import { useState } from "react";
import { CaptureReviewEvidence } from "@/components/stress/EngineeringReview";
import { scenarioReviewStatus } from "@/lib/stress/engineeringReview";
import { Button } from "@/components/ui/Button";
import { evaluateScenarioAssessment, LAUNCH_SCENARIOS, planLaunch, type LaunchPlan, type LaunchScenario, type ScenarioEvidence, type ScenarioEvidenceSet } from "@/lib/stress/launchReadiness";
import { MAX_K6_SUMMARY_BYTES, parseK6Summary } from "@/lib/stress/k6Summary";

const descriptions: Record<LaunchScenario, { title: string; hint: string }> = {
  baseline: { title: "Normal traffic", hint: "Typical user journeys at ordinary demand." },
  peak: { title: "Expected peak", hint: "The forecast peak plus the headroom in your launch plan." },
  burst: { title: "Burst", hint: "An isolated elevated-demand observation above planned peak; retain the time-series separately." },
  endurance: { title: "Endurance", hint: "Sustained representative demand over a longer window than peak. Aggregate metrics cannot prove absence of degradation." },
  recovery: { title: "Post-load observation", hint: "A separate window after burst or endurance; identify the preceding run and recovery window in the reference. This does not measure recovery time." },
};

interface ScenarioDraft extends Omit<ScenarioEvidence, "minimumRps" | "minimumDurationSec" | "reviewed"> {
  rps: string;
  duration: string;
  confirmation: string;
}

function emptyDraft(): ScenarioDraft {
  return { rps: "", duration: "", reference: "", summary: null, confirmation: "" };
}

function numeric(value: string) {
  return value.trim() ? Number(value) : Number.NaN;
}

function format(value: number) {
  return value.toLocaleString(undefined, { maximumSignificantDigits: 7 });
}

function statusLabel(verdict: string) {
  if (verdict === "MET_FOR_RUN" || verdict === "MET_FOR_SCENARIOS") return "Observed criteria met";
  if (verdict === "NOT_MET") return "Criteria not met";
  return "Evidence incomplete";
}

function signature(plan: LaunchPlan, scope: string, draft: ScenarioDraft) {
  return JSON.stringify([plan, scope, draft.rps, draft.duration, draft.reference, draft.summary]);
}

function toEvidence(plan: LaunchPlan, scope: string, draft: ScenarioDraft): ScenarioEvidence {
  return { minimumRps: numeric(draft.rps), minimumDurationSec: numeric(draft.duration), reference: draft.reference,
    summary: draft.summary, reviewed: draft.confirmation === signature(plan, scope, draft) };
}

function TargetFields({ scenario, plan, draft, update }: Readonly<{
  scenario: LaunchScenario; plan: LaunchPlan; draft: ScenarioDraft; update: (changes: Partial<ScenarioDraft>) => void;
}>) {
  if (scenario === "peak") {
    const demand = planLaunch(plan);
    return <p className="text-sm text-slate-300">Peak target: {demand ? `${format(demand.designRps)} requests/s for at least ${format(plan.minimumDurationSec)} seconds` : "complete the launch plan above"}.</p>;
  }
  return <div className="grid gap-3 sm:grid-cols-2">
    <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">Minimum completed requests/s
      <input type="number" min="0" step="any" value={draft.rps} onChange={(event) => update({ rps: event.target.value })} className="min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
    </label>
    <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">Minimum observation (seconds)
      <input type="number" min="0" step="any" value={draft.duration} onChange={(event) => update({ duration: event.target.value })} className="min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
    </label>
  </div>;
}

type ScenarioResult = ReturnType<typeof evaluateScenarioAssessment>["scenarios"][number];

function ScenarioFindings({ row }: Readonly<{ row: ScenarioResult }>) {
  return <div className="space-y-2 text-sm">
    {row.result && <p className="text-slate-200">Measured: {format(row.result.throughput)} requests/s · HTTP success {format(row.result.successPct)}%</p>}
    <ul className="space-y-1 text-slate-300">
      {row.reasons.map((reason) => <li key={reason}>{reason}</li>)}
      {row.result?.checks.filter((check) => check.passed !== true).map((check) => <li key={check.name}>{check.name}: {check.passed === null ? "Unknown" : "Not met"}. {check.next}</li>)}
    </ul>
  </div>;
}

function ScenarioRow({ row, draft, plan, scope, update }: Readonly<{
  row: ScenarioResult; draft: ScenarioDraft; plan: LaunchPlan; scope: string; update: (changes: Partial<ScenarioDraft>) => void;
}>) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const description = descriptions[row.scenario];
  const reviewed = draft.confirmation === signature(plan, scope, draft);

  async function readReport(file: File) {
    setLoading(true);
    setError("");
    update({ summary: null, reference: "" });
    try {
      if (file.size > MAX_K6_SUMMARY_BYTES) throw new Error("Summary exceeds the 1 MiB import limit.");
      update({ summary: parseK6Summary(await file.text()) });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to read this summary.");
    } finally {
      setLoading(false);
    }
  }

  return <details className="rounded-lg border border-navy-700 p-3 sm:p-4">
    <summary className="min-h-11 cursor-pointer text-sm text-white focus-visible:ring-2 focus-visible:ring-brand-400">
      <span className="font-semibold">{description.title}</span><span className="ml-2 text-slate-300">— {statusLabel(row.verdict)}</span>
    </summary>
    <div className="space-y-3 pt-2">
      <p className="text-sm text-slate-400">{description.hint}</p>
      <TargetFields scenario={row.scenario} plan={plan} draft={draft} update={update} />
      <label className="flex min-w-0 flex-col gap-1 text-sm text-slate-200">{description.title} k6 summary (JSON, up to 1 MiB)
        <input type="file" accept=".json,application/json" disabled={loading} className="block min-h-11 w-full min-w-0 rounded-lg border border-navy-700 p-2 focus-visible:ring-2 focus-visible:ring-brand-400" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void readReport(file);
        }} />
      </label>
      {loading && <p role="status" className="text-sm text-slate-300">Reading summary…</p>}
      {error && <p role="alert" className="break-words text-sm text-rose-300">{error}</p>}
      {draft.summary && <>
        <p className="break-words text-sm text-slate-300">k6 {draft.summary.k6Version} · {draft.summary.execution} · {draft.summary.generatedAt} (report generated) · P95 {format(draft.summary.observation.p95Ms)} ms · {format(draft.summary.observation.durationSec)} s</p>
        <label className="flex flex-col gap-1 text-sm text-slate-200">Original report and workload reference
          <input value={draft.reference} maxLength={300} onChange={(event) => update({ reference: event.target.value })} className="min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
        </label>
        <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" checked={reviewed} onChange={(event) => update({ confirmation: event.target.checked ? signature(plan, scope, draft) : "" })} />I reviewed the original report, workload profile, generator location, measurement window and application checks against this release and scenario. For post-load evidence I also checked the preceding run.</label>
        <Button type="button" variant="ghost" className="h-auto min-h-11 whitespace-normal" onClick={() => update({ summary: null, reference: "" })}>Remove this report</Button>
      </>}
      <ScenarioFindings row={row} />
    </div>
  </details>;
}

function downloadAssessment(evidence: object) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "veydris-scenario-assessment.json";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function LaunchScenarioAssessment({ plan }: Readonly<{ plan: LaunchPlan }>) {
  const [scope, setScope] = useState("");
  const [drafts, setDrafts] = useState<Record<LaunchScenario, ScenarioDraft>>(() => ({ baseline: emptyDraft(), peak: emptyDraft(), burst: emptyDraft(), endurance: emptyDraft(), recovery: emptyDraft() }));
  const evidence: ScenarioEvidenceSet = { baseline: toEvidence(plan, scope, drafts.baseline), peak: toEvidence(plan, scope, drafts.peak), burst: toEvidence(plan, scope, drafts.burst), endurance: toEvidence(plan, scope, drafts.endurance), recovery: toEvidence(plan, scope, drafts.recovery) };
  const result = evaluateScenarioAssessment(plan, scope, evidence);

  function updateScenario(scenario: LaunchScenario, changes: Partial<ScenarioDraft>) {
    setDrafts((old) => ({ ...old, [scenario]: { ...old[scenario], confirmation: "", ...changes } }));
  }

  function changeScope(value: string) {
    setScope(value);
    setDrafts((old) => {
      const next = { ...old };
      for (const scenario of LAUNCH_SCENARIOS) next[scenario] = { ...old[scenario], confirmation: "" };
      return next;
    });
  }

  return <section aria-label="Multi-scenario launch assessment" className="space-y-4 border-t border-navy-800 pt-5">
    <h3 className="font-semibold text-white">5. Review a complete set of launch observations (optional)</h3>
    <p className="text-sm text-slate-400">Use separate summaries from authorized tests of the same release. All five observations are required for this review policy. Shared P95 and HTTP success objectives come from the launch plan. Choose the other targets for your application; none are universal standards. Start with small approved tests before elevated demand.</p>
    <label className="flex flex-col gap-1 text-sm text-slate-200">Release scope (revision, environment and user journeys)
      <input value={scope} maxLength={300} onChange={(event) => changeScope(event.target.value)} className="min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400" />
    </label>
    <div aria-live="polite" className="space-y-1 rounded-lg border border-navy-700 p-3 text-sm text-slate-200">
      <p className="font-semibold text-white">{statusLabel(result.verdict)}</p>
      <p>{result.met} of {LAUNCH_SCENARIOS.length} met · {result.failed} not met · {result.incomplete} incomplete</p>
    </div>
    {result.scenarios.map((row) => <ScenarioRow key={row.scenario} row={row} draft={drafts[row.scenario]} plan={plan} scope={scope} update={(changes) => updateScenario(row.scenario, changes)} />)}
    <Button type="button" variant="outline" className="h-auto min-h-11 whitespace-normal text-left" onClick={() => downloadAssessment({ schema: "veydris.scenario-assessment.v1", provenance: "USER_IMPORTED_UNVERIFIED_SUMMARIES", evaluatedAt: new Date().toISOString(), scope, plan, evidence, result })}>Export scenario assessment (JSON)</Button>
    <CaptureReviewEvidence item={{ area: "scenarios", sourceScope: scope, status: scenarioReviewStatus(result.verdict), explanation: `${result.met} met; ${result.failed} not met; ${result.incomplete} incomplete.`, evidence: { plan, evidence, result } }} />
    <p className="text-xs text-slate-400">Files stay in this browser. No traffic is generated. No pooled percentiles, recovery-time estimate, proven capacity or release approval. Original reports and time-series must be retained separately. Missing numeric input exports as null. See <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/testing-guides/api-load-testing/">k6 test types</a> and <a className="text-brand-300 underline" href="https://grafana.com/docs/k6/latest/using-k6/thresholds/">thresholds</a>.</p>
  </section>;
}

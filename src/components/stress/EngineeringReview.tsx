"use client";

import { createContext, useContext, useState, type ReactNode } from "react";
import { planLaunch, type LaunchPlan } from "@/lib/stress/launchReadiness";
import { Button } from "@/components/ui/Button";
import { evaluateEngineeringReview, reviewSignature, type ReviewArea, type ReviewSnapshot, type ReviewSnapshots, type ReviewStatus } from "@/lib/stress/engineeringReview";

const labels: Record<ReviewArea, string> = { scenarios: "Launch observations", regression: "Deployment regression", infrastructure: "Infrastructure observations", security: "Security review (manual)" };
const statusLabels: Record<ReviewStatus, string> = { met: "Selected criteria met", blocked: "Needs investigation", incomplete: "Evidence incomplete" };
const verdictLabels = { BLOCKERS_RECORDED: "Unresolved review blockers", INCOMPLETE: "Review incomplete", REVIEW_RECORDED: "Selected review recorded" } as const;
const fieldClass = "min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-white focus-visible:ring-2 focus-visible:ring-brand-400";
type Capture = Omit<ReviewSnapshot, "releaseScope" | "capturedAt" | "policyKey">;
const ReviewContext = createContext<{ scope: string; capture: (item: Capture) => void; snapshots: ReviewSnapshots } | null>(null);

/** Explicitly capture the currently displayed observation. This is not a live subscription. */
export function CaptureReviewEvidence({ item }: Readonly<{ item: Capture }>) {
  const review = useContext(ReviewContext);
  if (!review) return null;
  const scope = review.scope.trim();
  const eligible = !!scope && item.sourceScope.trim() === scope;
  const captured = review.snapshots[item.area];
  return <div className="space-y-1">
    <Button type="button" variant="outline" className="h-auto min-h-11 whitespace-normal" disabled={!eligible} onClick={() => review.capture(item)}>Capture {labels[item.area].toLowerCase()} for engineering review</Button>
    <p className="break-words text-xs text-slate-400">{eligible ? `Review scope: ${scope}. Captures this result only; recapture after changes.` : "Set the engineering review scope above and match the tested scope."}</p>
    {captured && <p role="status" className="text-xs text-slate-300">Last snapshot: {captured.capturedAt} (UTC). Not automatically updated.</p>}
  </div>;
}

function SecurityReview({ scope, capture }: Readonly<{ scope: string; capture: (item: Capture) => void }>) {
  const [reference, setReference] = useState("");
  const [status, setStatus] = useState<ReviewStatus>("incomplete");
  const [reviewed, setReviewed] = useState(false);
  const eligible = !!scope.trim() && !!reference.trim() && reviewed;
  return <fieldset className="space-y-3 border-t border-navy-800 pt-3">
    <legend className="font-medium text-white">Security disposition</legend>
    <p className="text-xs text-slate-400">Review authorized scan findings, unresolved vulnerabilities, scope and remediation evidence in the dashboard or your approved security tools. This does not fetch or verify findings. Do not enter secrets.</p>
    <label className="flex flex-col gap-1 text-sm text-slate-200">Security report and review reference<input className={fieldClass} maxLength={300} value={reference} onChange={(event) => { setReference(event.target.value); setReviewed(false); }} /></label>
    <label className="flex flex-col gap-1 text-sm text-slate-200">Reviewer disposition<select className={fieldClass} value={status} onChange={(event) => { setStatus(event.target.value as ReviewStatus); setReviewed(false); }}>
      <option value="incomplete">Not enough evidence / review pending</option><option value="blocked">Unresolved release-blocking issues identified</option><option value="met">No blockers identified in reviewed scope</option>
    </select></label>
    <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} />I reviewed the report for this revision, environment and scope, including open findings and limitations.</label>
    <Button type="button" variant="outline" disabled={!eligible} onClick={() => capture({ area: "security", sourceScope: scope.trim(), status, explanation: status === "met" ? "Reviewer reports no release-blocking issues in the reviewed scope; not a security guarantee." : statusLabels[status], evidence: { reference: reference.trim(), provenance: "USER_ATTESTED_SECURITY_DISPOSITION" } })}>Capture security disposition</Button>
  </fieldset>;
}

function exportReview(scope: string, snapshots: ReviewSnapshots, result: ReturnType<typeof evaluateEngineeringReview>) {
  const evidence = { schema: "veydris.engineering-review.v1", provenance: "LOCAL_REVIEW_OF_USER_SUPPLIED_EVIDENCE", exportedAt: new Date().toISOString(), scope: scope.trim(), snapshots, result, limitation: "Not an authenticated report, release authorization, capacity or security certification." };
  const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "veydris-engineering-review.json";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function EngineeringReview({ children, plan }: Readonly<{ children: ReactNode; plan: LaunchPlan }>) {
  const [scope, setScope] = useState("");
  const [snapshots, setSnapshots] = useState<ReviewSnapshots>({});
  const [confirmation, setConfirmation] = useState("");
  const policyKey = JSON.stringify(plan);
  const result = evaluateEngineeringReview(scope, snapshots, confirmation, policyKey);
  function capture(item: Capture) {
    if (!scope.trim() || item.sourceScope.trim() !== scope.trim()) return;
    const snapshot = { ...item, releaseScope: scope.trim(), policyKey, capturedAt: new Date().toISOString() };
    setSnapshots((old) => ({ ...old, [item.area]: snapshot }));
    setConfirmation("");
  }
  function remove(area: ReviewArea) {
    setSnapshots((old) => { const next = { ...old }; delete next[area]; return next; });
    setConfirmation("");
  }
  return <ReviewContext.Provider value={{ scope, capture, snapshots }}>
    <section aria-label="Engineering release review" className="space-y-4 rounded-lg border border-navy-700 p-4">
      <h3 className="font-semibold text-white">Review scope</h3>
      <p className="text-sm text-slate-400">Collect selected results from the tools below for one revision, environment and workload. Captures are historical snapshots, not live status; replace them after changing assumptions or reports. Keep original evidence separately. Changing the release scope clears all captured snapshots.</p>
      <label className="flex flex-col gap-1 text-sm text-slate-200">Release scope (use the same label in scenario, candidate and infrastructure reviews)<input className={fieldClass} maxLength={300} value={scope} onChange={(event) => { setScope(event.target.value); setSnapshots({}); setConfirmation(""); }} /></label>
      <a href="#engineering-review-decision" className="inline-flex min-h-11 items-center text-sm text-brand-300 underline focus-visible:ring-2 focus-visible:ring-brand-400">Go to captured review and export</a>
    </section>
    {children}
    <section id="engineering-review-decision" aria-label="Engineering review decision" className="space-y-4 rounded-lg border border-navy-700 p-4 scroll-mt-24">
      <h3 className="font-semibold text-white">Engineering review & export</h3>
      <p className="text-sm text-slate-400">Review the captured snapshots below. Re-capture after changing reports or local limits; snapshots do not update automatically.</p>
      <SecurityReview key={scope} scope={scope} capture={capture} />
      <div aria-live="polite" className="space-y-2 border-t border-navy-800 pt-3"><p className="font-semibold text-white">{verdictLabels[result.verdict]}</p>
        {result.rows.map((row) => <div key={row.area} className="space-y-1 border-b border-navy-800 pb-3 text-sm text-slate-300"><div className="flex flex-wrap justify-between gap-2"><strong className="text-white">{labels[row.area]}</strong><span>{statusLabels[row.status]}</span></div><p>{row.explanation}</p>{snapshots[row.area] && <><p className="break-words text-xs text-slate-400">Source: {snapshots[row.area]?.sourceScope} · Captured {snapshots[row.area]?.capturedAt}</p><Button type="button" variant="ghost" onClick={() => remove(row.area)}>Remove {labels[row.area].toLowerCase()} snapshot</Button></>}</div>)}
      </div>
      <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" checked={result.confirmed} disabled={!planLaunch(plan) || !scope.trim() || result.rows.some((row) => row.status === "incomplete")} onChange={(event) => setConfirmation(event.target.checked ? reviewSignature(scope, snapshots, policyKey) : "")} />I checked that these captured reports use the same release scope and current objectives, including infrastructure query scope, and reviewed all limitations. I understand this is not release approval.</label>
      <Button type="button" variant="outline" disabled={!scope.trim()} onClick={() => exportReview(scope, snapshots, result)}>Export review packet (JSON)</Button>
      <p className="text-xs text-slate-400">Local browser state only; export before leaving. A recorded review does not establish security, capacity or production readiness. References: <a className="text-brand-300 underline" href="https://asvs.owasp.org/">OWASP ASVS</a> · <a className="text-brand-300 underline" href="https://sre.google/workbook/canarying-releases/">Google SRE release evaluation</a>.</p>
    </section>
  </ReviewContext.Provider>;
}

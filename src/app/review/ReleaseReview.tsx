"use client";

import type { ReviewContext } from "@/lib/stress/localReview";
import { useId, useRef, useState } from "react";
import { LocalLaunchCheck } from "@/components/stress/LocalLaunchCheck";
import { copyTextToClipboard } from "@/lib/utils";
import { assess, goals, measuredBuildLabel, releaseReviewMarkdown, review, type Goal, type Outcome, type Run } from "@/lib/stress/localReview";

const instructions = {
  launch: "Start with the page a visitor needs most. If you used a site builder, export and run the app locally first.",
  change: "Measure the original build first. Then run the same check after your change. Verify the old behavior still works.",
  speed: "Measure the last fast version and the slow version on the same machine. Use the same route and data. Compare timings with your server logs.",
};
const field = "mt-1 block w-full rounded-lg border border-slate-600 bg-navy-950 p-3 text-base text-white";
const panel = "space-y-4 rounded-xl border border-navy-700 bg-navy-900 p-5 text-sm leading-6 text-slate-200";
const next = [
  ["Check the changed source file", "/dashboard/code-analysis"],
  ["Review package versions", "/dashboard/supply-chain"],
  ["Compare staging demand and real measurements", "/dashboard/stress-test"],
  ["Review saved workspace findings", "/dashboard/reports"],
];

export function ReleaseReview({ context }: Readonly<{context?: ReviewContext}>) {
  const [goal, setGoal] = useState<Goal>("launch");
  const [limit, setLimit] = useState("");
  const [baseline, setBaseline] = useState<Run>();
  const [current, setCurrent] = useState<Run>();
  const [error, setError] = useState("");
  const [matched, setMatched] = useState(false);
  const [journey, setJourney] = useState("");
  const [observation, setObservation] = useState("");
  const [outcome, setOutcome] = useState<Outcome>("unknown");
  const [clipboard, setClipboard] = useState<{ text: string; copied: boolean }>();
  const markdownId = useId();
  const revision = useRef(0);
  const evidence = { goal, limit: Number(limit), current, baseline, matched, outcome, journey, observation };
  const result = assess(evidence);
  const markdown = releaseReviewMarkdown(evidence, result);

  async function load(file: File) {
    const id = ++revision.current;
    setMatched(false);
    setBaseline(undefined);
    setError("");
    try {
      if (file.size > 16384) throw Error();
      const run = review(await file.text());
      if (id === revision.current) setBaseline(run);
    } catch {
      if (id === revision.current) setError("Invalid baseline. Choose a local launch report up to 16 KiB.");
    }
  }

  function download() {
    const record = { context, scope: "Local HTTP only. Browser outcome reported by user. Staging capacity and security unverified.",
      exportedAt: new Date().toISOString(), evidence: { ...evidence, limit: limit ? Number(limit) : null }, result };
    const url = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "veydris-local-review.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <div className="space-y-5">
    <div role="group" aria-label="Review goal" className="grid gap-2 sm:grid-cols-3">
      {(Object.keys(goals) as Goal[]).map(key => <button key={key} aria-pressed={goal === key}
        className="rounded-xl border border-slate-600 p-4 text-left font-semibold aria-pressed:border-brand-400 aria-pressed:bg-brand-500/20"
        onClick={() => {
          if (goal === key) return;
          setGoal(key);
          revision.current++;
          setBaseline(undefined);
          setError("");
          setMatched(false);
        }}>{goals[key]}</button>)}
    </div>
    <section className={panel}>
      <h2 className="text-xl font-semibold text-white">Choose a page and a speed target</h2>
      <p>{instructions[goal]}</p>
      <label className="block max-w-sm">Maximum P95 (ms)
        <input className={field} type="number" min="1" step="1" value={limit} onChange={e => setLimit(e.target.value)} />
      </label>
      <p>Choose the longest acceptable response time for 19 out of 20 requests. Use your own service goal. Leave it blank if unknown.</p>
    </section>
    <LocalLaunchCheck onReview={run => {
      setCurrent(run); setMatched(false); setOutcome("unknown"); setObservation("");
    }} />
    {goal !== "launch" && <section className={panel}>
      <h2 className="text-xl font-semibold text-white">What changed?</h2>
      <p>Use Local report above for the newer run. Choose the older file here.</p>
      <label>Earlier report<input className={field} type="file" accept=".json" onChange={e => {
        const file = e.target.files?.[0]; e.target.value = ""; if (file) void load(file);
      }} /></label>
      {error && <p role="alert">{error}</p>}
      {baseline && <>
        <p className="break-all">{baseline.path} · {baseline.started}</p>
        <p>{measuredBuildLabel(baseline.build)}</p>
      </>}
      {baseline && current && <label className="block"><input type="checkbox" checked={matched} onChange={e => setMatched(e.target.checked)} /> I used the same app, machine, test data and cache conditions.</label>}
      {result.deltas.map((delta, i) => <p key={i}>{current!.rows[i].parallel} at once · {baseline!.rows[i].p95} → {current!.rows[i].p95} ms ({delta > 0 ? "+" : ""}{delta} ms)</p>)}
    </section>}
    <section id="browser-check" tabIndex={-1} className={panel}>
      <h2 className="text-xl font-semibold text-white">Did the user task still work?</h2>
      <p>Try the task in a browser with test data. For example, apply a coupon and verify both the total and the contents of the cart. Leave out secrets and personal data.</p>
      <details>
        <summary className="cursor-pointer font-semibold text-brand-300">Repeat a read-only browser check automatically</summary>
        <p>From the Veydris repository with Node 24, run npm ci and npx playwright install chromium once. Copy scripts/review-journey.json to journey.json. Replace the local path and exact labels with your own. End with the text you expect to see.</p>
        <code className="block break-all rounded bg-navy-950 p-3">node scripts/check-journey.mjs 3000 journey.json</code>
        <p>Use your local port. This checks visible text, buttons and links at two widths. Use test data only. Only local GET requests are allowed, so test purchases separately in a sandbox. Record the outcome below.</p>
      </details>
      <label className="block">Task and expected result<input className={field} maxLength={500} value={journey} onChange={e => {
        setJourney(e.target.value); setObservation(""); setOutcome("unknown");
      }} /></label>
      <label className="block">What actually happened<textarea className={field} maxLength={1000} value={observation} onChange={e => {
        setObservation(e.target.value); setOutcome("unknown");
      }} /></label>
      <label className="block">Your browser check<select className={field} value={outcome} onChange={e => setOutcome(e.target.value as Outcome)}>
        <option value="unknown">Not verified</option><option value="passed">Matched expectation</option><option value="failed">Failed</option>
      </select></label>
    </section>
    <section className={panel} aria-label="Review result">
      <div aria-live="polite">
        <h2 className="text-2xl font-semibold text-white">{result.verdict}</h2>
        {[...result.blockers, ...result.gaps].map(item => <p key={item}>{item}</p>)}
        {result.deltas.some(d => d > 0) && <p>Repeat both builds under identical conditions. A single increase can be noise.</p>}
      </div>
      <p>This review combines imported HTTP timings with your own observation. It cannot confirm production capacity, security or payment correctness.</p>
      <button className="rounded-lg bg-white px-4 py-3 font-semibold text-navy-950" onClick={download}>Download review and remaining checks</button>
      <details>
        <summary className="cursor-pointer font-semibold text-brand-300">Share in a pull request</summary>
        <p className="mt-2">Paste this summary into a PR or issue. It leaves out route names, workspace details and your typed notes.</p>
        <label className="mt-3 block" htmlFor={markdownId}>Review Markdown</label>
        <textarea id={markdownId} readOnly value={markdown} rows={8} className={`${field} font-mono text-sm`} />
        <button type="button" className="mt-3 min-h-11 rounded-lg border border-slate-500 px-4 font-semibold text-white"
          onClick={async () => setClipboard({ text: markdown, copied: await copyTextToClipboard(markdown) })}>Copy Markdown</button>
        <p className="mt-2" role="status">{clipboard?.text === markdown &&
          (clipboard.copied ? "Markdown copied." : "Select and copy the Markdown from the field above.")}</p>
      </details>
    </section>
    <details className={panel}><summary className="cursor-pointer font-semibold">{context ? "More workspace tools" : "Continue in a workspace"}</summary>
      <p>These tools open separately. Your local notes stay on this page. Download before leaving.</p>
      {next.map(([label, url]) => <a key={url} href={url} target="_blank" rel="noopener" className="block text-brand-300 underline">{label} ↗</a>)}
    </details>
  </div>;
}

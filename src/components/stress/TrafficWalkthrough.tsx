"use client";

import { useState } from "react";
import { evaluateLaunch, planLaunch } from "@/lib/stress/launchReadiness";

export function TrafficWalkthrough() {
  const [visits, setVisits] = useState("600");
  const [couponFixed, setCouponFixed] = useState(false);
  const plan = {
    peakVisitsPerMinute: Number(visits), requestsPerVisit: 4, headroomMultiplier: 1.5,
    minimumDurationSec: 60, successTargetPct: 99.9, p95LimitMs: 500,
  };
  const demand = planLaunch(plan);
  const total = couponFixed ? 900 : 1000;
  const run = evaluateLaunch(plan, {
    source: "Checkout teaching example", representative: true, durationSec: 60,
    completed: 3600, failed: 0, p95Ms: 420, droppedWork: "none",
    businessChecks: total === 900 ? "passed" : "failed",
  });
  return (
    <section aria-label="Checkout walkthrough" className="rounded-xl border border-brand-500/40 bg-navy-900 p-4 text-sm text-slate-200 sm:p-6">
      <span className="text-xs font-semibold uppercase tracking-wider text-brand-300">Practice · Sample data only</span>
      <h2 className="mt-2 text-xl font-bold text-white">Can checkout handle a sale after a coupon change?</h2>
      <p className="mt-2">Each shopper makes four requests to search, add a product, apply a coupon and check out. Allow 50% extra traffic for a rush.</p>
      <div className="my-4 grid gap-4 sm:grid-cols-2">
        <label className="font-medium">Shoppers per minute
          <select className="mt-2 block min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white"
            value={visits} onChange={event => setVisits(event.target.value)}>
            <option value="300">300 · Normal day</option>
            <option value="600">600 · Sale</option>
            <option value="900">900 · Flash sale</option>
          </select>
        </label>
        <label className="font-medium">Checkout version
          <select className="mt-2 block min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-white"
            value={couponFixed ? "fixed" : "broken"} onChange={event => setCouponFixed(event.target.value === "fixed")}>
            <option value="broken">Coupon added</option>
            <option value="fixed">Coupon fixed</option>
          </select>
        </label>
      </div>
      <div aria-live="polite" className="space-y-2 rounded-lg bg-navy-950 p-4">
        <strong className="text-white">Target · {demand?.designRps} requests per second</strong>
        <p>{visits} shoppers × 4 requests ÷ 60 seconds × 1.5 buffer</p>
        <p>Sample run · 3,600 requests in 60 seconds = 60 per second. All returned success. 95% finished in 420 ms or less, inside the 500 ms limit.</p>
        <p>Before the change, a ₹1,000 cart cost ₹1,000. With 10% off, we expect ₹900. The example charged ₹{total}.</p>
        <strong className="block text-white">{run?.verdict === "MET_FOR_RUN" ? "Sample meets the goal" : "Sample misses the goal"}</strong>
        {!couponFixed && <p>The discount was lost. Check the final order amount as well as the HTTP response. Choose “Coupon fixed” to retry.</p>}
        {demand && demand.designRps > 60 && <p>The sample falls short by {demand.designRps - 60} requests per second. Collect a run at the higher target before drawing a conclusion.</p>}
        {run?.verdict === "MET_FOR_RUN" && <p>Try the flash sale. The same checkout result can pass at one traffic level and fall short at another.</p>}
      </div>
      <p className="mt-4">For your app, pick one journey and count its requests in the browser Network tab. Use your busiest minute for the forecast. Compare two runs with the same workload and check that the final order total is correct in both.</p>
      <details className="mt-3">
        <summary className="cursor-pointer py-3 font-semibold text-brand-300">Automate a local comparison without a login</summary>
        <p>From the project folder, use two k6 machine-readable summaries from different revisions. Include application checks and an explicit zero dropped iterations count. Confirm the workload and environment match before using the flag.</p>
        <code className="my-2 block break-words whitespace-pre-wrap">npm run regression:local -- before.json after.json --comparable</code>
        <p>The check requires at least 60 seconds per run, zero failed application checks and no worsening in P95, throughput or HTTP failure rate. Exit codes are 0 for pass, 1 for a failed check and 2 for incomplete evidence. Files stay on your computer.</p>
      </details>
    </section>
  );
}

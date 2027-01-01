"use client";

import { useRef, useState } from "react";

import { measuredBuildLabel, review } from "@/lib/stress/localReview";

export function LocalLaunchCheck({ onReview }: Readonly<{ onReview?: (run?: ReturnType<typeof review>) => void }>) {
  const [report, setReport] = useState<ReturnType<typeof review>>();
  const [error, setError] = useState("");
  const revision = useRef(0);
  async function read(file: File) {
    const id = ++revision.current;
    setReport(undefined);
    onReview?.();
    setError("");
    try {
      if (file.size > 16384) throw Error();
      const result = review(await file.text());
      if (id === revision.current) { setReport(result); onReview?.(result); }
    } catch {
      if (id === revision.current) setError("Choose an unedited launch-*.json from the local check, up to 16 KiB.");
    }
  }

  return <section aria-label="Local launch check" className="space-y-4 rounded-xl border border-brand-500/40 bg-navy-900 p-5 text-sm leading-6 text-slate-200">
    <h2 className="text-xl font-semibold text-white">Does your page slow down when requests overlap?</h2>
    <p>Start with one page people depend on, such as your product list. This checks actual HTTP response times on your computer. Measurements run locally with Node 24.</p>
    <ol className="grid gap-4 lg:grid-cols-3">
      <li><strong className="block text-brand-300">1 · Start your app</strong>Run your own production build locally against test data. Open a read-only page like http://127.0.0.1:3000/products. Use a route without sign-in, redirects or side effects.</li>
      <li><strong className="block text-brand-300">2 · Measure the page</strong>
        <a className="underline" download href="/launch-check.mjs">Download the Node 24 script</a>. In the download folder, run this with your port and path.
        <code className="my-2 block break-words rounded bg-navy-950 p-2 text-white">node launch-check.mjs 3000 /products</code>
        20 requests one by one, then 20 in groups of four. Ctrl+C stops the run.</li>
      <li><strong className="block text-brand-300">3 · Review the result</strong>Choose the saved JSON, even if the run stopped early. The file stays in this browser.
        <label className="mt-2 block">Local report
          <input type="file" accept=".json" className="block w-full text-xs file:my-2 file:rounded file:p-2" onChange={event => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (file) void read(file);
          }} />
        </label>
      </li>
    </ol>
    {error && <p role="alert">{error}</p>}
    {report && <div role="status" className="space-y-2 rounded-lg bg-navy-950 p-4">
      <p className="break-all">Imported local run · {report.path} · {report.started}</p>
      <p>{measuredBuildLabel(report.build)}</p>
      {report.rows.map(row => <p key={row.parallel}>{row.parallel} at once · {row.passed}/{row.count} successful · {row.passed === 20 ? "P95 " + row.p95 + " ms" : "Incomplete phase"}</p>)}
      <strong className="block text-white">{report.advice}</strong>
    </div>}
    <p>P95 here is the 19th fastest of 20 responses. A fast HTTP response can still show the wrong content. Check the result in a browser too.</p>
    <p>If the app sends an X-Veydris-Build-Revision header with its full Git SHA, the report records it for each completed response. The revision is reported by the app.</p>
    <p className="border-t border-navy-700 pt-3">For a launch decision, use a longer staging run at your expected peak. Four parallel requests do not represent four shoppers, browser rendering or your hosting limits.</p>
  </section>;
}

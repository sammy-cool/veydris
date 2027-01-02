"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import { comparePageEvidence, pageTitleRule, type PageEvidence } from "@/lib/website-check/pageEvidence";
import { TrafficEvidence } from "./TrafficEvidence";

const basePath = "/dashboard/page-checks";
const field = "mt-1 block min-h-11 w-full min-w-0 rounded border border-stone-500 bg-white px-3 py-2 text-base";
const action = "inline-flex min-h-11 items-center justify-center rounded bg-[#2548D8] px-4 py-2 font-semibold text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#2548D8] disabled:opacity-60";
const link = "inline-flex min-h-11 items-center font-semibold text-[#2548D8] underline";
type Recent = { id: string; origin: string; path: string; environment: string; createdAt: string };
type Saved = Recent & { evidence: PageEvidence };
type Reports = { recent: Recent[]; selected: Saved | null; earlier: Saved | null };

const responseKinds: Record<PageEvidence["kind"], string> = {
  html: "HTML response", redirect: "Redirect response", unsupported: "Unsupported content",
  blocked: "Blocked response", unavailable: "No response", partial: "Partial response", error: "Response error",
};
const labels: Record<keyof PageEvidence["checks"], string> = {
  title: "Nonempty title", language: "Document language declared", viewport: "Viewport declared",
  headingCount: "Heading elements (H1–H6)", canonical: "Canonical link present", robotsNoindex: "Robots meta exclusion",
  cacheControl: "Cache-Control header", contentSecurityPolicy: "Enforced CSP header",
  contentSecurityPolicyReportOnly: "Report-only CSP header", frameOptions: "X-Frame-Options header",
};

function observationLabel(value: boolean | number | null) {
  if (value === null) return "Not assessed";
  if (typeof value === "number") return String(value);
  return value ? "Present" : "Absent";
}

function downloadEvidence(report: Saved) {
  const data = new Blob([JSON.stringify(report.evidence, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(data);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "veydris-page-evidence.json";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function ReportDetails({ report, earlier }: Readonly<{ report: Saved; earlier: Saved | null }>) {
  const evidence = report.evidence;
  const missingTitle = evidence.kind === "html" && evidence.checks.title === false;
  const comparison = earlier ? comparePageEvidence(earlier.evidence, evidence) : null;
  return (
    <section className="space-y-4 border-t border-stone-300 pt-5" aria-labelledby="page-evidence-heading">
      <h2 id="page-evidence-heading" className="break-all text-2xl font-semibold">{report.path}</h2>
      <p className="break-all">{report.origin} · {report.environment}</p>
      <p>{responseKinds[evidence.kind]}{evidence.status !== null && ` · HTTP ${evidence.status}`}
        {evidence.bytes !== null && ` · ${evidence.bytes} bytes`}</p>
      <p>Imported local measurement · <time dateTime={evidence.observedAt}>{evidence.observedAt}</time>
        {evidence.revision && <> · Reported build <code className="break-all">{evidence.revision}</code></>}</p>
      {missingTitle && <div className="border-l-4 border-[#E76F51] bg-[#FBEFE8] p-4">
        <h3 className="font-semibold">Add a page title</h3>
        <p>The HTML head had no nonempty title. {pageTitleRule.impact}</p>
        <p>{pageTitleRule.fix}</p>
        <p>{pageTitleRule.verify}</p>
        <a href={pageTitleRule.reference} className={link}>W3C page title guidance</a>
      </div>}
      {evidence.kind !== "html" && <p>Page checks are incomplete. Confirm that this path returns the expected public HTML and repeat the check.</p>}
      {comparison && earlier && <section className="border-t border-stone-300 pt-3" aria-label="Recheck comparison">
        <h3 className="font-semibold">Title comparison</h3>
        <p>{comparison} · <Link className={link} href={`${basePath}?run=${earlier.id}`}>Open earlier run</Link></p>
      </section>}
      <details>
        <summary className="flex min-h-11 cursor-pointer items-center font-semibold">View measured evidence</summary>
        <dl className="divide-y divide-stone-200">
          {Object.entries(evidence.checks).map(([key, value]) => <div key={key} className="grid grid-cols-[1fr_auto] gap-3 py-2">
            <dt>{labels[key as keyof typeof labels]}</dt>
            <dd>{observationLabel(value)}</dd>
          </div>)}
        </dl>
        <p>Source HTML and response headers · {evidence.format} · Rule {pageTitleRule.id} v{pageTitleRule.version}</p>
        <p>Header presence is recorded without evaluating policy strength. This report covers the local response for one path.</p>
      </details>
      <div className="flex flex-wrap gap-4">
        <button type="button" className={action} onClick={() => downloadEvidence(report)}>Download redacted JSON</button>
        <a className={link} href="#import-page-evidence">Import a recheck</a>
      </div>
      <TrafficEvidence key={report.id} path={report.path} />
    </section>
  );
}

function ImportForm({ initialUrl, onSaved }: Readonly<{ initialUrl: string; onSaved: (id: string) => void }>) {
  const [url, setUrl] = useState(initialUrl);
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const retry = useRef<{ url: string; file: File; key: string }>(undefined);
  const active = useRef<AbortController>(undefined);
  useEffect(() => () => active.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setWorking(true);
    setError("");
    try {
      if (file.size > 16_384) throw Error("Choose a page evidence file under 16 KiB.");
      const draft = retry.current;
      const key = draft?.file === file && draft.url === url ? draft.key : crypto.randomUUID();
      retry.current = { url, file, key };
      let evidence: unknown;
      try { evidence = JSON.parse(await file.text()); } catch { throw Error("Choose the JSON created by the local page checker."); }
      const response = await fetch("/api/page-checks", {
        method: "POST", signal: controller.signal, headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ url: url.trim(), evidence }),
      });
      const result = await response.json().catch(() => null);
      if (!response.ok || typeof result?.id !== "string") throw Error(result?.error ?? "Could not save the report. Try again.");
      onSaved(result.id);
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : "Could not save the report.");
    } finally {
      if (!controller.signal.aborted) setWorking(false);
      active.current = undefined;
    }
  }

  return <section id="import-page-evidence" aria-labelledby="import-evidence-heading" className="space-y-3">
    <h2 id="import-evidence-heading" className="text-xl font-semibold">Save a page check</h2>
    <p>Measure your own local build first. Use the deployed HTTPS address to group reports for the same page.</p>
    <form onSubmit={submit} className="space-y-3" aria-busy={working}>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="min-w-0 font-semibold">Website URL
          <input className={field} type="url" placeholder="https://your-site.example/release-notes"
            maxLength={2048} required disabled={working} value={url} onChange={event => setUrl(event.target.value)} />
        </label>
        <label className="min-w-0 font-semibold">Page evidence JSON
          <input className={field + " file:min-h-11"} type="file" accept=".json,application/json" required
            disabled={working} onChange={event => setFile(event.target.files?.[0])} />
        </label>
      </div>
      <button type="submit" className={action} disabled={working}>{working ? "Saving…" : "Save page check"}</button>
      {error && <p role="alert" className="text-[#A32F1C]">{error}</p>}
    </form>
    <details>
      <summary className="flex min-h-11 cursor-pointer items-center font-semibold">Measure a local page</summary>
      <p>From a Veydris checkout with Node 24 and dependencies installed, use your local app’s port and the same page path.</p>
      <code className="block break-all py-2">node scripts/check-page.mjs 3000 /release-notes &gt; page-check.json</code>
    </details>
  </section>;
}

function WorkspaceReports({ run, canWrite }: Readonly<{ run?: string; canWrite: boolean }>) {
  const router = useRouter();
  const [data, setData] = useState<Reports>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/page-checks" + (run ? `?run=${encodeURIComponent(run)}` : ""), { signal: controller.signal, cache: "no-store" })
      .then(async response => {
        const parsed = await response.json().catch(() => null);
        if (!response.ok || !parsed) throw Error(parsed?.error ?? "Could not load page checks.");
        if (!controller.signal.aborted) setData(parsed);
      })
      .catch(failure => { if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : "Could not load page checks."); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [run, refresh]);

  return <div className="space-y-7">
    {canWrite && <ImportForm key={data?.selected?.id ?? "new"} initialUrl={data?.selected ? data.selected.origin + data.selected.path : ""}
      onSaved={id => {
        setError(""); setLoading(true); setRefresh(value => value + 1);
        router.replace(`${basePath}?run=${encodeURIComponent(id)}`);
      }} />}
    {loading && <p role="status">Loading saved page checks…</p>}
    {error && <div role="alert" className="text-[#A32F1C]">
      <p>{error}</p>
      <button type="button" className={link} onClick={() => { setError(""); setLoading(true); setRefresh(value => value + 1); }}>Retry</button>
    </div>}
    {data?.selected && <ReportDetails report={data.selected} earlier={data.earlier} />}
    {data && <section className="space-y-2 border-t border-stone-300 pt-5" aria-label="Saved page checks">
      <h2 className="text-xl font-semibold">Saved page checks</h2>
      {!data.recent.length && <p>Your first report will appear here when you save a page check.</p>}
      <ul className="divide-y divide-stone-200">
        {data.recent.map(item => <li key={item.id} className="flex flex-wrap items-center justify-between gap-x-4">
          <Link className={link + " break-all"} href={`${basePath}?run=${item.id}`}>{item.origin + item.path}</Link>
          <time dateTime={item.createdAt} className="text-sm text-stone-700">{item.createdAt}</time>
        </li>)}
      </ul>
    </section>}
  </div>;
}

export function PageChecks({ run }: Readonly<{ run?: string }>) {
  const user = useCurrentUser();
  return <div className="min-h-screen bg-[#FAF9F6] text-[#191817]">
    <div className="mx-auto max-w-4xl space-y-6 p-4 sm:p-8">
      <h1 className="text-3xl font-semibold sm:text-5xl">Check a page</h1>
      <p>Save measured evidence, fix the first issue, then check the same path again.</p>
      {!user.loaded && <p role="status">Loading workspace…</p>}
      {user.loaded && !user.workspaceId && <p role="alert">Workspace unavailable. Sign in again.</p>}
      {user.workspaceId && <WorkspaceReports key={user.workspaceId} run={run} canWrite={isOperatorOrAdmin(user.role)} />}
    </div>
  </div>;
}

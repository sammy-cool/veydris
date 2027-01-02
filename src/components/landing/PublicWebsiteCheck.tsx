"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import { PUBLIC_PAGES } from "@/config/discovery";
import { Button } from "@/components/ui/Button";
import { copyTextToClipboard } from "@/lib/utils";
import { checkPublicWebsite, firstPublicFix, matchesWebsite, type WebsiteCheck } from "@/lib/website-check/publicPages";
import { publicBuildNotes, publicReportMarkdown, publicScope, publicTitleNotes, type PreviousReportReason } from "@/lib/website-check/publicSummary";

function SharePublicReport({ report, previous }: Readonly<{ report: WebsiteCheck; previous?: PreviousReportReason }>) {
  const [open, setOpen] = useState(false);
  const [copyStatus, setCopyStatus] = useState<{ markdown: string; message: string }>();
  const copyRequest = useRef(0);
  const markdown = open ? publicReportMarkdown(report, previous) : "";
  return (
    <details className="space-y-2" onToggle={event => setOpen(event.currentTarget.open)}>
      <summary className="flex min-h-11 cursor-pointer items-center text-brand-300 underline">Share summary</summary>
      {open && <>
        <label className="block">Public check Markdown
          <textarea readOnly value={markdown} rows={7}
            className="mt-1 block w-full rounded-lg border border-slate-500 bg-navy-950 p-2 font-mono text-sm text-slate-100" />
        </label>
        <Button type="button" variant="outline" onClick={async () => {
          const request = ++copyRequest.current;
          const copied = await copyTextToClipboard(markdown);
          if (request === copyRequest.current) {
            setCopyStatus({ markdown, message: copied ? "Summary copied." : "Clipboard unavailable. Select and copy the Markdown above." });
          }
        }}>Copy Markdown</Button>
        <p role="status" aria-label="Clipboard status">{copyStatus?.markdown === markdown ? copyStatus.message : ""}</p>
      </>}
    </details>
  );
}

function Results({ report, previous }: Readonly<{ report: WebsiteCheck; previous?: PreviousReportReason }>) {
  const firstFix = firstPublicFix(report);
  return (
    <div className="space-y-3 text-sm text-slate-200">
      <h2 className="text-lg font-semibold text-white">Public page results</h2>
      {firstFix && <section aria-label="Start here" className="space-y-1 border-l-2 border-brand-400 pl-3">
        <h3 className="font-semibold text-white">Start here</h3>
        <p className="break-words"><code>{firstFix.path}</code>: {firstFix.observation}</p>
        {firstFix.canonicalTarget && <p className="break-words">Declared canonical: <code>{firstFix.canonicalTarget}</code></p>}
        <p>{firstFix.nextStep}</p>
      </section>}
      {report.pages.length
        ? <p>{report.pages.filter(page => page.passed).length} of {report.pages.length} checked pages returned HTML successfully.</p>
        : <p>No eligible public pages were listed in this sitemap.</p>}
      {report.build.state === "matched"
        ? <p>Checked build <code className="break-all">{report.build.revision}</code></p>
        : <p>{publicBuildNotes[report.build.state]}</p>}
      {report.omitted.length > 0 && <p>Missing from the sitemap: {report.omitted.join(", ")}.</p>}
      {report.stopped && <p>Stopped after rate limiting. Some discovered pages were not checked.</p>}
      {report.pages.length > 0 && (
        <details>
          <summary className="flex min-h-11 cursor-pointer items-center text-brand-300 underline">See checked pages</summary>
          <ul className="space-y-1">
            {report.pages.map(page => <li key={page.path} className="break-words">
              <code>{page.path}</code> · {page.observation}
              {page.passed && page.title && ` · ${publicTitleNotes[page.title]}`}
              {page.passed && page.indexDirective && <> · Robots meta tag: <code>{page.indexDirective}</code></>}
              {page.passed && page.canonicalMismatch && <> · Different HTML canonical: <code>{page.canonicalMismatch}</code></>}
              {page.source === "homepage" && " · Found on homepage · Missing from sitemap"}
            </li>)}
          </ul>
        </details>
      )}
      <SharePublicReport key={report.checkedAt} report={report} previous={previous} />
      <p className="text-slate-300">{publicScope}</p>
    </div>
  );
}

export function PublicWebsiteCheck() {
  const [origin, setOrigin] = useState("");
  const [value, setValue] = useState<string>();
  const [report, setReport] = useState<WebsiteCheck>();
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  const [discovered, setDiscovered] = useState<number>();
  const active = useRef<AbortController | null>(null);
  const outcome = useRef<HTMLDivElement>(null);
  const action = report ? "Check again" : "Check website";
  const pageLabel = discovered === 1 ? "page" : "pages";
  useEffect(() => {
    setOrigin(window.location.origin);
    return () => active.current?.abort();
  }, []);
  useEffect(() => {
    if (report || error) outcome.current?.focus();
  }, [report, error]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!origin || active.current) return;
    setError("");
    if (!matchesWebsite(value ?? origin, origin)) {
      setError("This preview checks the Veydris site you are on. Use this website’s address.");
      return;
    }

    const controller = new AbortController();
    active.current = controller;
    setDiscovered(undefined);
    setRunning(true);
    try {
      const result = await checkPublicWebsite(origin, controller.signal, fetch, count => {
        if (!controller.signal.aborted) setDiscovered(count);
      });
      if (!controller.signal.aborted) setReport(result);
    } catch (failure) {
      if (!controller.signal.aborted) {
        const message = failure instanceof Error ? failure.message : "The website check could not finish. Try again.";
        setError(failure instanceof TypeError ? "Could not reach the sitemap. Try again when this site is available." : message);
      }
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setRunning(false);
    }
  }

  let previous: PreviousReportReason | undefined;
  if (running) previous = "rechecking";
  else if (error) previous = "unavailable";

  return (
    <section aria-label="Check public pages" className="space-y-3 rounded-xl border border-navy-700 bg-navy-900 p-4">
      <form className="space-y-2" onSubmit={submit}>
        <label htmlFor="website-address" className="block text-sm font-semibold text-white">Website URL</label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input id="website-address" type="url" required maxLength={2048} value={value ?? origin}
            onChange={event => setValue(event.target.value)} disabled={running || !origin} aria-describedby="website-scope"
            className="min-h-11 min-w-0 flex-1 rounded-lg border border-slate-500 bg-navy-950 px-3 text-base text-white" />
          <Button type="submit" isLoading={running} disabled={!origin} className="shrink-0 bg-brand-800 hover:bg-brand-900">
            {running ? "Checking pages…" : action}
          </Button>
        </div>
        <p id="website-scope" className="text-sm text-slate-300">Preview for this Veydris site. Checks public pages from its sitemap and looks for linked pages the sitemap missed.</p>
      </form>
      <Link href={PUBLIC_PAGES.docs.path + "#local-route-check"} className="inline-flex min-h-11 items-center text-sm text-brand-300 underline">
        Check your own app locally
      </Link>
      <p role="status" aria-label="Website check progress" className="text-sm text-slate-200" hidden={!running}>
        {discovered === undefined ? "Reading the sitemap…" : `Checking ${discovered} public ${pageLabel}…`}
      </p>
      <div ref={outcome} tabIndex={-1} hidden={!error && !report}>
        {error && <p role="alert" className="text-sm text-rose-200">{error}</p>}
        {report && previous && <p className="mb-2 text-sm font-semibold text-white">Previous result</p>}
        {report && <Results report={report} previous={previous} />}
      </div>
    </section>
  );
}

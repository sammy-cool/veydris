"use client";

import { useEffect, useRef, useState } from "react";
import { PUBLIC_PAGES } from "@/config/discovery";
import { SITE_CHECK_PATH } from "@/config/site-check.mjs";
import { Button } from "@/components/ui/Button";
import { copyTextToClipboard } from "@/lib/utils";
import { checkPublicWebsite, deployedSiteOrigin, firstPublicFix, type WebsiteCheck } from "@/lib/website-check/publicPages";
import { comparePublicMetadata, comparePublicTitles, publicBuildNotes, publicReportMarkdown, publicScope, publicTitleNotes, type PreviousReportReason } from "@/lib/website-check/publicSummary";

type ReportProps = Readonly<{ report: WebsiteCheck; previous?: PreviousReportReason; earlier?: WebsiteCheck }>;

function targetOrigin(value: string, instance: string) {
  const address = value.trim();
  return address === instance || address === `${instance}/` ? instance : deployedSiteOrigin(address);
}

function checkError(failure: unknown, external: boolean) {
  if (failure instanceof TypeError) {
    return external ? "Your browser could not read the sitemap. Check the public URL and CORS setup below."
      : "Could not reach the sitemap. Try again when this site is available.";
  }
  return failure instanceof Error ? failure.message : "The website check could not finish. Try again.";
}

function SharePublicReport({ report, previous, earlier }: ReportProps) {
  const [open, setOpen] = useState(false);
  const [copyStatus, setCopyStatus] = useState<{ markdown: string; message: string }>();
  const copyRequest = useRef(0);
  const markdown = open ? publicReportMarkdown(report, previous, earlier) : "";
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

function PageChanges({ earlier, report }: Readonly<{ earlier: WebsiteCheck; report: WebsiteCheck }>) {
  const { compared, resolved, regressed } = comparePublicTitles(earlier, report);
  const pageLabel = compared === 1 ? "page" : "pages";
  return <section aria-label="Changes since the previous check" className="space-y-1 border-t border-navy-700 pt-3">
    <h3 className="font-semibold text-white">What changed?</h3>
    <p>{compared ? `Compared page titles on ${compared} ${pageLabel}.` : "No comparable page title evidence from the two checks."}</p>
    {compared > 0 && !resolved.length && !regressed.length && <p>No change in title presence on the pages compared.</p>}
    {resolved.map(path => <p key={path}>Title now present on <code>{path}</code>.</p>)}
    {regressed.map(path => <p key={path}>Title now missing on <code>{path}</code>.</p>)}
    {comparePublicMetadata(earlier, report).map(({ label, path }) => <p key={`${label}:${path}`}>{label} on <code>{path}</code>.</p>)}
  </section>;
}

function Results({ report, previous, earlier }: ReportProps) {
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
      {Boolean(report.unchecked) && <p>{report.unchecked} more eligible sitemap routes were outside this check’s page limit.</p>}
      {earlier && !previous && <PageChanges earlier={earlier} report={report} />}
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
      <SharePublicReport key={report.checkedAt} report={report} previous={previous} earlier={earlier} />
      <p className="text-slate-300">{publicScope(report)}</p>
    </div>
  );
}

export function PublicWebsiteCheck({ ownSite = false }: Readonly<{ ownSite?: boolean }>) {
  const [address, setAddress] = useState("");
  const [reports, setReports] = useState<{ origin: string; current: WebsiteCheck; earlier?: WebsiteCheck }>();
  const report = reports?.current;
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  const [discovered, setDiscovered] = useState<number>();
  const active = useRef<AbortController | null>(null);
  const outcome = useRef<HTMLDivElement>(null);
  const action = report && (!ownSite || reports.origin === targetOrigin(address, reports.origin)) ? "Check again" : "Check website";
  const pageLabel = discovered === 1 ? "page" : "pages";
  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => {
    if (report || error) outcome.current?.focus();
  }, [report, error]);

  async function submit(submittedAddress = "") {
    if (active.current) return;
    setError("");
    const instance = window.location.origin;
    const origin = ownSite ? targetOrigin(submittedAddress, instance) : instance;
    if (!origin) {
      setError("Enter the root HTTPS address of your public site, without a path, port or credentials.");
      return;
    }
    if (reports?.origin !== origin) setReports(undefined);
    const external = origin !== instance;

    const controller = new AbortController();
    active.current = controller;
    setDiscovered(undefined);
    setRunning(true);
    try {
      const result = await checkPublicWebsite(origin, controller.signal, fetch, count => {
        if (!controller.signal.aborted) setDiscovered(count);
      }, external);
      if (!controller.signal.aborted) setReports(previous => ({ origin, current: result, earlier: previous?.current }));
    } catch (failure) {
      if (!controller.signal.aborted) setError(checkError(failure, external));
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setRunning(false);
    }
  }

  let previous: PreviousReportReason | undefined;
  if (running) previous = "rechecking";
  else if (error) previous = "unavailable";

  const checkButton = <Button type={ownSite ? "submit" : "button"} onClick={ownSite ? undefined : () => void submit()}
    aria-describedby="website-scope" isLoading={running} className="bg-brand-800 hover:bg-brand-900">
    {running ? "Checking pages…" : action}
  </Button>;
  return (
    <section aria-label="Check public pages" className="space-y-3 rounded-xl border border-navy-700 bg-navy-900 p-4">
      <h2 className="font-semibold text-white">{ownSite ? "Run a public page check" : "Try a check on this site"}</h2>
      <p id="website-scope" className="text-sm text-slate-300">{ownSite
        ? "Check this Veydris instance directly. For another site, enable browser access on its sitemap first."
        : "Check this Veydris instance’s public pages and see what to fix first."}</p>
      {ownSite ? <form className="space-y-2" onSubmit={event => {
        event.preventDefault();
        const value = String(new FormData(event.currentTarget).get("website") ?? "");
        setAddress(value);
        void submit(value);
      }}>
        <label className="block" htmlFor="deployed-site-address">Website URL</label>
        <input id="deployed-site-address" name="website" type="url" required disabled={running}
          onChange={event => setAddress(event.target.value)} placeholder="https://your-site.example"
          className="block min-h-11 w-full min-w-0 rounded border border-slate-500 bg-navy-950 px-3 text-base text-white" />
        {checkButton}
      </form> : <div className="flex flex-wrap items-center gap-x-4">
        {checkButton}
        <a href={SITE_CHECK_PATH} className="inline-flex min-h-11 items-center text-sm text-brand-300 underline">Check your own deployed site</a>
      </div>}
      <a href={PUBLIC_PAGES.docs.path + "#local-route-check"} className="inline-flex min-h-11 items-center text-sm text-brand-300 underline">
        Check your own app locally
      </a>
      <p role="status" aria-label="Website check progress" className="text-sm text-slate-200" hidden={!running}>
        {discovered === undefined ? "Reading the sitemap…" : `Checking ${discovered} public ${pageLabel}…`}
      </p>
      <div ref={outcome} tabIndex={-1} hidden={!error && !report}>
        {error && <p role="alert" className="text-sm text-rose-200">{error}</p>}
        {error && ownSite && <a href="#browser-access" className="inline-flex min-h-11 items-center text-sm text-brand-300 underline">See the required response headers</a>}
        {report && previous && <p className="mb-2 text-sm font-semibold text-white">Previous result</p>}
        {ownSite && reports && <p className="break-all text-sm text-slate-200">Checked site <code>{reports.origin}</code></p>}
        {report && <Results report={report} previous={previous} earlier={reports.earlier} />}
      </div>
    </section>
  );
}

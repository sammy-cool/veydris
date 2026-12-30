"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";

type View = { status: string; version: string | null; canReview: boolean; currentScope: { url: string; environment: string }; recordedScope?: { url: string; environment: string }; ownerReference?: string; approvalReference?: string; expiresAt?: string; reviewedAt?: string | null };
const fieldClass = "min-h-11 w-full min-w-0 rounded-md border border-navy-700 bg-navy-900 p-2 text-sm text-white focus-visible:ring-2 focus-visible:ring-brand-400";

export function TargetConsentReview({ targetId }: Readonly<{ targetId: string }>) {
  const [view, setView] = useState<View | null>(null);
  const [owner, setOwner] = useState("");
  const [approval, setApproval] = useState("");
  const [expiry, setExpiry] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [reviewConfirmed, setReviewConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const activeRequest = useRef<AbortController | null>(null);
  const endpoint = `/api/targets/consent?targetId=${encodeURIComponent(targetId)}`;

  useEffect(() => () => activeRequest.current?.abort(), []);

  async function run(action: "load" | "submit" | "review" | "revoke") {
    if (activeRequest.current || (action !== "load" && !view)) return;
    const controller = new AbortController();
    const { signal } = controller;
    activeRequest.current = controller;
    setBusy(true);
    setError("");
    setNotice("");
    setConfirmed(false);
    setReviewConfirmed(false);
    setView(null);
    try {
      if (action !== "load") {
        const body = {
          action, expectedVersion: view?.version ?? null,
          expectedUrl: view?.currentScope.url, expectedEnvironment: view?.currentScope.environment,
          ownerReference: owner, approvalReference: approval, expiresOnUtc: expiry,
          confirmed: action === "review" ? reviewConfirmed : confirmed,
        };
        const response = await fetch(endpoint, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), cache: "no-store", signal,
        });
        signal.throwIfAborted();
        if (!response.ok) {
          const result = await response.json().catch(() => null);
          throw new Error(result?.error || "Consent operation was not accepted.");
        }
        setNotice("Operation recorded. Execution permission remains not granted.");
      }
      const response = await fetch(endpoint, { cache: "no-store", signal });
      if (!response.ok) throw new Error("Unable to read the consent record.");
      const result = await response.json();
      signal.throwIfAborted();
      setView(result);
    } catch (cause) {
      if (!signal.aborted) setError(cause instanceof Error ? cause.message : "Unable to update the record.");
    } finally {
      activeRequest.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  return <section className="space-y-3 border-t border-navy-700 pt-4" aria-label="Server-side consent references">
    <h3 className="text-sm font-semibold text-white">Consent reference review</h3>
    <p className="text-sm text-slate-400">Record non-secret references to original consent, then ask a different workspace administrator to review them. This is a human attestation, not verified legal consent or a scan grant. DNS control is assessed separately.</p>
    <Button type="button" variant="outline" disabled={busy} onClick={() => void run("load")}>Refresh consent record</Button>
    {busy && <p role="status" className="text-sm text-slate-300">Working with the server record…</p>}
    {error && <p role="alert" className="text-sm text-rose-300">{error} Refresh before retrying.</p>}
    {notice && <p role="status" className="text-sm text-slate-300">{notice}</p>}
    {view && <div className="space-y-3 text-sm text-slate-200">
      <dl className="space-y-1 break-words" aria-live="polite">
        <dt>Last reported state</dt><dd>{view.status.replaceAll("_", " ").toLowerCase()}</dd>
        <dt>Execution permission</dt><dd>Not granted</dd>
        <dt>Current server scope</dt><dd className="break-all">{view.currentScope.url} — {view.currentScope.environment}</dd>
        {view.recordedScope && <><dt>Recorded scope</dt><dd className="break-all">{view.recordedScope.url} — {view.recordedScope.environment}</dd></>}
        {view.reviewedAt && <><dt>Reviewed (UTC)</dt><dd><time dateTime={view.reviewedAt}>{view.reviewedAt}</time></dd></>}
        {view.ownerReference && <><dt>Asset owner reference</dt><dd>{view.ownerReference}</dd></>}
        {view.approvalReference && <><dt>Approval reference</dt><dd>{view.approvalReference}</dd></>}
        {view.expiresAt && <><dt>Expiry (UTC)</dt><dd><time dateTime={view.expiresAt}>{view.expiresAt}</time></dd></>}
      </dl>
      {view.status === "PENDING_REVIEW" && !view.canReview && <p>A different administrator must review this record.</p>}
      {view.canReview && <div className="space-y-2">
        <label className="flex gap-2"><input type="checkbox" checked={reviewConfirmed} onChange={(e) => setReviewConfirmed(e.target.checked)} />I independently reviewed the original consent and exact target scope. I understand this does not authorize execution.</label>
        <Button type="button" variant="outline" disabled={!reviewConfirmed || busy} onClick={() => void run("review")}>Record independent review</Button>
      </div>}
      {view.version && view.status !== "REVOKED" && <Button type="button" variant="outline" disabled={busy} onClick={() => void run("revoke")}>Revoke record</Button>}
      <fieldset className="space-y-2" disabled={busy}>
        <legend className="font-semibold">{view.version ? "Replace consent references (clears prior review)" : "Submit consent references"}</legend>
        <label className="flex flex-col gap-1">Asset owner reference<input className={fieldClass} maxLength={120} value={owner} onChange={(e) => { setOwner(e.target.value); setConfirmed(false); }} /></label>
        <label className="flex flex-col gap-1">Approval record reference<input className={fieldClass} maxLength={120} value={approval} onChange={(e) => { setApproval(e.target.value); setConfirmed(false); }} /></label>
        <label className="flex flex-col gap-1">Expiry date (00:00 UTC, within 30 days)<input type="date" className={fieldClass} value={expiry} onChange={(e) => { setExpiry(e.target.value); setConfirmed(false); }} /></label>
        <label className="flex gap-2"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />I reviewed the original consent reference for this exact target and understand this record is not permission to execute.</label>
        <Button type="button" variant="outline" disabled={!confirmed || !owner.trim() || !approval.trim() || !expiry || busy} onClick={() => void run("submit")}>Save consent references</Button>
      </fieldset>
    </div>}
  </section>;
}

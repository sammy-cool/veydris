"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";

type ChallengeView = {
  status: string;
  executionAuthorization: "NOT_GRANTED";
  recordName?: string;
  recordValue?: string;
  expiresAt?: string;
  observedAt?: string | null;
  verificationAvailable?: boolean;
};

const statusLabels: Record<string, string> = {
  NOT_ISSUED: "No challenge issued",
  PENDING: "Awaiting DNS observation",
  DNS_CONTROL_OBSERVED: "DNS control observed",
  REVOKED: "Revoked",
  EXPIRED: "Expired",
  STALE_SCOPE: "Target scope changed",
  INVALID_OBSERVATION: "Invalid observation timestamp",
};

export function TargetControlChallenge({ targetId }: Readonly<{ targetId: string }>) {
  return <TargetControlRecord key={targetId} targetId={targetId} />;
}

function TargetControlRecord({ targetId }: Readonly<{ targetId: string }>) {
  const [view, setView] = useState<ChallengeView | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const endpoint = `/api/targets/control?targetId=${encodeURIComponent(targetId)}`;
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function run(action: "load" | "issue" | "check" | "revoke") {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const { signal } = controller;
    let accepted = false;
    setBusy(true);
    setError("");
    setMessage("");
    setView(null);
    try {
      if (action !== "load") {
        const response = await fetch(`${endpoint}&action=${action}`, { method: "POST", cache: "no-store", signal });
        signal.throwIfAborted();
        if (!response.ok) {
          const result = await response.json().catch(() => null);
          throw new Error(result?.error || "The operation was not accepted.");
        }
        accepted = true;
      }
      const response = await fetch(endpoint, { cache: "no-store", signal });
      signal.throwIfAborted();
      if (!response.ok) throw new Error("Unable to load the server record.");
      const record: ChallengeView | null = await response.json();
      signal.throwIfAborted();
      if (typeof record?.status !== "string" || record.executionAuthorization !== "NOT_GRANTED") {
        throw new Error("The server returned an invalid control record.");
      }
      setView(record);
      if (accepted) setMessage("Operation accepted. The current server record is shown below after refresh.");
    } catch (cause) {
      if (signal.aborted) return;
      if (accepted) setMessage("Operation accepted. Refresh to load the current server record.");
      setError(cause instanceof Error ? cause.message : "Unable to complete the request.");
    } finally {
      active.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  return <section className="space-y-3 border-t border-navy-700 pt-4" aria-label="DNS control challenge">
    <h3 className="text-sm font-semibold text-white">DNS control challenge</h3>
    <p className="text-sm text-slate-400">Issue a short-lived server record for this exact target. Only an administrator of a deployment-approved hostname can request a TXT lookup. DNS evidence is not consent to security testing, and live scanning remains paused.</p>
    <div className="flex flex-wrap gap-2">
      <Button type="button" variant="outline" disabled={busy} onClick={() => void run("load")}>Refresh record</Button>
      <Button type="button" variant="outline" disabled={busy} onClick={() => void run("issue")}>Issue / replace challenge</Button>
      <Button type="button" variant="outline" disabled={busy || view?.status !== "PENDING" || !view.verificationAvailable} onClick={() => void run("check")}>Check DNS record</Button>
      <Button type="button" variant="outline" disabled={busy || !view || ["NOT_ISSUED", "REVOKED"].includes(view.status)} onClick={() => void run("revoke")}>Revoke record</Button>
    </div>
    {busy && <p role="status" className="text-sm text-slate-300">Working with the server record…</p>}
    {error && <p role="alert" className="text-sm text-rose-300">{error} Refresh the record before retrying.</p>}
    {message && <p role="status" className="text-sm text-slate-300">{message}</p>}
    {view && <div className="space-y-2 text-sm text-slate-200" aria-live="polite">
      <p><strong>Last reported state:</strong> {statusLabels[view.status] || "Unknown"}</p>
      <p>Execution permission: not granted.</p>
      {view.status === "PENDING" && <>
        <p>Publish this TXT record only for a hostname you are authorized to administer. Replacing the challenge invalidates the old one.</p>
        <dl className="space-y-1 break-all"><dt className="text-slate-400">DNS record name</dt><dd className="font-mono">{view.recordName}</dd><dt className="text-slate-400">TXT value</dt><dd className="font-mono">{view.recordValue}</dd></dl>
        {!view.verificationAvailable && <p>DNS checks are disabled for this hostname by deployment policy.</p>}
      </>}
      {view.expiresAt && <p>Expires: <time dateTime={view.expiresAt}>{view.expiresAt}</time> (UTC)</p>}
      {view.observedAt && <p>Historical DNS observation: <time dateTime={view.observedAt}>{view.observedAt}</time> (UTC). Not a continuous ownership check.</p>}
    </div>}
  </section>;
}

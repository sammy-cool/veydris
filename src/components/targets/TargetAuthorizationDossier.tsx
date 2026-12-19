"use client";

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { buildTargetAuthorizationDossier, matchesCurrentDossierScope, type DossierScope } from "@/lib/domain/targetAuthorizationDossier";
import { TargetConsentReview } from "./TargetConsentReview";
import { TargetControlChallenge } from "./TargetControlChallenge";
import type { TargetDto } from "@/types";

const fieldClass = "min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-sm text-white focus-visible:ring-2 focus-visible:ring-brand-400";

function DossierForm({ scope }: Readonly<{ scope: DossierScope }>) {
  const [approvalReference, setApprovalReference] = useState("");
  const [ownerReference, setOwnerReference] = useState("");
  const [expiresOnUtc, setExpiresOnUtc] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  function invalidate() {
    setConfirmed(false);
    setMessage("");
    setError("");
  }

  function exportDraft(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    setError("");
    try {
      const draft = buildTargetAuthorizationDossier({ scope, approvalReference, ownerReference, expiresOnUtc, confirmed });
      if (!matchesCurrentDossierScope(draft, scope)) throw new Error("The draft is stale. Prepare it again.");
      const objectUrl = URL.createObjectURL(new Blob([JSON.stringify(draft, null, 2)], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = "veydris-target-authorization-draft.json";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      setMessage("Draft export requested. Ownership remains unverified and execution permission is not granted.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to prepare draft.");
    }
  }

  return <form className="space-y-3" onSubmit={exportDraft}>
    <dl className="rounded-lg border border-navy-800 p-3 text-sm space-y-2">
      <div><dt className="text-slate-400 text-xs">Exact registered URL</dt><dd className="break-all text-white">{scope.url}</dd></div>
      <div><dt className="text-slate-400 text-xs">Environment</dt><dd className="text-white capitalize">{scope.environment}</dd></div>
      <div><dt className="text-slate-400 text-xs">Ownership / execution</dt><dd className="text-white">Not verified / Not granted</dd></div>
    </dl>
    <p className="text-xs text-slate-400">Only an exact registered HTTPS URL without credentials, wildcards, query strings or fragments is eligible for this draft. It does not include subdomains or redirect destinations.</p>
    <div className="grid gap-3 sm:grid-cols-2">
      <label className="flex flex-col gap-1 text-sm text-slate-200">Asset owner reference<input required maxLength={120} className={fieldClass} value={ownerReference} onChange={(event) => { setOwnerReference(event.target.value); invalidate(); }} placeholder="e.g. PLATFORM-TEAM" /></label>
      <label className="flex flex-col gap-1 text-sm text-slate-200">Approval record reference<input required maxLength={120} className={fieldClass} value={approvalReference} onChange={(event) => { setApprovalReference(event.target.value); invalidate(); }} placeholder="e.g. SEC-123" /></label>
    </div>
    <label className="flex flex-col gap-1 text-sm text-slate-200">Review expiry (00:00 UTC on selected date)<input required type="date" className={fieldClass} value={expiresOnUtc} onChange={(event) => { setExpiresOnUtc(event.target.value); invalidate(); }} /></label>
    <p className="text-xs text-slate-400">Use non-secret record identifiers only, not tokens, credentials or approval documents. The review window cannot exceed 30 days.</p>
    <label className="flex min-h-11 items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />I understand that this is a local planning record, not proof of ownership or permission to execute a scan.</label>
    <Button type="submit" variant="outline" disabled={!confirmed}>Export authorization draft (JSON)</Button>
    {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    {message && <p role="status" className="text-sm text-slate-300">{message}</p>}
  </form>;
}

export function TargetAuthorizationDossier({ targets, workspaceId }: Readonly<{ targets: TargetDto[]; workspaceId: string }>) {
  const [selectedId, setSelectedId] = useState("");
  const scopedTargets = targets.filter((item) => item.workspaceId === workspaceId);
  const target = scopedTargets.find((item) => item.id === selectedId);
  return <Card><CardContent className="space-y-3">
    <h2 className="font-semibold text-white">Target authorization planning</h2>
    <p className="text-sm text-slate-400">Prepare a scope-bound review packet for independent ownership and consent review. The local draft makes no target requests, stores no approval on the server and cannot unlock live scanning. The separate DNS challenge records limited hostname-control evidence.</p>
    <label className="flex flex-col gap-1 text-sm text-slate-200">Registered target<select className={fieldClass} value={target?.id ?? ""} onChange={(event) => setSelectedId(event.target.value)}>
      <option value="">Choose a target</option>
      {scopedTargets.map((item) => <option key={item.id} value={item.id}>{item.name} — {item.url}</option>)}
    </select></label>
    {target && <DossierForm key={JSON.stringify([workspaceId, target.id, target.url, target.environment])} scope={{ workspaceId, targetId: target.id, url: target.url, environment: target.environment }} />}
    {target && <TargetControlChallenge key={JSON.stringify([workspaceId, target.id, target.url, target.environment])} targetId={target.id} />}
    {target && <TargetConsentReview key={JSON.stringify([workspaceId, target.id, target.url, target.environment])} targetId={target.id} />}
    <p className="text-xs text-slate-400">Keep the original authorization record separately. Do not export a URL containing a secret path segment. Drafts are not persisted, signed, verified or revocable within Veydris.</p>
  </CardContent></Card>;
}

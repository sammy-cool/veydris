"use client";

import Link from "next/link";
import { useState } from "react";
import { ReleaseReview } from "@/app/review/ReleaseReview";

import { GitHubCommitCheck } from "./GitHubCommitCheck";
import { githubCommitReference, type GitHubCommitEvidence } from "@/lib/review/githubCommit";
import type { ReviewContext, ReviewTarget } from "@/lib/stress/localReview";
const field = "mt-2 block w-full rounded-lg border border-slate-600 bg-navy-950 p-3 text-white";

export function WorkspaceReview({ targets, pagination }: Readonly<{ targets: ReviewTarget[]; pagination?: React.ReactNode }>) {
  const [id, select] = useState("");
  const [url, setUrl] = useState("");
  const [scope, begin] = useState<ReviewContext>();
  const [evidence, setEvidence] = useState<GitHubCommitEvidence>();
  const selected = targets.find(t => t.id === id);
  const valid = !url.trim() || Boolean(githubCommitReference(url));

  if (scope) return <div className="space-y-5">
    <div className="space-y-2 rounded-xl border border-brand-500/40 p-4 text-sm">
      <strong className="block break-words text-white">{scope.target.name} · {scope.target.environment}</strong>
      {scope.commitUrl && <a className="block text-brand-300 underline" href={scope.commitUrl} target="_blank" rel="noopener noreferrer">View supplied commit on GitHub ↗</a>}
      {scope.commitUrl && <GitHubCommitCheck targetId={scope.target.id} commitUrl={scope.commitUrl} evidence={evidence} onEvidence={setEvidence} />}
      <p>The review records local tests. GitHub evidence describes the supplied commit and its reported check runs. The deployed build and local test revision remain unverified.</p>
      <details><summary className="cursor-pointer">Change app or build</summary>
        <p>Download your review first. Starting over clears the measurements and notes.</p>
        <button className="min-h-11 underline" onClick={() => { begin(undefined); setUrl(""); setEvidence(undefined); }}>Clear and start over</button>
      </details>
    </div>
    <ReleaseReview context={evidence ? { ...scope, gitHubCommit: evidence } : scope} />
  </div>;

  return <section className="space-y-5 rounded-xl border border-navy-700 bg-navy-900 p-5 text-sm text-slate-200">
    {targets.length ? <>
      <label className="block">Registered application
        <select className={field} value={id} onChange={e => { select(e.target.value); setUrl(""); }}>
          <option value="">Choose an application</option>
          {targets.map(t => <option key={t.id} value={t.id}>{t.name} · {t.environment} · {t.id.slice(-6)}</option>)}
        </select>
      </label>
      <label className="block">GitHub commit URL (optional)
        <input className={field} value={url} type="url" autoComplete="off" maxLength={260}
          aria-invalid={!valid} aria-describedby="commit-info" onChange={e => setUrl(e.target.value)} />
      </label>
      <p id="commit-info">Use the full commit link with a 40-character SHA. Leave out tokens. The report includes the link as a reference. You can check a public commit after starting the review if the repository is enabled.</p>
      {!valid && <p role="alert">Use https://github.com/owner/repository/commit/ followed by the full commit SHA.</p>}
      <button disabled={!valid || !selected} className="min-h-11 rounded-lg bg-white px-4 font-semibold text-navy-950 disabled:opacity-50"
        onClick={() => selected && begin({target:selected, commitUrl:url.trim() || null})}>Start workspace review</button>
    </> : <p>No registered applications in this workspace. Register one to label your review, or start a standalone check.</p>}
    {pagination}
    <div className="flex flex-wrap gap-4 text-brand-300 underline">
      <Link href="/dashboard/targets">Manage applications</Link><Link href="/review">Standalone check</Link>
    </div>
  </section>;
}

"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import {
  githubCommitEvidencePath, githubCommitEvidenceSchema, githubCommitReference, type GitHubCheckEvidence, type GitHubCommitEvidence,
} from "@/lib/review/githubCommit";

function CheckRuns({ checks }: Readonly<{ checks: GitHubCheckEvidence }>) {
  if (checks.state === "unavailable") {
    return <p>GitHub check results were unavailable. Recheck or open the commit on GitHub.</p>;
  }
  if (!checks.runs.length) return <p>GitHub returned no check runs for this commit.</p>;

  const failure = checks.runs.find(run => run.conclusion === "failure" || run.conclusion === "timed_out");
  return (
    <div className="space-y-2">
      {failure && <p className="break-words"><strong>Review first:</strong> {failure.name} · {failure.conclusion?.replaceAll("_", " ")}</p>}
      <details>
        <summary className="flex min-h-11 cursor-pointer items-center underline">See GitHub checks ({checks.runs.length} of {checks.total})</summary>
        <ul className="space-y-1">
          {checks.runs.map(run =>
            <li key={run.id} className="break-words">{run.name} · {(run.conclusion ?? run.status).replaceAll("_", " ")}</li>
          )}
        </ul>
      </details>
    </div>
  );
}

export function GitHubCommitCheck({ targetId, commitUrl, evidence, onEvidence }: Readonly<{
  targetId: string;
  commitUrl: string;
  evidence?: GitHubCommitEvidence;
  onEvidence: (result?: GitHubCommitEvidence) => void;
}>) {
  const active = useRef<AbortController | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => () => active.current?.abort(), []);

  async function check() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    onEvidence(undefined);
    setError("");
    setLoading(true);
    try {
      const response = await fetch(githubCommitEvidencePath, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetId, commitUrl }),
        signal: controller.signal,
        cache: "no-store",
      });
      if (controller.signal.aborted) return;
      if (response.status === 401) {
        window.location.assign("/review/session");
        return;
      }
      const data = await response.json().catch(() => null);
      if (controller.signal.aborted) return;
      if (!response.ok) {
        setError(typeof data?.error === "string" ? data.error : "Commit check unavailable. Try again.");
        return;
      }
      const parsed = githubCommitEvidenceSchema.safeParse(data);
      const reference = githubCommitReference(commitUrl);
      if (!parsed.success || parsed.data.sha !== reference?.sha || parsed.data.repository !== reference.repository) {
        setError("GitHub evidence did not match this review. Try again.");
        return;
      }
      onEvidence(parsed.data);
    } catch {
      if (!controller.signal.aborted) setError("Could not reach the commit check. Try again.");
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  return (
    <div className="space-y-2">
      <Button variant="outline" type="button" isLoading={loading} onClick={check}>
        {evidence ? "Check GitHub again" : "Check commit and CI"}
      </Button>
      {error && <p role="alert" className="text-rose-200">{error}</p>}
      {evidence && <div className="space-y-2">
        <p role="status" className="break-words">
          GitHub returned this commit for <strong>{evidence.repository}</strong>. Checked{" "}
          <time dateTime={evidence.checkedAt}>{new Date(evidence.checkedAt).toUTCString()}</time>.
        </p>
        <CheckRuns checks={evidence.checks} />
      </div>}
    </div>
  );
}

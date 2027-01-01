import { readBoundedJsonObject } from "@/lib/api/boundedJson";
import type { GitHubCommitEvidence } from "./githubCommit";

export class GitHubCommitLookupError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
  }
}

const deadlineMs = 5000;

function rejectResponse(response: Response): never {
  void response.body?.cancel().catch(() => {});
  if (response.status === 404) {
    throw new GitHubCommitLookupError("GitHub could not find this public commit. Check the link or repository visibility.", 404);
  }
  if (response.status === 429 || response.headers.get("x-ratelimit-remaining") === "0") {
    throw new GitHubCommitLookupError("GitHub is rate limiting requests. Try again later.", 429);
  }
  throw new GitHubCommitLookupError("GitHub could not complete the lookup. Try again later.", 502);
}

/** Read only the identity fields needed for this review. No redirects, credentials or retries. */
export async function lookUpPublicCommit(
  reference: { repository: string; sha: string },
  signal: AbortSignal,
): Promise<GitHubCommitEvidence> {
  const { repository, sha } = reference;
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(deadlineMs)]);
  const endpoint = "/repos/" + repository.split("/").map(encodeURIComponent).join("/") + "/git/commits/" + encodeURIComponent(sha);
  const response = await fetch("https://api.github.com" + endpoint, {
    signal: deadline,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10" },
  });
  if (!response.ok) rejectResponse(response);

  const body = await readBoundedJsonObject(
    { headers: response.headers, body: response.body, bodyUsed: response.bodyUsed, signal: deadline },
    64 * 1024,
    deadlineMs,
  );
  const expected = `https://github.com/${repository}/commit/${sha}`;
  if (body.sha !== sha || typeof body.html_url !== "string" || body.html_url.toLowerCase() !== expected.toLowerCase()) {
    throw new GitHubCommitLookupError("GitHub did not return the requested repository and commit.", 502);
  }
  return { basis: "PUBLIC_GITHUB_COMMIT", repository, sha, checkedAt: new Date().toISOString() };
}

import { readBoundedJsonObject } from "@/lib/api/boundedJson";
import { z } from "zod";
import {
  GITHUB_CHECK_RUN_LIMIT, githubCheckEvidenceSchema, type GitHubCheckEvidence, type GitHubCommitEvidence,
} from "./githubCommit";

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

async function githubJson(endpoint: string, deadline: AbortSignal) {
  const response = await fetch("https://api.github.com" + endpoint, {
    signal: deadline,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10" },
  });
  if (!response.ok) rejectResponse(response);

  return readBoundedJsonObject(
    { headers: response.headers, body: response.body, bodyUsed: response.bodyUsed, signal: deadline },
    64 * 1024,
    deadlineMs,
  );
}

const providerChecks = z.object({
  total_count: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  check_runs: z.array(z.object({
    id: z.number(), name: z.string(), status: z.string(), conclusion: z.string().nullable(), head_sha: z.string(),
  })).max(GITHUB_CHECK_RUN_LIMIT),
});

async function lookUpCheckRuns(root: string, sha: string, deadline: AbortSignal): Promise<GitHubCheckEvidence> {
  try {
    const body = await githubJson(`${root}/commits/${sha}/check-runs?filter=latest&per_page=${GITHUB_CHECK_RUN_LIMIT}`, deadline);
    const { total_count, check_runs } = providerChecks.parse(body);
    if (check_runs.some(run => run.head_sha !== sha)) return { state: "unavailable" };

    return githubCheckEvidenceSchema.parse({
      state: "available",
      total: total_count,
      runs: check_runs.map(({ id, name, status, conclusion }) => ({
        id, name: name.replace(/[\p{Cc}\p{Cf}]/gu, "").trim().slice(0, 160), status, conclusion,
      })),
    });
  } catch {
    return { state: "unavailable" };
  }
}

/** Check commit identity first. An unavailable CI response must not erase valid commit evidence. */
export async function lookUpPublicCommit(
  reference: { repository: string; sha: string },
  signal: AbortSignal,
): Promise<GitHubCommitEvidence> {
  const { repository, sha } = reference;
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(deadlineMs)]);
  const root = "/repos/" + repository.split("/").map(encodeURIComponent).join("/");
  const body = await githubJson(`${root}/git/commits/${encodeURIComponent(sha)}`, deadline);
  const expected = `https://github.com/${repository}/commit/${sha}`;
  if (body.sha !== sha || typeof body.html_url !== "string" || body.html_url.toLowerCase() !== expected.toLowerCase()) {
    throw new GitHubCommitLookupError("GitHub did not return the requested repository and commit.", 502);
  }
  const checkedAt = new Date().toISOString();
  const checks = await lookUpCheckRuns(root, sha, deadline);
  signal.throwIfAborted();
  return { basis: "PUBLIC_GITHUB_COMMIT", repository, sha, checkedAt, checks };
}

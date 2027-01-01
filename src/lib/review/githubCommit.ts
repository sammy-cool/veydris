import { z } from "zod";

const commitLink = /^https:\/\/github\.com\/([a-z0-9][a-z0-9-]{0,38}\/(?!\.{1,2}\/)[a-z0-9_.-]{1,100})\/commit\/([a-f0-9]{40})$/i;

export function githubCommitReference(link: string) {
  const match = commitLink.exec(link.trim());
  return match ? { repository: match[1], sha: match[2].toLowerCase() } : null;
}

export const GITHUB_CHECK_RUN_LIMIT = 10;
export const githubCheckRunSchema = z.strictObject({
  id: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  name: z.string().trim().min(1).max(160),
  status: z.enum(["queued", "in_progress", "completed", "waiting", "requested", "pending"]),
  conclusion: z.enum([
    "action_required", "cancelled", "failure", "neutral", "skipped", "stale", "success", "timed_out", "startup_failure",
  ]).nullable(),
});
export const githubCheckEvidenceSchema = z.discriminatedUnion("state", [
  z.strictObject({ state: z.literal("unavailable") }),
  z.strictObject({
    state: z.literal("available"),
    total: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
    runs: z.array(githubCheckRunSchema).max(GITHUB_CHECK_RUN_LIMIT),
  }).refine(result => result.runs.length === Math.min(result.total, GITHUB_CHECK_RUN_LIMIT)
    && new Set(result.runs.map(run => run.id)).size === result.runs.length),
]);
export type GitHubCheckEvidence = z.infer<typeof githubCheckEvidenceSchema>;

export const githubCommitEvidencePath = "/api/review/github-commit";
export const githubCommitEvidenceSchema = z.strictObject({
  basis: z.literal("PUBLIC_GITHUB_COMMIT"),
  repository: z.string(),
  sha: z.string().regex(/^[a-f0-9]{40}$/),
  checkedAt: z.iso.datetime(),
  checks: githubCheckEvidenceSchema,
});
export type GitHubCommitEvidence = z.infer<typeof githubCommitEvidenceSchema>;

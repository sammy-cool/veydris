import { z } from "zod";

const commitLink = /^https:\/\/github\.com\/([a-z0-9][a-z0-9-]{0,38}\/(?!\.{1,2}\/)[a-z0-9_.-]{1,100})\/commit\/([a-f0-9]{40})$/i;

export function githubCommitReference(link: string) {
  const match = commitLink.exec(link.trim());
  return match ? { repository: match[1], sha: match[2].toLowerCase() } : null;
}

export const githubCommitEvidencePath = "/api/review/github-commit";
export const githubCommitEvidenceSchema = z.strictObject({
  basis: z.literal("PUBLIC_GITHUB_COMMIT"),
  repository: z.string(),
  sha: z.string().regex(/^[a-f0-9]{40}$/),
  checkedAt: z.iso.datetime(),
});
export type GitHubCommitEvidence = z.infer<typeof githubCommitEvidenceSchema>;

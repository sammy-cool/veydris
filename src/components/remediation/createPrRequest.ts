import type { VulnerabilityDto } from "@/types";

interface ReviewedPrInput {
  repo: string;
  filePath: string;
  remediatedContent: string;
  githubToken: string;
  dryRun: boolean;
  expectedBaseSha?: string;
  expectedFileSha?: string;
  vulnerability: Pick<VulnerabilityDto, "title" | "affectedUrl" | "cweId">;
}

/** Build a PR only from the complete file explicitly supplied in the review form. */
export function createPrRequest(input: ReviewedPrInput) {
  const repo = input.repo.trim();
  const filePath = input.filePath.trim().replace(/\\/g, "/");
  if (repo.length > 120 || !/^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(repo)) {
    throw new Error("Enter the target repository in owner/repo format.");
  }
  if (!filePath || filePath.length > 500 || filePath.startsWith("/") || /^[a-zA-Z]:/.test(filePath)
    || /[\u0000-\u001f\u007f]/.test(filePath)
    || filePath.split("/").some((part) => !part || part === "." || part === "..")) {
    throw new Error("Enter a relative repository file path without traversal or empty path segments.");
  }
  if (!input.remediatedContent.trim()) {
    throw new Error("Provide the complete reviewed replacement file before preparing a pull request.");
  }
  if (new TextEncoder().encode(input.remediatedContent).byteLength > 500_000) {
    throw new Error("Replacement file content exceeds the 500 KB limit.");
  }
  const githubToken = input.githubToken.trim();
  if (!input.dryRun && (!githubToken || !/^[0-9a-f]{40}$/.test(input.expectedBaseSha ?? "") || !/^[0-9a-f]{40}$/.test(input.expectedFileSha ?? ""))) {
    throw new Error("Live draft PRs require a credential and reviewed base commit and file blob SHAs.");
  }
  return {
    repo,
    filePath,
    remediatedContent: input.remediatedContent,
    githubToken: input.dryRun ? undefined : githubToken,
    expectedBaseSha: input.expectedBaseSha || undefined,
    expectedFileSha: input.expectedFileSha || undefined,
    dryRun: input.dryRun,
    prTitle: "[Security review] Reviewed replacement file",
    prBody: "## Reviewed replacement file\nCaller-supplied content. Not an independently verified fix. Review the original finding and run repository checks before merging.",
  };
}

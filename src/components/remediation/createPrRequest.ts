import type { VulnerabilityDto } from "@/types";

interface ReviewedPrInput {
  repo: string;
  filePath: string;
  remediatedContent: string;
  githubToken: string;
  dryRun: boolean;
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
  return {
    repo,
    filePath,
    remediatedContent: input.remediatedContent,
    githubToken: githubToken || undefined,
    dryRun: input.dryRun || !githubToken,
    prTitle: `[Security Fix] ${input.vulnerability.title} (${input.vulnerability.cweId || "CWE"})`,
    prBody: `## Reviewed security remediation\nAddresses ${input.vulnerability.title} detected on ${input.vulnerability.affectedUrl}.\n\nThe replacement file was supplied for review in Veydris. Review the pull request and run the repository checks before merging.`,
  };
}

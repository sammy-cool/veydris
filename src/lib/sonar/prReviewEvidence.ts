/** Treat supplied PR metadata as text, not as executable Markdown or HTML. */
export function markdownText(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/[&<>`|@*_[\]()!~\\]/g, (char) => `&#${char.charCodeAt(0)};`);
}

export function prEvidenceContext(repo?: string, pullRequest?: number, commitSha?: string) {
  return {
    repo: repo ?? null,
    pullRequest: pullRequest ?? null,
    commitSha: commitSha ?? null,
    evidenceBasis: "CALLER_SUPPLIED_FILES" as const,
    repositoryVerified: false,
    releaseApproved: false,
  };
}

export function localSecurityGate(blockers: number, criticals: number, vulnerabilities: number): "PASSED" | "FAILED" {
  return blockers === 0 && criticals === 0 && vulnerabilities === 0 ? "PASSED" : "FAILED";
}

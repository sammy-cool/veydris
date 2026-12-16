import { randomUUID } from "node:crypto";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export interface SecurityPrOptions {
  workspaceId?: string;
  repo: string; // e.g. "veydris/security-target"
  githubToken?: string;
  baseBranch?: string; // default "main"
  branchName?: string;
  commitMessage?: string;
  filePath: string;
  remediatedContent: string;
  prTitle: string;
  prBody: string;
  dryRun?: boolean;
}

export interface SecurityPrResult {
  success: boolean;
  mode: "LIVE" | "DRY_RUN";
  prNumber?: number;
  prUrl?: string;
  branchName: string;
  commitSha?: string;
  error?: string;
  instructions?: string;
}

/**
 * Autonomous GitHub Pull Request Remediation Bot
 * Connects the automated patch generator directly to GitHub API to create remediation PRs.
 */
export class GitHubPrBot {
  private static async executeDryRunPr(params: {
    workspaceId?: string;
    repo: string;
    baseBranch: string;
    branchName: string;
    commitMessage: string;
    normalizedPath: string;
    prBody: string;
  }): Promise<SecurityPrResult> {
    const { workspaceId, repo, baseBranch, branchName, commitMessage, normalizedPath } = params;
    const quoteArg = (val: string) => `'${val.replace(/'/g, "'\\''")}'`;
    const instructions = `# Local Git Remediation Instructions
git checkout -b ${quoteArg(branchName)}
# Apply security remediation to ${normalizedPath}
git add ${quoteArg(normalizedPath)}
git commit -m ${quoteArg(commitMessage)}
git push origin ${quoteArg(branchName)}
# Create PR targeting ${quoteArg(baseBranch)}`;

    await recordAuditEvent({
      workspaceId,
      actor: "GitHub Remediation Bot",
      action: "REMEDIATION_PR_SIMULATED",
      targetName: repo,
      severity: "INFO",
      details: { repo, branchName, filePath: normalizedPath, mode: "DRY_RUN" },
    });

    return {
      success: true,
      mode: "DRY_RUN",
      branchName,
      prUrl: `https://github.com/${repo}/compare/${encodeURIComponent(baseBranch)}...${encodeURIComponent(branchName)}?expand=1`,
      instructions,
    };
  }

  private static async resolveBaseBranchSha(
    encodedRepoPath: string,
    baseBranch: string,
    branchName: string,
    headers: Record<string, string>
  ): Promise<{ baseSha?: string; errorResult?: SecurityPrResult }> {
    const branchRes = await fetch(
      `https://api.github.com/repos/${encodedRepoPath}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
      { headers, signal: AbortSignal.timeout(6000) }
    );
    if (!branchRes.ok) {
      await branchRes.body?.cancel().catch(() => {});
      return {
        errorResult: {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Failed to resolve base branch '${baseBranch}' (HTTP ${branchRes.status}). Verify token repository access permissions.`,
        },
      };
    }
    const branchData = await branchRes.json();
    const baseSha = branchData.object?.sha;
    if (!baseSha) {
      return {
        errorResult: {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Could not retrieve commit SHA for branch '${baseBranch}'.`,
        },
      };
    }
    return { baseSha };
  }

  public static async createSecurityPr(options: SecurityPrOptions): Promise<SecurityPrResult> {
    const {
      workspaceId,
      repo,
      githubToken,
      baseBranch = "main",
      filePath,
      remediatedContent,
      prTitle,
      prBody,
      dryRun = false,
    } = options;

    const normalizedPath = filePath.replace(/\\/g, "/").replace(/^\/+/, "");
    const branchName = (options.branchName || `veydris/security-fix-${randomUUID()}`).replace(/[\r\n]/g, "");
    const mode: SecurityPrResult["mode"] = dryRun || !githubToken ? "DRY_RUN" : "LIVE";

    if (branchName === baseBranch) {
      return {
        success: false,
        mode,
        branchName,
        error: "The remediation branch must be different from the base branch.",
      };
    }

    if (!normalizedPath || normalizedPath.split("/").some((seg) => seg === ".." || seg === ".")) {
      return {
        success: false,
        mode,
        branchName,
        error: `Invalid repository filePath '${filePath}'. Relative traversal segments are prohibited.`,
      };
    }

    const commitMessage = (options.commitMessage || `fix(security): automated remediation for ${normalizedPath}`).replace(/[\r\n]/g, " ");

    if (dryRun || !githubToken) {
      return this.executeDryRunPr({
        workspaceId,
        repo,
        baseBranch,
        branchName,
        commitMessage,
        normalizedPath,
        prBody,
      });
    }

    const repoParts = repo.split("/");
    const owner = repoParts[0]?.trim();
    const repoName = repoParts[1]?.trim();
    if (repoParts.length !== 2 || !owner || !repoName) {
      return {
        success: false,
        mode: "LIVE",
        branchName,
        error: `Invalid repository format '${repo}'. Expected 'owner/repo'.`,
      };
    }

    const encodedRepoPath = `${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}`;
    const encodedBranchName = encodeURIComponent(branchName);
    const encodedFilePath = normalizedPath.split("/").map(encodeURIComponent).join("/");

    const headers: Record<string, string> = {
      Authorization: `Bearer ${githubToken.trim()}`,
      Accept: "application/vnd.github.v3+json",
      "User-Agent": "Veydris-Security-Bot/1.0",
    };

    try {
      const { baseSha, errorResult } = await this.resolveBaseBranchSha(encodedRepoPath, baseBranch, branchName, headers);
      if (errorResult || !baseSha) return errorResult!;

      // Step B: Create new branch ref
      const createRefRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/git/refs`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ref: `refs/heads/${branchName}`, sha: baseSha }),
        signal: AbortSignal.timeout(6000),
      });

      // An existing branch belongs to another change. Never commit to it after
      // a failed creation attempt, including GitHub's 422 validation response.
      if (!createRefRes.ok) {
        await createRefRes.body?.cancel().catch(() => {});
        return {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Failed to create Git branch '${branchName}' (HTTP ${createRefRes.status}).`,
        };
      }
      await createRefRes.body?.cancel().catch(() => {});

      // Step C: Check if file already exists to get its blob SHA (required for update)
      let fileSha: string | undefined;
      const fileRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/contents/${encodedFilePath}?ref=${encodedBranchName}`, {
        headers,
        signal: AbortSignal.timeout(6000),
      }).catch(() => null);

      if (fileRes?.ok) {
        const fileData = await fileRes.json();
        fileSha = fileData.sha;
      }

      // Step D: Commit remediated content
      const commitRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/contents/${encodedFilePath}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({
          message: commitMessage,
          content: Buffer.from(remediatedContent).toString("base64"),
          branch: branchName,
          ...(fileSha ? { sha: fileSha } : {}),
        }),
        signal: AbortSignal.timeout(8000),
      });

      if (!commitRes.ok) {
        await commitRes.body?.cancel().catch(() => {});
        return {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Failed to commit remediated content to '${filePath}' (HTTP ${commitRes.status}).`,
        };
      }

      const commitData = await commitRes.json();
      const newSha = commitData.commit?.sha;

      // Step E: Open Pull Request
      const prRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/pulls`, {
        method: "POST",
        headers,
        body: JSON.stringify({ title: prTitle, body: prBody, head: branchName, base: baseBranch }),
        signal: AbortSignal.timeout(8000),
      });

      if (!prRes.ok) {
        await prRes.body?.cancel().catch(() => {});
        return {
          success: false,
          mode: "LIVE",
          branchName,
          commitSha: newSha,
          error: `Branch committed, but failed to open Pull Request (HTTP ${prRes.status}).`,
        };
      }

      const prData = await prRes.json();

      await recordAuditEvent({
        workspaceId,
        actor: "GitHub Remediation Bot",
        action: "REMEDIATION_PR_CREATED",
        targetName: repo,
        severity: "INFO",
        details: { repo, prNumber: prData.number, prUrl: prData.html_url, branchName },
      });

      return {
        success: true,
        mode: "LIVE",
        prNumber: prData.number,
        prUrl: prData.html_url,
        branchName,
        commitSha: newSha,
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Network timeout";
      return {
        success: false,
        mode: "LIVE",
        branchName,
        error: `GitHub API communication failed: ${msg}`,
      };
    }
  }
}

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

    const timestamp = Date.now();
    const branchName = options.branchName || `veydris/security-fix-${timestamp.toString().slice(-6)}`;
    const commitMessage = options.commitMessage || `fix(security): automated remediation for ${filePath}`;

    // 1. Dry-Run / Local Simulation Mode (Default if no token is provided)
    if (dryRun || !githubToken) {
      const instructions = `# Local Git Remediation Instructions
git checkout -b ${branchName}
# Apply security remediation to ${filePath}
git add ${filePath}
git commit -m "${commitMessage}"
git push origin ${branchName}
# Create PR targeting '${baseBranch}'`;

      await recordAuditEvent({
        workspaceId,
        actor: "GitHub Remediation Bot",
        action: "REMEDIATION_PR_SIMULATED",
        targetName: repo,
        severity: "INFO",
        details: { repo, branchName, filePath, mode: "DRY_RUN" },
      });

      return {
        success: true,
        mode: "DRY_RUN",
        branchName,
        prUrl: `https://github.com/${repo}/compare/${baseBranch}...${branchName}?expand=1`,
        instructions,
      };
    }

    // 2. Live GitHub REST API Execution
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
    const encodedBaseBranch = encodeURIComponent(baseBranch);
    const encodedBranchName = encodeURIComponent(branchName);
    const encodedFilePath = filePath.split("/").map(encodeURIComponent).join("/");

    const headers: Record<string, string> = {
      Authorization: `Bearer ${githubToken.trim()}`,
      Accept: "application/vnd.github.v3+json",
      "User-Agent": "Veydris-Security-Bot/1.0",
    };

    try {
      // Step A: Get base branch commit SHA
      const branchRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/git/ref/heads/${encodedBaseBranch}`, {
        headers,
        signal: AbortSignal.timeout(6000),
      });

      if (!branchRes.ok) {
        return {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Failed to resolve base branch '${baseBranch}' (HTTP ${branchRes.status}). Verify token repository access permissions.`,
        };
      }

      const branchData = await branchRes.json();
      const baseSha = branchData.object?.sha;

      if (!baseSha) {
        return {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Could not retrieve commit SHA for branch '${baseBranch}'.`,
        };
      }

      // Step B: Create new branch ref
      const createRefRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/git/refs`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ref: `refs/heads/${branchName}`,
          sha: baseSha,
        }),
        signal: AbortSignal.timeout(6000),
      });

      if (!createRefRes.ok && createRefRes.status !== 422) {
        return {
          success: false,
          mode: "LIVE",
          branchName,
          error: `Failed to create Git branch '${branchName}' (HTTP ${createRefRes.status}).`,
        };
      }

      // Step C: Check if file already exists to get its blob SHA (required for update)
      let fileSha: string | undefined;
      const fileRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/contents/${encodedFilePath}?ref=${encodedBranchName}`, {
        headers,
        signal: AbortSignal.timeout(6000),
      }).catch(() => null);

      if (fileRes && fileRes.ok) {
        const fileData = await fileRes.json();
        fileSha = fileData.sha;
      }

      // Step D: Commit remediated content
      const base64Content = Buffer.from(remediatedContent).toString("base64");
      const commitRes = await fetch(`https://api.github.com/repos/${encodedRepoPath}/contents/${encodedFilePath}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({
          message: commitMessage,
          content: base64Content,
          branch: branchName,
          ...(fileSha ? { sha: fileSha } : {}),
        }),
        signal: AbortSignal.timeout(8000),
      });

      if (!commitRes.ok) {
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
        body: JSON.stringify({
          title: prTitle,
          body: prBody,
          head: branchName,
          base: baseBranch,
        }),
        signal: AbortSignal.timeout(8000),
      });

      if (!prRes.ok) {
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

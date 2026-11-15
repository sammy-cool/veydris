import { describe, it, expect } from "vitest";
import { GitHubPrBot } from "@/lib/remediation/githubPrBot";

describe("Remediation Studio & PR Bot Integration", () => {
  it("generates deterministic dry-run pull requests without token requirement", async () => {
    const result = await GitHubPrBot.createSecurityPr({
      repo: "acme-corp/payment-service",
      baseBranch: "main",
      branchName: "veydris/hotfix-sqli-test",
      commitMessage: "fix(security): sanitize database queries",
      filePath: "src/db/queries.ts",
      remediatedContent: "const query = 'SELECT * FROM users WHERE id = $1';",
      prTitle: "[Security Hotfix] Remediate SQLi (CWE-89)",
      prBody: "## Automated Remediation by Veydris",
      dryRun: true,
    });

    expect(result.success).toBe(true);
    expect(result.mode).toBe("DRY_RUN");
    expect(result.branchName).toBe("veydris/hotfix-sqli-test");
    expect(result.prUrl).toContain("github.com/acme-corp/payment-service/compare/");
  });

  it("handles branch name fallback generation when not specified", async () => {
    const result = await GitHubPrBot.createSecurityPr({
      repo: "acme-corp/auth-service",
      filePath: "src/auth/token.ts",
      remediatedContent: "verifyJwt(token, secret);",
      prTitle: "[Security Hotfix] Fix Token Validation",
      prBody: "Automated PR body",
      dryRun: true,
    });

    expect(result.success).toBe(true);
    expect(result.branchName).toContain("veydris/security-fix-");
  });
});

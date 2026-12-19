import { createHash, randomUUID } from "node:crypto";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { executeRevisionPr, validateRevisionInput, type RevisionRequest, type RevisionResult } from "./githubRevision";

export interface SecurityPrOptions {
  workspaceId?: string;
  actor?: string;
  repo: string;
  githubToken?: string;
  baseBranch?: string;
  branchName?: string;
  commitMessage?: string;
  filePath: string;
  remediatedContent: string;
  prTitle: string;
  prBody: string;
  dryRun?: boolean;
  expectedBaseSha?: string;
  expectedFileSha?: string;
  authorize?: () => Promise<boolean>;
  signal?: AbortSignal;
}
export interface SecurityPrResult extends RevisionResult {
  mode: "LIVE" | "DRY_RUN";
  instructions?: string;
  replacementSha256?: string;
}

/** Credential-free planning, or explicitly scoped draft PR creation. Never verifies a fix. */
export class GitHubPrBot {
  public static async createSecurityPr(options: SecurityPrOptions): Promise<SecurityPrResult> {
    const input: RevisionRequest = {
      ...options,
      baseBranch: options.baseBranch ?? "main",
      branchName: options.branchName ?? `veydris/security-fix-${randomUUID()}`,
      filePath: options.filePath.replaceAll("\\", "/"),
      commitMessage: options.commitMessage ?? "fix(security): reviewed replacement file",
    };
    const mode = options.dryRun === false ? "LIVE" : "DRY_RUN";
    const failure: SecurityPrResult = { success: false, mode, stage: "NOT_STARTED", branchName: input.branchName };
    const invalid = validateRevisionInput(input);
    if (invalid) return { ...failure, error: invalid };
    const replacementSha256 = createHash("sha256").update(input.remediatedContent, "utf8").digest("hex");
    if (mode === "DRY_RUN") return this.plan(input, options.actor, replacementSha256);
    if (!options.authorize) return { ...failure, error: "Current repository write authorization is required." };
    const intent = await recordAuditEvent({ workspaceId: input.workspaceId, actor: options.actor, action: "REMEDIATION_PR_REQUESTED", targetName: input.repo, severity: "INFO", details: { branchName: input.branchName, filePath: input.filePath, expectedBaseSha: input.expectedBaseSha, expectedFileSha: input.expectedFileSha, replacementSha256 } });
    if (!intent) return { ...failure, error: "Repository write audit unavailable." };
    const result = await executeRevisionPr(input, { authorize: options.authorize, parentSignal: options.signal });
    const audit = await recordAuditEvent({ workspaceId: input.workspaceId, actor: options.actor, action: "REMEDIATION_PR_OUTCOME", targetName: input.repo, severity: result.success ? "INFO" : "WARNING", details: { stage: result.stage, branchName: result.branchName, commitSha: result.commitSha, prNumber: result.prNumber, replacementSha256 } });
    return { ...result, mode, replacementSha256, ...(!audit ? { error: "Outcome audit unavailable; inspect GitHub before retrying." } : {}) };
  }

  private static async plan(input: RevisionRequest, actor: string | undefined, replacementSha256: string): Promise<SecurityPrResult> {
    const quote = (value: string) => `'${value.replace(/'/g, "'\\''")}'`;
    // Instructions never include a token, source body, or executable unquoted user input.
    const instructions = `# In your authorized local checkout, review the base revision and original file first.\n# Verify replacement SHA-256: ${replacementSha256}\ngit checkout -b ${quote(input.branchName)}\n# Apply the reviewed replacement to the selected path.\ngit --literal-pathspecs add -- ${quote(input.filePath)}\ngit commit -m ${quote(input.commitMessage.replace(/[\r\n]/g, " "))}\n# Inspect the diff and run repository checks before opening a draft PR.`;
    await recordAuditEvent({ workspaceId: input.workspaceId, actor, action: "REMEDIATION_PR_SIMULATED", targetName: input.repo, severity: "INFO", details: { branchName: input.branchName, filePath: input.filePath, replacementSha256 } });
    return { success: true, mode: "DRY_RUN", stage: "NOT_STARTED", branchName: input.branchName, replacementSha256, instructions, prUrl: `https://github.com/${input.repo}/compare/${encodeURIComponent(input.baseBranch)}...${encodeURIComponent(input.branchName)}?expand=1` };
  }
}

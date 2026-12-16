import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { fetchMock, recordAuditEvent } = vi.hoisted(() => ({
  fetchMock: vi.fn<typeof fetch>(),
  recordAuditEvent: vi.fn(),
}));

// Keep these repository-write regressions independent of the application database.
vi.mock("@/lib/audit/auditLogger", () => ({ recordAuditEvent }));

import { GitHubPrBot, type SecurityPrOptions } from "@/lib/remediation/githubPrBot";

const options: SecurityPrOptions = {
  workspaceId: "ws_branch_safety",
  repo: "example/application",
  githubToken: "test-token-never-sent-to-github",
  baseBranch: "main",
  branchName: "veydris/reviewed-fix",
  filePath: "src/security.ts",
  remediatedContent: "export const trustedOrigins = ['https://app.example'];\n",
  prTitle: "Reviewed security fix",
  prBody: "Replace the reviewed file in a new pull request branch.",
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function queueGitHubResponses(createRefStatus = 201) {
  fetchMock
    .mockResolvedValueOnce(jsonResponse({ object: { sha: "a".repeat(40) } }))
    .mockResolvedValueOnce(jsonResponse(
      createRefStatus === 201 ? { ref: "refs/heads/veydris/reviewed-fix" } : { message: "Reference could not be created" },
      createRefStatus
    ))
    .mockResolvedValueOnce(jsonResponse({ sha: "b".repeat(40) }))
    .mockResolvedValueOnce(jsonResponse({ commit: { sha: "c".repeat(40) } }))
    .mockResolvedValueOnce(jsonResponse({ number: 42, html_url: "https://github.com/example/application/pull/42" }, 201));
}

function committedBranches() {
  return fetchMock.mock.calls
    .filter(([, init]) => init?.method === "PUT")
    .map(([, init]) => (JSON.parse(String(init?.body)) as { branch: string }).branch);
}

beforeEach(() => {
  fetchMock.mockReset().mockRejectedValue(new Error("Unexpected mocked GitHub request"));
  recordAuditEvent.mockReset().mockResolvedValue(null);
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("GitHub remediation writes only to a newly created branch", () => {
  it.each([false, true])("rejects the base branch as the remediation branch (dryRun=%s)", async (dryRun) => {
    queueGitHubResponses(422);
    const result = await GitHubPrBot.createSecurityPr({ ...options, branchName: "main", dryRun });

    expect(committedBranches()).toEqual([]);
    expect(result.success).toBe(false);
    expect(result.error).toContain("different from the base branch");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(recordAuditEvent).not.toHaveBeenCalled();
  });

  it.each([422, 403, 500])("stops before inspecting or replacing a file when branch creation returns %s", async (status) => {
    queueGitHubResponses(status);
    const result = await GitHubPrBot.createSecurityPr(options);

    expect(committedBranches()).toEqual([]);
    expect(result.success).toBe(false);
    expect(result.error).toContain(`HTTP ${status}`);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(recordAuditEvent).not.toHaveBeenCalled();
  });

  it("commits the exact supplied content only after creating a distinct branch", async () => {
    queueGitHubResponses();
    const result = await GitHubPrBot.createSecurityPr(options);

    expect(result).toMatchObject({
      success: true,
      mode: "LIVE",
      branchName: options.branchName,
      prNumber: 42,
    });
    expect(fetchMock).toHaveBeenCalledTimes(5);
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
      ref: `refs/heads/${options.branchName}`,
      sha: "a".repeat(40),
    });
    expect(JSON.parse(String(fetchMock.mock.calls[3][1]?.body))).toMatchObject({
      content: Buffer.from(options.remediatedContent).toString("base64"),
      branch: options.branchName,
      sha: "b".repeat(40),
    });
    expect(committedBranches()).toEqual([options.branchName]);
  });

  it("generates distinct branch names even when requests share the same timestamp", async () => {
    vi.spyOn(Date, "now").mockReturnValue(1_700_000_123_456);
    const first = await GitHubPrBot.createSecurityPr({ ...options, branchName: undefined, dryRun: true });
    const second = await GitHubPrBot.createSecurityPr({ ...options, branchName: undefined, dryRun: true });

    expect(first.success).toBe(true);
    expect(second.success).toBe(true);
    expect(first.branchName).not.toBe(second.branchName);
    expect(first.branchName).toMatch(/^veydris\/security-fix-[0-9a-f-]{36}$/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

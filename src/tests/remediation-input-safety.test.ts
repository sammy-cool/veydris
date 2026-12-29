import { beforeEach, describe, expect, it, vi } from "vitest";

const { createSecurityPr, enforceRbac } = vi.hoisted(() => ({
  createSecurityPr: vi.fn(),
  enforceRbac: vi.fn(),
}));

vi.mock("@/lib/auth/rbac", () => ({ enforceRbac }));
vi.mock("@/lib/remediation/githubPrBot", () => ({
  GitHubPrBot: { createSecurityPr },
}));

import { POST } from "@/app/api/remediation/github-pr/route";

const completeRequest = {
  repo: "team/application",
  filePath: "src/security.ts",
  remediatedContent: "export const allowedOrigins = ['https://app.example'];\n",
  dryRun: true,
};

function request(body: unknown) {
  return new Request("https://veydris.test/api/remediation/github-pr", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  enforceRbac.mockResolvedValue({ allowed: true, auth: { workspaceId: "ws_review" } });
  createSecurityPr.mockResolvedValue({ success: true, mode: "DRY_RUN" });
});

describe("Remediation requests preserve explicit file content", () => {
  it.each(["repo", "filePath", "remediatedContent"] as const)(
    "rejects missing %s before creating a branch or commit",
    async (field) => {
      const body: Record<string, unknown> = { ...completeRequest };
      delete body[field];
      expect((await POST(request(body))).status).toBe(400);
      expect(createSecurityPr).not.toHaveBeenCalled();
    }
  );

  it.each([null, 5, {}, "", " \n"])(
    "rejects invalid replacement content %j instead of substituting a placeholder",
    async (remediatedContent) => {
      expect((await POST(request({ ...completeRequest, remediatedContent }))).status).toBe(400);
      expect(createSecurityPr).not.toHaveBeenCalled();
    }
  );

  it.each(["", "/src/security.ts", "../security.ts", "src/../security.ts", "src/security.ts\n"])(
    "rejects invalid file path %j before reaching the repository client",
    async (filePath) => {
      expect((await POST(request({ ...completeRequest, filePath }))).status).toBe(400);
      expect(createSecurityPr).not.toHaveBeenCalled();
    }
  );

  it("defaults to dry-run and discards submitted credentials in previews", async () => {
    const body: Record<string, unknown> = { ...completeRequest };
    delete body.dryRun;
    expect((await POST(request({ ...body, githubToken: "never-forward" }))).status).toBe(200);
    expect(createSecurityPr).toHaveBeenCalledWith(expect.objectContaining({ dryRun: true, githubToken: undefined }));
  });

  it("rejects live requests without a persisted same-origin administrator", async () => {
    expect((await POST(request({ ...completeRequest, dryRun: false }))).status).toBe(403);
    expect(createSecurityPr).not.toHaveBeenCalled();
  });

  it("rejects an ambiguous dryRun value", async () => {
    expect((await POST(request({ ...completeRequest, dryRun: "false" }))).status).toBe(400);
    expect(createSecurityPr).not.toHaveBeenCalled();
  });

  it("applies the content limit to UTF-8 bytes", async () => {
    const remediatedContent = "अ".repeat(170_000);
    expect((await POST(request({ ...completeRequest, remediatedContent }))).status).toBe(413);
    expect(createSecurityPr).not.toHaveBeenCalled();
  });

  it("passes the full reviewed content through without trimming or replacing it", async () => {
    const remediatedContent = "\nexport const enabled = true;\n\n";
    const response = await POST(request({ ...completeRequest, remediatedContent }));
    expect(response.status).toBe(200);
    expect(createSecurityPr).toHaveBeenCalledOnce();
    expect(createSecurityPr).toHaveBeenCalledWith(expect.objectContaining({
      workspaceId: "ws_review",
      repo: completeRequest.repo,
      filePath: completeRequest.filePath,
      remediatedContent,
      dryRun: true,
    }));
  });
});

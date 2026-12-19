import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createPrRequest } from "@/components/remediation/createPrRequest";
import { RemediationStudioModal } from "@/components/remediation/RemediationStudioModal";
import type { VulnerabilityDto } from "@/types";

const vulnerability: VulnerabilityDto = {
  id: "finding-1", targetId: "target-1", title: "Missing security header",
  severity: "MEDIUM", cweId: "CWE-693", cvssScore: 5, status: "OPEN",
  affectedUrl: "https://authorized-target.test", httpMethod: "GET", description: "Header absent",
  detectedAt: "2026-01-01T00:00:00.000Z",
};
const reviewed = {
  repo: "owner/application", filePath: "src/security.ts", githubToken: "", dryRun: true,
  remediatedContent: "\nexport const safe = true;\n\n", vulnerability,
};

describe("Reviewed remediation file submissions", () => {
  it("preserves the entire supplied file and starts in dry-run mode", () => {
    const request = createPrRequest({ ...reviewed, filePath: "src\\security.ts" });
    expect(request).toMatchObject({ repo: "owner/application", filePath: "src/security.ts", dryRun: true });
    expect(request.remediatedContent).toBe(reviewed.remediatedContent);
    expect(request.githubToken).toBeUndefined();
    expect(request.remediatedContent).not.toContain("headers: [");
  });

  it("requires a repository, relative path and nonblank full file instead of supplying placeholders", () => {
    expect(() => createPrRequest({ ...reviewed, repo: "" })).toThrow(/owner\/repo/);
    for (const filePath of ["", "/src/file.ts", "D:\\src\\file.ts", "../file.ts", "src/./file.ts", "src//file.ts", "src/line\nbreak.ts"]) {
      expect(() => createPrRequest({ ...reviewed, filePath })).toThrow(/relative repository file path/);
    }
    expect(() => createPrRequest({ ...reviewed, remediatedContent: " \n\t" })).toThrow(/complete reviewed replacement file/);
  });

  it("enforces the UTF-8 byte limit and rejects an incomplete explicit live request", () => {
    expect(() => createPrRequest({ ...reviewed, remediatedContent: "अ".repeat(170_000) })).toThrow(/500 KB/);
    expect(() => createPrRequest({ ...reviewed, dryRun: false, githubToken: " " })).toThrow(/reviewed base commit/);
    expect(createPrRequest({ ...reviewed, githubToken: "unused" }).githubToken).toBeUndefined();
    expect(createPrRequest({ ...reviewed, dryRun: false, githubToken: " reviewed-token ", expectedBaseSha: "a".repeat(40), expectedFileSha: "b".repeat(40) })).toMatchObject({
      dryRun: false, githubToken: "reviewed-token",
    });
  });

  it("renders empty required review fields and labels generated examples without claiming merge readiness", () => {
    const markup = renderToStaticMarkup(createElement(RemediationStudioModal, {
      isOpen: true, onClose: () => undefined, vulnerability,
    }));
    expect(markup).toMatch(/<input[^>]*id="remediation-repo"[^>]*required=""[^>]*value=""/);
    expect(markup).toMatch(/<input[^>]*id="remediation-filepath"[^>]*required=""[^>]*value=""/);
    expect(markup).toMatch(/<textarea[^>]*id="remediation-file-content"[^>]*required=""[^>]*><\/textarea>/);
    expect(markup).toContain("Illustrative remediation example");
    expect(markup).toContain("The pull request replaces that file with exactly this content.");
    expect(markup).toContain("Remediation verification paused");
    expect(markup).not.toContain("Recheck Endpoint");
    expect(markup).not.toContain("Ready to Merge");
    expect(markup).not.toContain("Sandbox Patch Verification");
  });
});

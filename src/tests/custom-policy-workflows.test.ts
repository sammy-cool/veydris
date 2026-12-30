import { beforeEach, expect, it, vi } from "vitest";
import { CustomRulesScannerPlugin, type CustomSecurityRule } from "@/lib/scanner/customRulesEngine";
import { prisma } from "@/lib/db/prisma";
import { safeScannerFetch } from "@/lib/scanner/safeFetch";

vi.mock("@/lib/db/prisma", () => ({ prisma: { customRule: { findMany: vi.fn() } } }));
vi.mock("@/lib/scanner/safeFetch", async (loadOriginal) => ({
  ...await loadOriginal<typeof import("@/lib/scanner/safeFetch")>(),
  safeScannerFetch: vi.fn(),
}));

const targetUrl = "https://catalog.example.test/";
const workspaceId = "workspace-policy-fixture";
const policy: CustomSecurityRule = {
  id: "header-policy", name: "Require Permissions-Policy", description: "Check the recorded response header.",
  severity: "INFO", matchType: "header_missing", targetHeader: "  Permissions-Policy ", pattern: "",
  remediation: "Configure the Permissions-Policy response header.", enabled: true,
};

beforeEach(() => {
  vi.mocked(prisma.customRule.findMany).mockReset();
  vi.mocked(safeScannerFetch).mockReset();
});

it("honors disabled workspace policies without reading the endpoint", async () => {
  vi.mocked(prisma.customRule.findMany).mockResolvedValue([{
    ...policy, enabled: false, targetHeader: policy.targetHeader ?? null, workspaceId,
    createdAt: new Date(0), updatedAt: new Date(0),
  }]);
  const cancel = vi.fn();
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(new ReadableStream({ cancel })));
  const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl, workspaceId });
  expect(prisma.customRule.findMany).toHaveBeenCalledExactlyOnceWith({ where: { workspaceId } });
  expect(safeScannerFetch).not.toHaveBeenCalled();
  expect(result.findings).toEqual([]);
  expect(result.logs).toContain("[CustomRules] Running 0 enabled enterprise security rules");
});

it("skips policy reads when the supplied review context has already been canceled", async () => {
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(null));
  const controller = new AbortController();
  controller.abort();
  const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl, workspaceId, signal: controller.signal });
  expect(prisma.customRule.findMany).not.toHaveBeenCalled();
  expect(safeScannerFetch).not.toHaveBeenCalled();
  expect(result.findings).toEqual([]);
});

it("preserves an informational policy score and disposes the unread fixture body", async () => {
  const cancel = vi.fn();
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(new ReadableStream({ cancel })));
  const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl });
  expect(result.findings).toEqual([expect.objectContaining({
    title: "[Policy] Require Permissions-Policy", severity: "INFO", cvssScore: 0,
    affectedUrl: targetUrl, remediation: policy.remediation,
  })]);
  expect(safeScannerFetch).toHaveBeenCalledTimes(1);
  expect(cancel).toHaveBeenCalledOnce();
});

it("skips a policy scoped to a different origin and keeps the approved response isolated", async () => {
  const cancel = vi.fn();
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(new ReadableStream({ cancel }), {
    headers: { "Permissions-Policy": "geolocation=()" },
  }));
  const outside = { ...policy, id: "other-origin", path: "https://different.example.test/" };
  const result = await new CustomRulesScannerPlugin([policy, outside]).execute({ targetUrl });
  expect(result.findings).toEqual([]);
  expect(safeScannerFetch).toHaveBeenCalledTimes(1);
  expect(vi.mocked(safeScannerFetch).mock.calls[0][0]).toBe(targetUrl);
  expect(cancel).toHaveBeenCalledOnce();
});

it("skips the endpoint when cancellation happens during policy lookup", async () => {
  vi.mocked(prisma.customRule.findMany).mockResolvedValue([]);
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(null, { headers: { "Permissions-Policy": "geolocation=()" } }));
  const controller = new AbortController();
  const result = new CustomRulesScannerPlugin([policy]).execute({ targetUrl, workspaceId, signal: controller.signal });
  controller.abort();
  expect((await result).findings).toEqual([]);
  expect(safeScannerFetch).not.toHaveBeenCalled();
});

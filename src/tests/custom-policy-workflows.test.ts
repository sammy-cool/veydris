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

it("reads one bounded response for ordinary text and regex policy checks", async () => {
  const file = "catalog policy: REVIEW REQUIRED";
  const response = new Response(file);
  const reader = vi.spyOn(response.body!, "getReader");
  vi.mocked(safeScannerFetch).mockResolvedValue(response);
  const rules: CustomSecurityRule[] = [
    { ...policy, id: "text-note", name: "Review marker", matchType: "body_contains", pattern: "review required" },
    { ...policy, id: "regex-note", name: "Structured policy marker", matchType: "regex", pattern: "policy: review required" },
    { ...policy, id: "invalid-pattern", name: "Malformed policy expression", matchType: "regex", pattern: "[" },
    { ...policy, id: "absent-note", name: "Unavailable marker", matchType: "body_contains", pattern: "unavailable" },
  ];
  const result = await new CustomRulesScannerPlugin(rules).execute({ targetUrl });
  expect(result.findings.map(finding => finding.title)).toEqual(["[Policy] Review marker", "[Policy] Structured policy marker"]);
  expect(reader).toHaveBeenCalledOnce();
  expect(response.body?.locked).toBe(false);
});

it("uses enabled stored policies instead of default rules for the fixture workspace", async () => {
  const stored = {
    ...policy, workspaceId, name: "Recorded status review", targetHeader: null, severity: "LOW",
    matchType: "status_code_equals", pattern: " 203 ", createdAt: new Date(0), updatedAt: new Date(0),
  };
  vi.mocked(prisma.customRule.findMany).mockResolvedValue([stored]);
  const signal = new AbortController().signal;
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(null, { status: 203 }));
  const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl, workspaceId, signal });
  expect(result.findings).toEqual([expect.objectContaining({
    title: "[Policy] Recorded status review", severity: "LOW", cvssScore: 3.1,
  })]);
  expect(vi.mocked(safeScannerFetch).mock.calls[0][1]?.signal).toBe(signal);
});

it("discards a finding when its review is canceled while the fixture body is pending", async () => {
  const controller = new AbortController();
  const reading = Promise.withResolvers<ReadableStreamDefaultController<Uint8Array>>();
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
    pull(stream) { reading.resolve(stream); },
  }, { highWaterMark: 0 })));
  const plugin = new CustomRulesScannerPlugin([{ ...policy, matchType: "body_contains", pattern: "review required" }]);
  const result = plugin.execute({ targetUrl, signal: controller.signal });
  const stream = await reading.promise;
  controller.abort();
  stream.enqueue(new TextEncoder().encode("review required"));
  stream.close();
  expect((await result).findings).toEqual([]);
});

it("ignores an invalid saved header name and continues checking the remaining response policies", async () => {
  const cancel = vi.fn();
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(new ReadableStream({ cancel })));
  const rules: CustomSecurityRule[] = [
    { ...policy, id: "invalid-header", targetHeader: "invalid header name" },
    policy,
  ];
  const result = await new CustomRulesScannerPlugin(rules).execute({ targetUrl });
  expect(result.findings.map(finding => finding.title)).toEqual(["[Policy] Require Permissions-Policy"]);
  expect(cancel).toHaveBeenCalledOnce();
});

it("keeps read failures from generating body findings while allowing response-header checks", async () => {
  const response = new Response(new ReadableStream({
    pull(controller) { controller.error(new Error("Fixture interrupted")); },
  }));
  vi.mocked(safeScannerFetch).mockResolvedValue(response);
  const rules: CustomSecurityRule[] = [
    { ...policy, id: "body-marker", matchType: "body_contains", pattern: "review required" },
    { ...policy, id: "empty-pattern", matchType: "regex", pattern: "   " },
    policy,
  ];
  const result = await new CustomRulesScannerPlugin(rules).execute({ targetUrl });
  expect(result.findings.map(finding => finding.title)).toEqual(["[Policy] Require Permissions-Policy"]);
  expect(response.body?.locked).toBe(false);
});

it("uses the same-origin document's own headers and disposes both unneeded bodies", async () => {
  const cancelRoot = vi.fn();
  const cancelPolicy = vi.fn();
  vi.mocked(safeScannerFetch)
    .mockResolvedValueOnce(new Response(new ReadableStream({ cancel: cancelRoot }), {
      headers: { "Permissions-Policy": "geolocation=()" },
    }))
    .mockResolvedValueOnce(new Response(new ReadableStream({ cancel: cancelPolicy })));
  const definitions = [policy, { ...policy, id: "staff-policy", name: "Staff page header policy", path: "/staff" }];
  const result = await new CustomRulesScannerPlugin(definitions).execute({ targetUrl });
  expect(result.findings).toEqual([expect.objectContaining({
    title: "[Policy] Staff page header policy", affectedUrl: new URL("/staff", targetUrl).href,
  })]);
  expect(vi.mocked(safeScannerFetch).mock.calls.map(([url, init]) => [url, init?.method]))
    .toEqual([[targetUrl, "GET"], [new URL("/staff", targetUrl).href, "GET"]]);
  expect(cancelRoot).toHaveBeenCalledOnce();
  expect(cancelPolicy).toHaveBeenCalledOnce();
});

it("skips an unavailable policy document and an invalid saved path while keeping later checks", async () => {
  vi.mocked(safeScannerFetch)
    .mockResolvedValueOnce(new Response(null))
    .mockRejectedValueOnce(new Error("Fixture document unavailable"));
  const rules = [
    { ...policy, id: "invalid-path", name: "Invalid recorded path", path: "https://[" },
    { ...policy, id: "unavailable-document", name: "Archived policy", path: "/archive" },
    policy,
  ];
  const result = await new CustomRulesScannerPlugin(rules).execute({ targetUrl });
  expect(result.findings.map(finding => finding.title)).toEqual(["[Policy] Require Permissions-Policy"]);
  expect(result.logs).toContain("[CustomRules] Skipping rule 'Invalid recorded path': invalid path 'https://['");
  expect(safeScannerFetch).toHaveBeenCalledTimes(2);
});

it("does not request a document when the input uses a non-HTTP scheme", async () => {
  const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl: "file:///fixture/catalog.html" });
  expect(result.findings).toEqual([]);
  expect(result.logs).toContain("[CustomRules] Invalid target protocol: file:");
  expect(safeScannerFetch).not.toHaveBeenCalled();
});

it("keeps an isolated response-policy review available when stored policies cannot be loaded", async () => {
  vi.mocked(prisma.customRule.findMany).mockRejectedValue(new Error("Fixture store unavailable"));
  vi.mocked(safeScannerFetch).mockResolvedValue(new Response(null));
  const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
  try {
    const result = await new CustomRulesScannerPlugin([policy]).execute({ targetUrl, workspaceId });
    expect(result.findings.map(finding => finding.title)).toEqual(["[Policy] Require Permissions-Policy"]);
    expect(warning).toHaveBeenCalledExactlyOnceWith(
      "[CustomRules] DB load failed, falling back to default rules:", "Fixture store unavailable",
    );
  } finally {
    warning.mockRestore();
  }
});

import { afterEach, describe, expect, it, vi } from "vitest";
import { safeScannerFetch, readBoundedText } from "@/lib/scanner/safeFetch";
import { scannerDeadline, waitForScannerOperation } from "@/lib/scanner/responseLimits";

vi.mock("@/lib/security/ssrfValidator", () => ({
  validateSsrfTarget: vi.fn(async () => ({ valid: true })),
}));
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("scanner resource boundaries", () => {
  it("keeps manual redirects and the request signal after headers", async () => {
    const parent = new AbortController();
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response("body"));
    vi.stubGlobal("fetch", fetchMock);
    await safeScannerFetch("https://example.test", { redirect: "follow", signal: parent.signal }, 5000);
    const options = fetchMock.mock.calls[0][1];
    expect(options?.redirect).toBe("manual");
    expect(options?.signal?.aborted).toBe(false);
    parent.abort();
    expect(options?.signal?.aborted).toBe(true);
  });

  it("does not dispatch requests when preflight is rejected or cancelled", async () => {
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal("fetch", fetchMock);
    vi.mocked(validateSsrfTarget).mockResolvedValueOnce({ valid: false, error: "blocked" });
    await expect(safeScannerFetch("https://example.test")).rejects.toThrow("SSRF Security Violation");
    const parent = new AbortController();
    vi.mocked(validateSsrfTarget).mockImplementationOnce(() => new Promise(() => {}));
    const pending = safeScannerFetch("https://example.test", { signal: parent.signal });
    parent.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("bounds UTF-8 text and does not treat read errors as successful empty content", async () => {
    expect(await readBoundedText(new Response("ééextra"), 4)).toBe("éé");
    expect(await readBoundedText(new Response(null))).toBe("");
    const response = new Response(new ReadableStream({ start(controller) { controller.error(new Error("stream failed")); } }));
    await expect(readBoundedText(response)).rejects.toThrow("stream failed");
    await expect(readBoundedText(new Response("text"), 1_000_001)).rejects.toThrow(RangeError);
  });

  it("preserves operation failures and rejects invalid deadlines", async () => {
    expect(() => scannerDeadline(0)).toThrow(RangeError);
    const signal = scannerDeadline(5000);
    await expect(waitForScannerOperation(async () => { throw new Error("failed"); }, signal)).rejects.toThrow("failed");
  });
});

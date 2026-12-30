import { afterEach, expect, it, vi } from "vitest";
import { parseOsvBatch, queryOsvEvidence } from "@/lib/scanner/osvEvidence";

const component = { name: "example.test/catalog", version: "1.2.3" };
const batch = { results: [{ vulns: [{ id: "OSV-FIXTURE-1" }, { id: "OSV-FIXTURE-1" }], next_page_token: "more" }] };

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it.each([["pypi", "PyPI", "1.2.3"], ["go", "Go", "v1.2.3"]] as const)(
  "maps %s versions and retains only the version-bound advisory identifier",
  async (ecosystem, providerName, version) => {
    const fetch = vi.fn<(url: string, init: RequestInit) => Promise<Response>>().mockResolvedValue(Response.json(batch));
    vi.stubGlobal("fetch", fetch);
    const evidence = await queryOsvEvidence([component, { name: "local-draft", version: "0.0.0" }], ecosystem);
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe("https://api.osv.dev/v1/querybatch");
    expect(JSON.parse(String(init.body))).toEqual({ queries: [{ package: { name: component.name, ecosystem: providerName }, version }] });
    expect(evidence).toEqual({
      status: "PARTIAL", totalComponents: 2, queriedComponents: 1,
      references: [{ packageName: component.name, version: component.version, advisoryId: "OSV-FIXTURE-1" }],
    });
  },
);

it("decodes a streamed batch across chunk boundaries without changing the provider result", async () => {
  const bytes = new TextEncoder().encode(JSON.stringify({ results: [{ ignored: "é", vulns: [{ id: "OSV-FIXTURE-2" }] }] }));
  const split = bytes.indexOf(0xc3) + 1;
  expect(split).toBeGreaterThan(1);
  const response = new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.subarray(0, split));
      controller.enqueue(bytes.subarray(split));
      controller.close();
    },
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  expect(await queryOsvEvidence([component], "npm")).toEqual({
    status: "RETURNED", totalComponents: 1, queriedComponents: 1,
    references: [{ packageName: component.name, version: component.version, advisoryId: "OSV-FIXTURE-2" }],
  });
});

it.each([
  ["provider failure", 503, {}],
  ["oversized declared body", 200, { "content-length": String(1024 * 1024 + 1) }],
] as const)("cancels an unread response for %s", async (_label, status, headers) => {
  const cancel = vi.fn();
  const response = new Response(new ReadableStream({ cancel }), { status, headers });
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  expect(await queryOsvEvidence([component], "npm")).toMatchObject({ status: "UNAVAILABLE", queriedComponents: 0, references: [] });
  expect(cancel).toHaveBeenCalledOnce();
  expect(response.body?.locked).toBe(false);
});

it("reports unavailable evidence for invalid UTF-8 and releases the stream reader", async () => {
  const cancel = vi.fn();
  const response = new Response(new ReadableStream({
    start(controller) { controller.enqueue(Uint8Array.of(0xff)); },
    cancel,
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  expect(await queryOsvEvidence([component], "npm")).toMatchObject({ status: "UNAVAILABLE", references: [] });
  expect(cancel).toHaveBeenCalledOnce();
  expect(response.body?.locked).toBe(false);
});

it("cancels a stalled body at the deadline and frees capacity for the next lookup", async () => {
  vi.useFakeTimers();
  const cancel = vi.fn();
  const stall = new Response(new ReadableStream({ cancel }));
  const done = Promise.withResolvers<Response>();
  const fetch = vi.fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockResolvedValueOnce(stall).mockReturnValueOnce(done.promise)
    .mockResolvedValueOnce(Response.json({ results: [{}] }));
  vi.stubGlobal("fetch", fetch);
  const first = queryOsvEvidence([component], "npm");
  const second = queryOsvEvidence([component], "npm");
  expect((await queryOsvEvidence([component], "npm")).status).toBe("UNAVAILABLE");
  expect(fetch).toHaveBeenCalledTimes(2);
  await vi.advanceTimersByTimeAsync(5000);
  expect((await first).status).toBe("UNAVAILABLE");
  expect(fetch.mock.calls[0][1].signal?.aborted).toBe(true);
  expect(cancel).toHaveBeenCalledOnce();
  done.resolve(Response.json({ results: [{}] }));
  expect((await second).status).toBe("UNAVAILABLE");
  expect((await queryOsvEvidence([component], "npm")).status).toBe("RETURNED");
});

it("rejects a batch that exceeds the aggregate reference budget across valid component results", () => {
  const list = Array.from({ length: 501 }, (_, index) => ({ id: `OSV-FIXTURE-${index}` }));
  expect(() => parseOsvBatch(
    { results: [{ vulns: list }, { vulns: list }] },
    [component, { ...component, version: "2.0.0" }],
    2,
  )).toThrow("OSV reference budget exceeded");
});

it("stops reading after the streamed byte limit when there is no declared length", async () => {
  const cancel = vi.fn();
  const response = new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(1024 * 1024 + 1)); },
    cancel,
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  expect(await queryOsvEvidence([component], "npm")).toEqual({
    status: "UNAVAILABLE", totalComponents: 1, queriedComponents: 0, references: [],
  });
  expect(cancel).toHaveBeenCalledOnce();
  expect(response.body?.locked).toBe(false);
});

it("does not contact the provider when the input lacks eligible versions", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  expect(await queryOsvEvidence([], "npm")).toEqual({
    status: "NO_COMPONENTS", totalComponents: 0, queriedComponents: 0, references: [],
  });
  expect(await queryOsvEvidence([{ ...component, versionUnresolved: true }], "npm")).toEqual({
    status: "UNAVAILABLE", totalComponents: 1, queriedComponents: 0, references: [],
  });
  expect(fetch).not.toHaveBeenCalled();
});

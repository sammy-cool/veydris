// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PublicWebsiteCheck } from "@/components/landing/PublicWebsiteCheck";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function sitemap(paths: string[], revision?: string) {
  const entries = paths.map(path => `<url><loc>${location.origin}${path}</loc></url>`).join("");
  return new Response(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${entries}</urlset>`, {
    headers: revision ? { "X-Veydris-Build-Revision": revision } : {},
  });
}

function start(recheck = false) {
  const button = screen.getByRole("button", { name: recheck ? "Check again" : "Check website" });
  fireEvent.click(button);
}

it("offers an explicit preview action without an editable target or automatic requests", () => {
  const fetch = vi.fn<typeof globalThis.fetch>();
  vi.stubGlobal("fetch", fetch);
  render(<PublicWebsiteCheck />);
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(screen.getByRole("button", { name: "Check website" }).getAttribute("aria-describedby")).toBe("website-scope");
  expect(fetch).not.toHaveBeenCalled();
});

it("reports first-party discovery, suppresses duplicate submissions, and aborts on unmount", async () => {
  const html = Promise.withResolvers<Response>();
  const revision = "a".repeat(40);
  const fetch = vi.fn<typeof globalThis.fetch>()
    .mockResolvedValueOnce(sitemap(["/docs"], revision))
    .mockReturnValueOnce(html.promise);
  vi.stubGlobal("fetch", fetch);
  const first = render(<PublicWebsiteCheck />);
  start();
  expect(screen.getByRole("status", { name: "Website check progress" }).textContent).toBe("Reading the sitemap…");
  await waitFor(() => expect(screen.getByRole("status", { name: "Website check progress" }).textContent).toBe("Checked 0 of 1 public page…"));
  const running = screen.getByRole<HTMLButtonElement>("button", { name: "Checking pages…" });
  expect(running.disabled).toBe(true);
  fireEvent.click(running);
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs"]);
  first.unmount();
  expect(fetch.mock.calls[1][1]?.signal?.aborted).toBe(true);
  await act(async () => html.resolve(new Response(null, { status: 200 })));
});

it("cancels the active request and allows a fresh check", async () => {
  const pending = Promise.withResolvers<Response>();
  const revision = "a".repeat(40);
  const fetch = vi.fn<typeof globalThis.fetch>()
    .mockReturnValueOnce(pending.promise)
    .mockResolvedValueOnce(sitemap(["/docs"], revision))
    .mockResolvedValueOnce(new Response("<title>Docs</title>", { headers: { "Content-Type": "text/html" } }));
  vi.stubGlobal("fetch", fetch);
  render(<PublicWebsiteCheck />);
  start();
  fireEvent.click(screen.getByRole("button", { name: "Cancel check" }));
  expect(fetch.mock.calls[0][1]?.signal?.aborted).toBe(true);
  await act(async () => pending.reject(new DOMException("Cancelled", "AbortError")));
  expect(screen.getByRole("status", { name: "Website check progress" }).textContent).toBe("Check cancelled.");
  expect(screen.queryByRole("alert")).toBeNull();
  start();
  await screen.findByRole("heading", { name: "Public page results" });
});

it("shows actionable canonical evidence without sharing private query values and keeps the latest clipboard status", async () => {
  const revision = "a".repeat(40);
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(sitemap(["/docs"], revision))
    .mockResolvedValueOnce(new Response('<head><title>Docs</title><link rel="canonical" href="https://example.test/help?value=hidden"></head>', {
      headers: { "Content-Type": "text/html", "X-Veydris-Build-Revision": revision },
    }));
  vi.stubGlobal("fetch", fetch);
  const older = Promise.withResolvers<void>();
  const writeText = vi.fn<(text: string) => Promise<void>>().mockReturnValueOnce(older.promise)
    .mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("Clipboard unavailable"));
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<PublicWebsiteCheck />);
  start();
  const finding = await screen.findByRole("region", { name: "Start here" });
  expect(finding.textContent).toContain("https://example.test/help (query or fragment omitted)");
  expect(screen.getByText(revision)).toBeTruthy();
  fireEvent.click(screen.getByText("See checked pages"));
  expect(screen.getByRole("listitem").textContent).toContain("Page title present");
  fireEvent.click(screen.getByText("Share summary", { exact: true }));
  const markdown = await screen.findByRole<HTMLTextAreaElement>("textbox", { name: "Public check Markdown" });
  expect(markdown.value).toContain("The HTML canonical points to a different URL");
  expect(markdown.value).not.toContain("value=hidden");
  const copy = screen.getByRole("button", { name: "Copy Markdown" });
  const status = screen.getByRole("status", { name: "Clipboard status" });
  fireEvent.click(copy);
  await act(async () => fireEvent.click(copy));
  expect(status.textContent).toBe("Summary copied.");
  await act(async () => older.reject(new Error("Older clipboard request failed")));
  expect(status.textContent).toBe("Summary copied.");
  await act(async () => fireEvent.click(copy));
  expect(status.textContent).toContain("Select and copy the Markdown above");
  expect(writeText).toHaveBeenLastCalledWith(markdown.value);
});

it("retains a labeled previous result during recheck and explains an unreachable sitemap", async () => {
  const pending = Promise.withResolvers<Response>();
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(sitemap([])).mockReturnValueOnce(pending.promise);
  vi.stubGlobal("fetch", fetch);
  render(<PublicWebsiteCheck />);
  start();
  const region = screen.getByRole("region", { name: "Check public pages" });
  const result = await within(region).findByText("No eligible public pages were listed in this sitemap.");
  fireEvent.click(screen.getByText("Share summary", { exact: true }));
  const markdown = await screen.findByRole<HTMLTextAreaElement>("textbox", { name: "Public check Markdown" });
  start(true);
  expect(result.isConnected).toBe(true);
  expect(markdown.value).toContain("A recheck was in progress");
  await act(async () => pending.reject(new TypeError("Network unavailable")));
  expect(screen.getByRole("alert").textContent).toContain("Could not reach the sitemap");
  expect(markdown.value).toContain("A more recent check did not produce a report");
});

it("discloses a partial check after a rate limit without fetching the remaining routes", async () => {
  const request = Promise.withResolvers<Response>();
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(sitemap(["/docs", "/review"]))
    .mockReturnValueOnce(request.promise);
  vi.stubGlobal("fetch", fetch);
  render(<PublicWebsiteCheck />);
  start();
  await waitFor(() => expect(screen.getByRole("status", { name: "Website check progress" }).textContent).toBe("Checked 0 of 2 public pages…"));
  await act(async () => request.resolve(new Response(null, { status: 429 })));
  expect((await screen.findByRole("region", { name: "Start here" })).textContent).toContain("HTTP 429");
  expect(screen.getByText("Stopped after rate limiting. Some discovered pages were not checked.")).toBeTruthy();
  expect(screen.getByText("0 of 1 checked pages returned HTML successfully.")).toBeTruthy();
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs"]);
});

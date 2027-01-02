// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { checkPublicWebsite, firstPublicFix, matchesWebsite } from "@/lib/website-check/publicPages";
import { publicReportMarkdown } from "@/lib/website-check/publicSummary";
import { BRAND } from "@/config/brand";

const origin = "https://self-hosted.example.test";
function sitemap(...urls: string[]) {
  const entries = urls.map(url => `<url><loc>${url}</loc></url>`).join("");
  return new Response(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${entries}</urlset>`);
}

it("accepts only the current origin without a path, credentials, or query", () => {
  expect(matchesWebsite(origin + "/", origin)).toBe(true);
  for (const value of ["not a URL", origin + "/docs", origin + "?key=fixture", "https://name@self-hosted.example.test/"]) {
    expect(matchesWebsite(value, origin)).toBe(false);
  }
});

it("only fetches allowlisted paths and stops after a throttled response", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(
      new URL("/docs", BRAND.productionUrl).href, origin + "/docs",
      origin + "/review", origin + "/login", "https://other.example.test/",
    ))
    .mockResolvedValueOnce(new Response(null, { status: 429 }));
  const discovered = vi.fn((count: number) => {
    expect(count).toBe(2);
    expect(request).toHaveBeenCalledTimes(1);
  });
  const report = await checkPublicWebsite(origin, new AbortController().signal, request, discovered);
  expect(discovered).toHaveBeenCalledTimes(1);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs"]);
  expect(request.mock.calls[1][1]).toMatchObject({ credentials: "omit", mode: "same-origin", redirect: "manual" });
  expect(report).toMatchObject({ stopped: true, pages: [{ path: "/docs", passed: false, throttled: true }] });
  expect(report.omitted).toContain("/");
  expect(report.omitted).not.toContain("/review");
  expect(firstPublicFix(report)).toMatchObject({ path: "/docs", observation: "HTTP 429. Rate limited." });
});

it("leads with an unavailable homepage even when it was listed after a different failed page", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs", origin + "/"))
    .mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(new Response(null, { status: 503 }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(report.pages.map(page => page.path)).toEqual(["/docs", "/"]);
  expect(firstPublicFix(report)).toMatchObject({
    path: "/", observation: "HTTP 503.", nextStep: expect.stringContaining("Check the server logs"),
  });
});

it("suggests an omitted page when all checked pages respond, and no fix when all known pages pass", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs"))
    .mockResolvedValueOnce(new Response("<title>Docs</title>", { headers: { "content-type": "text/html" } }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(firstPublicFix(report)).toMatchObject({ path: "/", observation: "Missing from the sitemap." });
  expect(firstPublicFix({ ...report, omitted: [] })).toBeNull();
});

it.each([
  ["a nonempty title", "<!doctype html><html><head><title>Docs &amp; guides</title></head></html>", "present"],
  ["a blank title", "<html><head><title> &nbsp; </title></head></html>", "missing"],
  ["comment, SVG and template titles", "<!-- <title>Comment</title> --><svg><title>Icon</title></svg><template><title>Template</title></template>", "missing"],
  ["a title in a capped response", "<title>Docs</title>" + "x".repeat(65_536), "present"],
  ["a title after the cap", "x".repeat(65_536) + "<title>Beyond the limit</title>", "unknown"],
] as const)("observes %s", async (_name, body, title) => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs"))
    .mockResolvedValueOnce(new Response(body, { headers: { "content-type": "text/html" } }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(report.pages).toEqual([{ path: "/docs", source: "sitemap", passed: true, observation: "HTTP 200 · HTML", title }]);
  expect(firstPublicFix(report)?.observation).toBe(title === "missing"
    ? "The HTML head has no page title." : "Missing from the sitemap.");
});

it("keeps the HTTP observation when the HTML stream is interrupted", async () => {
  const body = new ReadableStream({ start(controller) { controller.error(new Error("broken stream")); } });
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs"))
    .mockResolvedValueOnce(new Response(body, { headers: { "content-type": "text/html" } }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(report.pages).toEqual([{ path: "/docs", source: "sitemap", passed: true, observation: "HTTP 200 · HTML", title: "unknown" }]);
});

it.each([
  ["a mixed-case exclusion", '<meta NAME="Robots" content="follow, NOINDEX">', "noindex"],
  ["a second robots tag", '<meta name="robots" content="follow"><meta name="robots" content="none">', "none"],
  ["a snippet directive", '<meta name="robots" content="max-image-preview:none">', undefined],
  ["a crawler-specific tag", '<meta name="googlebot" content="noindex">', undefined],
  ["a template tag", '<template><meta name="robots" content="noindex"></template>', undefined],
  ["a tag with missing content", '<meta name="robots">', undefined],
] as const)("handles %s in the returned HTML head", async (_name, tag, indexDirective) => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs"))
    .mockResolvedValueOnce(new Response(`<head>${tag}</head>`, { headers: { "content-type": "text/html" } }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(report.pages).toEqual([{ path: "/docs", source: "sitemap", passed: true, observation: "HTTP 200 · HTML", title: "missing", indexDirective }]);
  expect(firstPublicFix(report)?.observation).toBe(indexDirective
    ? `The sitemap lists this page, but its robots meta tag says ${indexDirective}.`
    : "The HTML head has no page title.");
});

it.each([new Response("<html></html>"), new Response("<urlset>", { status: 503 })])(
  "reports an unavailable or invalid sitemap without checking any pages",
  async (response) => {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(response);
    await expect(checkPublicWebsite(origin, new AbortController().signal, request)).rejects.toThrow(/sitemap/i);
    expect(request).toHaveBeenCalledTimes(1);
  },
);

const publishedDocs = new URL("/docs", BRAND.productionUrl).href;
it.each([
  ["a canonical matching the published sitemap", `<link rel="canonical" href="${publishedDocs}">`, undefined],
  ["a different path", '<link rel="CANONICAL" href="https://other.example/docs-v2">', "https://other.example/docs-v2"],
  ["query and fragment", `<link rel="canonical" href="${publishedDocs}?key=private#note">`, publishedDocs + " (query or fragment omitted)"],
  ["relative canonical", '<link rel="canonical" href="/docs-v2">', undefined],
  ["link inside a template", '<template><link rel="canonical" href="https://other.example/docs"></template>', undefined],
  ["alternate annotation", '<link rel="canonical" media="screen" href="https://other.example/docs">', undefined],
  ["embedded credentials", '<link rel="canonical" href="https://user:secret@other.example/docs">', undefined],
] as const)("checks %s against the sitemap and never fetches the declared target", async (_name, tag, canonicalMismatch) => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(publishedDocs))
    .mockResolvedValueOnce(new Response(`<head><title>Docs</title>${tag}</head>`, { headers: { "content-type": "text/html" } }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs"]);
  expect(report.pages[0]).toMatchObject({ path: "/docs", passed: true });
  expect(report.pages[0]).toHaveProperty("canonicalMismatch", canonicalMismatch);
  const fix = firstPublicFix(report);
  expect(fix?.observation).toBe(canonicalMismatch
    ? "The HTML canonical points to a different URL than the sitemap."
    : "Missing from the sitemap.");
  expect(fix?.canonicalTarget).toBe(canonicalMismatch);
  if (canonicalMismatch) {
    const markdown = publicReportMarkdown(report);
    expect(markdown).toContain("The HTML canonical points to a different URL than the sitemap.");
    expect(markdown).not.toContain(canonicalMismatch);
    expect(markdown).not.toContain("key=private");
  }
});

const html = (body: string) => new Response(body, { headers: { "content-type": "text/html" } });

it("adds only eligible homepage links missing from the sitemap without following links recursively", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/", origin + "/docs"))
    .mockResolvedValueOnce(html(`<title>Home</title><nav>
      <a href="/docs">Docs</a><a href="/review">Review</a><a href="${origin}/review">Same review</a>
      <a href="/login">Login</a><a href="//other.example.test/docs/security-scanning">External</a>
      <a href="/docs/self-hosting" download>Download</a><a href="/docs/security-scanning?key=fixture">Query</a>
      <template><a href="/docs/performance-evidence">Hidden</a></template></nav>`))
    .mockResolvedValueOnce(html("<title>Docs</title><a href='/docs/self-hosting'>Self-hosting</a>"))
    .mockResolvedValueOnce(html("<title>Review</title><link rel='canonical' href='https://elsewhere.example/review'>"));
  const discovery = vi.fn();
  const report = await checkPublicWebsite(origin, new AbortController().signal, request, discovery);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/", "/docs", "/review"]);
  expect(discovery.mock.calls).toEqual([[2], [3]]);
  const review = report.pages.at(-1);
  expect(review).toMatchObject({ path: "/review", source: "homepage", passed: true });
  expect(review).not.toHaveProperty("canonicalMismatch", expect.any(String));
  expect(report.omitted).toContain("/review");
  expect(firstPublicFix(report)).toMatchObject({ path: "/review", observation: "Missing from the sitemap." });
});

it("resolves relative links against the HTML base and stops when a homepage route is throttled", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/"))
    .mockResolvedValueOnce(html("<title>Home</title><body><base href='https://elsewhere.example/'>"
      + `<a href="/docs">External via base</a><a href="${origin}/review">Review</a><a href="${origin}/docs/self-hosting">Hosting</a>`))
    .mockResolvedValueOnce(new Response(null, { status: 429 }));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/", "/review"]);
  expect(report).toMatchObject({ stopped: true, pages: [{ path: "/" }, { path: "/review", source: "homepage", throttled: true }] });
  const markdown = publicReportMarkdown(report);
  expect(markdown).not.toContain(origin);
  expect(markdown).toContain(`Check finished: ${report.checkedAt}`);
  expect(markdown).toContain("- \`/review\` (Homepage link): HTTP 429. Rate limited.");
  expect(markdown).toContain("Stopped after rate limiting. Some discovered pages were not checked.");
});

it("reports a linked noindex page without proposing that it be added to the sitemap", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/"))
    .mockResolvedValueOnce(html("<title>Home</title><a href='/docs'>Docs</a>"))
    .mockResolvedValueOnce(html("<title>Docs</title><meta name='robots' content='noindex'>"));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(report.pages[1]).toMatchObject({ path: "/docs", source: "homepage", indexDirective: "noindex" });
  expect(firstPublicFix(report)).toMatchObject({
    path: "/docs/self-hosting", nextStep: expect.stringContaining("Verify that this page is public"),
  });
});

const revisionA = "a".repeat(40);
const revisionB = "b".repeat(40);
it.each([
  [revisionA, revisionA, { state: "matched", revision: revisionA }],
  [revisionA, revisionB, { state: "mixed" }],
  [revisionA, null, { state: "partial" }],
  [null, null, { state: "unknown" }],
  [null, "not a revision", { state: "unknown" }],
] as const)("reports the agreement of sitemap revision %s and route revision %s", async (listing, page, build) => {
  const listingResponse = sitemap(origin + "/docs");
  const pageResponse = new Response("<html></html>", { headers: { "Content-Type": "text/html" } });
  if (listing) listingResponse.headers.set("X-Veydris-Build-Revision", listing);
  if (page) pageResponse.headers.set("X-Veydris-Build-Revision", page);
  const request = vi.fn<typeof fetch>().mockResolvedValueOnce(listingResponse).mockResolvedValueOnce(pageResponse);
  expect((await checkPublicWebsite(origin, new AbortController().signal, request)).build).toEqual(build);
});

// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { checkPublicWebsite, deployedSiteOrigin, firstPublicFix, type WebsiteCheck } from "@/lib/website-check/publicPages";
import { SITE_CHECK_OPT_IN, SITE_CHECK_PAGE_LIMIT } from "@/config/site-check.mjs";
import { comparePublicMetadata, comparePublicTitles, publicReportMarkdown } from "@/lib/website-check/publicSummary";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES } from "@/config/discovery";

const origin = "https://self-hosted.example.test";
function sitemap(...urls: string[]) {
  const entries = urls.map(url => `<url><loc>${url}</loc></url>`).join("");
  return new Response(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${entries}</urlset>`);
}

it("verifies canonical and robots changes from two complete responses without turning missing evidence into a fix", async () => {
  const address = origin + "/docs";
  async function run(head: string, suffix = "") {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(sitemap(address)).mockResolvedValueOnce(new Response(
      `<head>${head}</head>${suffix}`, { headers: { "Content-Type": "text/html" } },
    ));
    return checkPublicWebsite(origin, new AbortController().signal, request);
  }
  const before = await run(`<link rel="canonical" href="${origin}/old"><meta name="robots" content="none">`);
  const corrected = `<link rel="canonical" href="${address}">`;
  const after = await run(corrected);
  expect(comparePublicMetadata(before, after).map(change => change.label)).toEqual([
    "HTML canonical now matches the sitemap", "Robots meta exclusion removed from the HTML head",
  ]);
  expect(comparePublicMetadata(after, before).map(change => change.label)).toEqual([
    "HTML canonical now differs from the sitemap", "Robots meta exclusion added to the HTML head",
  ]);
  expect(comparePublicMetadata(before, await run(corrected, "x".repeat(65_536)))).toEqual([]);
  expect(comparePublicMetadata(before, await run('<meta name="robots" content="noindex">'))).toEqual([]);
  expect(comparePublicMetadata(before, { ...after, build: { state: "mixed" } })).toEqual([]);
});

it.each(["http://example.com", "https://127.0.0.1", "https://host.internal", "https://example.com:8443", "https://demo@example.com", "https://example.com/docs", "https://example.com/?key=1"])(
  "rejects a non-public-root check destination (%s) before requesting a sitemap", async address => {
    expect(deployedSiteOrigin(address)).toBeNull();
    const request = vi.fn<typeof fetch>();
    await expect(checkPublicWebsite(address, new AbortController().signal, request, undefined, true)).rejects.toThrow("root HTTPS");
    expect(request).not.toHaveBeenCalled();
  },
);

it("does not discover an external site's pages before explicit sitemap opt-in", async () => {
  const request = vi.fn<typeof fetch>().mockResolvedValueOnce(sitemap(origin + "/docs"));
  await expect(checkPublicWebsite(origin, new AbortController().signal, request, undefined, true)).rejects.toThrow(`${SITE_CHECK_OPT_IN}: 1`);
  expect(request.mock.calls.map(([url]) => url)).toEqual([origin + "/sitemap.xml"]);
});

it("uses only a bounded set of same-origin public sitemap paths and never loads linked resources", async () => {
  const pages = Array.from({ length: 9 }, (_, index) => `/article/${index + 1}`);
  const map = sitemap(...pages.map(path => origin + path), origin + "/checkout", origin + "/user/logout",
    origin + "/article/1?token=fixture", "https://different.example/hello");
  map.headers.set(SITE_CHECK_OPT_IN, "1");
  const request = vi.fn<typeof fetch>().mockResolvedValueOnce(map).mockImplementation(async () => new Response(
    `<title>Article</title><a href="/other">Other</a><img src="https://different.example/a">`,
    { headers: { "Content-Type": "text/html" } },
  ));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request, undefined, true);
  expect(report.pages.map(page => page.path)).toEqual(pages.slice(0, SITE_CHECK_PAGE_LIMIT));
  expect(report.unchecked).toBe(3);
  expect(request.mock.calls.map(([url]) => url)).toEqual([origin + "/sitemap.xml", ...pages.slice(0, SITE_CHECK_PAGE_LIMIT).map(path => origin + path)]);
  for (const [, options] of request.mock.calls) expect(options).toMatchObject({
    credentials: "omit", mode: "cors", cache: "no-store", redirect: "manual", referrerPolicy: "no-referrer",
  });
});

it("compares title presence only for paths assessed twice and withholds a mixed-build comparison", () => {
  const page = (path: string, title: "present" | "missing" | "unknown"): WebsiteCheck["pages"][number] =>
    ({ path, title, passed: true, source: "sitemap", observation: "HTTP 200 · HTML" });
  const earlier: WebsiteCheck = { checkedAt: "2026-01-01", omitted: [], stopped: false, build: { state: "unknown" },
    pages: [page("/docs", "missing"), page("/review", "present"), page("/", "missing"), page("/docs/self-hosting", "present")] };
  const current: WebsiteCheck = { ...earlier, checkedAt: "2026-01-02",
    pages: [page("/docs", "present"), page("/review", "missing"), page("/", "unknown")] };
  expect(comparePublicTitles(earlier, current)).toEqual({ compared: 2, resolved: ["/docs"], regressed: ["/review"] });
  expect(comparePublicTitles(earlier, { ...current, build: { state: "mixed" } })).toEqual({ compared: 0, resolved: [], regressed: [] });
  expect(publicReportMarkdown(current, "unavailable", earlier)).not.toContain("Title now present");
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
  expect(report.pages).toEqual([{ path: "/docs", source: "sitemap", passed: true, observation: "HTTP 200 · HTML", title,
    ...(body.length < 65_536 && { completeHtml: true, missingLanguage: true }) }]);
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
  expect(report.pages).toEqual([{ path: "/docs", source: "sitemap", passed: true, observation: "HTTP 200 · HTML", title: "missing", indexDirective, completeHtml: true, missingLanguage: true }]);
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
const longCanonical = "https://other.example/" + "a".repeat(160);
it.each([
  ["a canonical matching the published sitemap", `<link rel="canonical" href="${publishedDocs}">`, undefined],
  ["a different path", '<link rel="CANONICAL" href="https://other.example/docs-v2">', "https://other.example/docs-v2"],
  ["query and fragment", `<link rel="canonical" href="${publishedDocs}?key=private#note">`, publishedDocs + " (query or fragment omitted)"],
  ["a long canonical target", `<link rel="canonical" href="${longCanonical}">`, longCanonical.slice(0, 160) + "…"],
  ["a missing canonical href", '<link rel="canonical">', undefined],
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

it.each([
  {
    kind: "a redirect",
    response: () => Response.redirect(origin + "/docs", 302),
    observation: "Redirected.",
    nextStep: "Update the homepage link",
  },
  {
    kind: "an HTTP 200 without a content type",
    response: () => new Response(null, { status: 200 }),
    observation: "HTTP 200 with a non-HTML content type.",
    nextStep: "Restore the HTML page or remove the homepage link",
  },
])("reports $kind on a homepage link and checks the next discovered page", async ({ response, observation, nextStep }) => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/"))
    .mockResolvedValueOnce(html('<title>Home</title><a href="/review">Review</a><a href="/docs">Docs</a>'))
    .mockResolvedValueOnce(response())
    .mockResolvedValueOnce(html("<title>Docs</title>"));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/", "/review", "/docs"]);
  expect(report).toMatchObject({ stopped: false, pages: [
    { path: "/", passed: true },
    { path: "/review", source: "homepage", passed: false, observation },
    { path: "/docs", source: "homepage", passed: true },
  ] });
  expect(firstPublicFix(report)).toMatchObject({ path: "/review", observation, nextStep: expect.stringContaining(nextStep) });
  const markdown = publicReportMarkdown(report);
  expect(markdown).toContain("HTML responses: 2/3.");
  expect(markdown).toContain(`- \`/review\` (Homepage link): ${observation}\n`);
});

it("records a failed page request separately from HTTP responses and keeps checking", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/docs", origin + "/review"))
    .mockRejectedValueOnce(new TypeError("Fixture connection failed"))
    .mockResolvedValueOnce(html("<title>Review</title>"));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs", "/review"]);
  expect(report).toMatchObject({ stopped: false, pages: [
    { path: "/docs", source: "sitemap", passed: false, observation: "No response within the check." },
    { path: "/review", passed: true, title: "present" },
  ] });
  expect(firstPublicFix(report)).toMatchObject({ path: "/docs", nextStep: expect.stringContaining("hosting logs") });
});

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

it("falls back to the current origin for a malformed base and ignores anchors without href", async () => {
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(sitemap(origin + "/"))
    .mockResolvedValueOnce(html('<base href="https://["><title>Home</title><a>Placeholder</a><a href="docs">Docs</a>'))
    .mockResolvedValueOnce(html("<title>Docs</title>"));
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/", "/docs"]);
  expect(report.pages[1]).toMatchObject({ path: "/docs", source: "homepage", passed: true });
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
  expect(publicReportMarkdown(report)).toContain("- `/docs` (Homepage link): HTTP 200 · HTML · Page title present · Robots meta tag: `noindex`");
});

const revisionA = "a".repeat(40);
const revisionB = "b".repeat(40);

it("exports an empty report when the sitemap lists no eligible pages and labels previous results", async () => {
  const listing = sitemap("https://elsewhere.example.test/docs", origin + "/login", origin + "/docs?preview=1");
  listing.headers.set("X-Veydris-Build-Revision", revisionA);
  const request = vi.fn<typeof fetch>().mockResolvedValueOnce(listing);
  const discovery = vi.fn();
  const report = await checkPublicWebsite(origin, new AbortController().signal, request, discovery);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml"]);
  expect(discovery.mock.calls).toEqual([[0]]);
  expect(report).toMatchObject({ pages: [], stopped: false, build: { state: "partial" } });
  const markdown = publicReportMarkdown(report);
  expect(markdown).toContain("No eligible public pages were listed in this sitemap.");
  expect(markdown).toContain("Some responses have no build revision.");
  expect(markdown).not.toContain("HTML responses:");
  expect(markdown).not.toContain("**Previous result.**");
  expect(publicReportMarkdown(report, "rechecking")).toContain("**Previous result.** A recheck was in progress");
  expect(publicReportMarkdown(report, "unavailable")).toContain("**Previous result.** A more recent check did not produce a report.");
});

it("exports the matched revision and complete coverage when every public page passes", async () => {
  const paths = Object.values(PUBLIC_PAGES).map(page => page.path);
  const listing = sitemap(...paths.map(path => origin + path));
  listing.headers.set("X-Veydris-Build-Revision", revisionA);
  const request = vi.fn<typeof fetch>().mockResolvedValueOnce(listing);
  for (const page of Object.values(PUBLIC_PAGES)) {
    const response = html(`<title>${page.title}</title>`);
    response.headers.set("X-Veydris-Build-Revision", revisionA);
    request.mockResolvedValueOnce(response);
  }
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", ...paths]);
  expect(report.omitted).toEqual([]);
  expect(firstPublicFix(report)).toBeNull();
  const markdown = publicReportMarkdown(report);
  expect(markdown).toContain(`Reported build: \`${revisionA}\``);
  expect(markdown).toContain(`HTML responses: ${paths.length}/${paths.length}.`);
  expect(markdown).not.toContain("**Start here**");
  expect(markdown).not.toContain("Missing from the sitemap:");
});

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

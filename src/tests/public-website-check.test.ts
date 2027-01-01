// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { checkPublicWebsite, matchesWebsite } from "@/lib/website-check/publicPages";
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
  const report = await checkPublicWebsite(origin, new AbortController().signal, request);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/sitemap.xml", "/docs"]);
  expect(request.mock.calls[1][1]).toMatchObject({ credentials: "omit", mode: "same-origin", redirect: "manual" });
  expect(report).toMatchObject({ stopped: true, pages: [{ path: "/docs", passed: false, throttled: true }] });
  expect(report.omitted).toContain("/");
  expect(report.omitted).not.toContain("/review");
});

it.each([new Response("<html></html>"), new Response("<urlset>", { status: 503 })])(
  "reports an unavailable or invalid sitemap without checking any pages",
  async (response) => {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(response);
    await expect(checkPublicWebsite(origin, new AbortController().signal, request)).rejects.toThrow(/sitemap/i);
    expect(request).toHaveBeenCalledTimes(1);
  },
);

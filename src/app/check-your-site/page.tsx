import type { Metadata } from "next";
import { PublicWebsiteCheck } from "@/components/landing/PublicWebsiteCheck";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES } from "@/config/discovery";
import { SITE_CHECK_OPT_IN, SITE_CHECK_PAGE_LIMIT } from "@/config/site-check.mjs";

export const metadata: Metadata = {
  title: "Check your deployed site | Veydris",
  description: "Review public HTML pages from an opted-in website’s sitemap and verify HTML metadata fixes in your browser.",
  robots: { index: false, follow: true },
};

export default function CheckYourSitePage() {
  const checkerOrigin = new URL(BRAND.productionUrl).origin;
  return <main className="mx-auto max-w-3xl space-y-5 px-4 py-6 text-slate-200 sm:px-8 sm:py-10">
    <a href={PUBLIC_PAGES.home.path} className="inline-flex min-h-11 items-center text-brand-300 underline">Back to Veydris</a>
    <h1 className="text-3xl font-semibold text-white sm:text-4xl">Check your deployed site</h1>
    <p>Enter your site’s HTTPS address. Veydris finds up to {SITE_CHECK_PAGE_LIMIT} public pages in its sitemap, checks HTTP responses and HTML metadata, and shows what to fix first. Use the same tab to recheck titles, sitemap canonical matches and robots meta exclusions after a fix.</p>
    <PublicWebsiteCheck ownSite />
    <details id="browser-access" className="space-y-3">
      <summary className="flex min-h-11 cursor-pointer items-center font-semibold">Set up browser access for your site</summary>
      <p>Set the following response headers on <code>/sitemap.xml</code>. Use a URL-list sitemap under 32 KiB and only list public pages you intend to make available to this check.</p>
      <pre className="overflow-x-auto rounded-lg border border-navy-700 p-3"><code>{`Access-Control-Allow-Origin: ${checkerOrigin}\nAccess-Control-Expose-Headers: ${SITE_CHECK_OPT_IN}\n${SITE_CHECK_OPT_IN}: 1`}</code></pre>
      <p>On the public HTML pages in that sitemap, set <code>Access-Control-Allow-Origin</code> to <code>{checkerOrigin}</code>. Apply these headers only to the sitemap and public pages you intend to check. If your site uses redirects, enter the root address that serves the sitemap directly.</p>
      <p>The browser makes credential-free requests and keeps the result in this tab. Veydris’s server receives neither the target URL nor the report. Review the route names before sharing Markdown.</p>
    </details>
  </main>;
}

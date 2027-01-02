import Link from "next/link";
import { LocalRouteReportViewer } from "@/components/website-check/LocalRouteReport";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";
import { SITE_CHECK_PATH } from "@/config/site-check.mjs";

export const metadata = publicMetadata(PUBLIC_PAGES.docs);

export default function DocsPage() {
  return (
    <>
      <h1>Veydris documentation</h1>
      <p>Veydris is an MIT-licensed tool for website release checks. Try the one-click check on this instance or run checks against a local test build of your own app. The source code is available on <a href={BRAND.githubRepoUrl}>GitHub</a>.</p>
      <section>
        <h2>Choose your workflow</h2>
        <p><a href={SITE_CHECK_PATH}>Check your deployed site</a> after signing in and allowing browser access to your sitemap. The report shows observed issues, why they matter and how to recheck a fix.</p>
        <p>On the <Link href={PUBLIC_PAGES.home.path}>homepage</Link>, select <strong>Check website</strong> to check the current Veydris instance in your browser. The report shows what the check observed on public routes, including HTML titles and what to fix first. A build revision is shown only when the sitemap and checked responses report the same SHA.</p>
        <p>Keep the homepage open and select <strong>Check again</strong> after a fix. Under <strong>What changed?</strong>, the same tab shows observed changes to title presence, sitemap canonical matches and robots meta exclusions in the HTML head.</p>
        <p><Link href={PUBLIC_PAGES.review.path}>Start a local release review</Link> without an account. Import HTTP timing reports from your local builds, record what you observed in the browser and copy a Markdown summary for a pull request.</p>
        <p><Link href={PUBLIC_PAGES.hosting.path}>Self-host Veydris</Link> to configure storage, secrets and team registration on infrastructure you control.</p>
        <p><Link href={PUBLIC_PAGES.scanning.path}>Review security evidence</Link> to understand the differences between DAST, SAST and SBOM auditing, review evidence, and track remediation.</p>
      </section>
      <section id="local-route-check">
        <h2>Check your local app’s public routes</h2>
        <p>Use Node.js 24, clone <a href={BRAND.githubRepoUrl}>Veydris</a> and run <code>npm ci</code> in the checkout. Start your own app separately with test data, listening over HTTP on <code>127.0.0.1</code> and serving a URL list at <code>/sitemap.xml</code>. Run the command below from the Veydris checkout and replace <code>3000</code> with your app’s port.</p>
        <pre><code>node scripts/check-public-routes.mjs 3000</code></pre>
        <p>If your sitemap uses deployed URLs, add <code>--canonical-origin https://your-site.example</code> with that origin. The command uses those paths to check your local build at <code>127.0.0.1</code>.</p>
        <p>The command prints a Markdown report for up to 20 public routes. It checks response status and HTML content type with HEAD requests, without signing in or following redirects. Review route names before sharing. A failed or incomplete report exits with code 1. An invalid input or unavailable sitemap exits with code 2.</p>
        <details>
          <summary className="min-h-11 cursor-pointer">Open the result in Veydris</summary>
          <pre><code>node scripts/check-public-routes.mjs 3000 --json &gt; local-routes.json</code></pre>
          <p>Open the newer report first. Choose <strong>Compare with an earlier run</strong> to compare matching routes from the same test setup.</p>
          <LocalRouteReportViewer />
        </details>
      </section>
      <section>
        <h2>Launch readiness and performance</h2>
        <p>The console includes a planner that translates expected traffic into a request-rate target and evaluates supplied test measurements against your chosen latency, success and duration criteria. Read the <Link href={PUBLIC_PAGES.performance.path}>performance evidence guide</Link> before reviewing results from an authorized staging test. See <a href="https://grafana.com/docs/k6/latest/testing-guides/load-testing-websites/">k6 website load-testing guidance</a> and the <a href={`${BRAND.githubRepoUrl}/blob/main/docs/PRODUCT-EVIDENCE.md`}>measurement and evidence guide</a>. Offline threat-model results are illustrative, not measurements of your website.</p>
      </section>
      <section>
        <h2>API and automation</h2>
        <p>The REST API uses session authentication or supported API keys. Use the <a href="/api/docs">OpenAPI JSON specification</a> for endpoint contracts. The CLI supports local code analysis. Sample scan jobs must not be used as release gates. The <a href={`${BRAND.githubRepoUrl}#drop-in-github-code-scanning-sarif-v210`}>repository guide</a> documents SARIF exports for CI.</p>
      </section>
      <section>
        <h2>What Veydris does not guarantee</h2>
        <p>Automated checks do not replace a manual security assessment. A clean scan is not evidence that an application has no vulnerabilities; compliance mappings are not certifications. Hosting and external service costs are separate from the software license.</p>
      </section>
    </>
  );
}

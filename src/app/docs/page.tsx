import Link from "next/link";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.docs);

export default function DocsPage() {
  return (
    <>
      <h1>Veydris documentation</h1>
      <p>Veydris is an MIT-licensed, self-hostable application security console for developers and security teams. It combines static source-code analysis, secret detection, dependency auditing, finding management and performance evidence review. Live network scanning is paused; sample DAST workflows remain available. The source code is available on <a href={BRAND.githubRepoUrl}>GitHub</a>.</p>
      <section>
        <h2>Choose your workflow</h2>
        <p><Link href={PUBLIC_PAGES.home.path}>Check this site’s public pages</Link> to see which sitemap entries return HTML. The preview runs in your browser on the current Veydris instance. It shows skipped and failed pages and what to check first.</p>
        <p><Link href={PUBLIC_PAGES.review.path}>Start a local release review</Link> without an account. Import HTTP timing reports from your local builds, record what you observed in the browser and copy a Markdown summary for a pull request.</p>
        <p><Link href={PUBLIC_PAGES.hosting.path}>Self-host Veydris</Link> to configure storage, secrets and team registration on infrastructure you control.</p>
        <p><Link href={PUBLIC_PAGES.scanning.path}>Review security evidence</Link> to understand the differences between DAST, SAST and SBOM auditing, review evidence, and track remediation.</p>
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
